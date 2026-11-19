//! Shared app state: settings, peers, active transfers, server/discovery handles.

use crate::discovery::{Discovery, Peer};
use crate::server::ServerHandle;
use crate::settings::Settings;
use crate::tls::Identity;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub const MAX_INCOMING: usize = 4;
pub const MAX_PER_IP: usize = 2;

#[derive(Serialize, Clone, Debug)]
pub struct TransferView {
    pub id: u64,
    pub outgoing: bool,
    pub peer_id: String,
    pub peer_name: String,
    pub name: String,
    pub done: u64,
    pub total: u64,
    /// active | done | failed | cancelled
    pub state: String,
    pub message: String,
}

struct Transfer {
    view: TransferView,
    token: CancellationToken,
    last_emit: Instant,
}

pub struct Core {
    pub app: AppHandle,
    pub identity: Identity,
    pub settings: Mutex<Settings>,
    settings_path: PathBuf,
    pub preferred_port: u16,
    pub peers: Mutex<HashMap<String, Peer>>,
    transfers: Mutex<BTreeMap<u64, Transfer>>,
    next_id: AtomicU64,
    pub discovery: Discovery,
    pub server: tokio::sync::Mutex<Option<ServerHandle>>,
    pub recv_slots: Arc<Semaphore>,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    pub expanded: AtomicBool,
    save_gen: AtomicU64,
}

impl Core {
    pub fn new(app: AppHandle, identity: Identity, settings: Settings, settings_path: PathBuf, preferred_port: u16) -> anyhow::Result<Self> {
        Ok(Self {
            app,
            identity,
            settings: Mutex::new(settings),
            settings_path,
            preferred_port,
            peers: Mutex::new(HashMap::new()),
            transfers: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            discovery: Discovery::new()?,
            server: tokio::sync::Mutex::new(None),
            recv_slots: Arc::new(Semaphore::new(MAX_INCOMING)),
            per_ip: Mutex::new(HashMap::new()),
            expanded: AtomicBool::new(false),
            save_gen: AtomicU64::new(0),
        })
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub fn update_settings(&self, f: impl FnOnce(&mut Settings)) {
        let s = {
            let mut g = self.settings.lock().unwrap();
            f(&mut g);
            g.clone()
        };
        s.save(&self.settings_path);
    }

    /// Debounced save (window moves fire many events).
    pub fn update_settings_lazy(self: &Arc<Self>, f: impl FnOnce(&mut Settings)) {
        f(&mut self.settings.lock().unwrap());
        let gen = self.save_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            if me.save_gen.load(Ordering::SeqCst) == gen {
                me.settings().save(&me.settings_path);
            }
        });
    }

    // ---- peers ----

    pub fn peer_list(&self) -> Vec<Peer> {
        let mut v: Vec<Peer> = self.peers.lock().unwrap().values().cloned().collect();
        v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.id.cmp(&b.id)));
        v.dedup_by(|a, b| a.id == b.id);
        v
    }

    pub fn find_peer(&self, id: &str) -> Option<Peer> {
        self.peers.lock().unwrap().values().find(|p| p.id == id).cloned()
    }

    pub fn emit_peers(&self) {
        let _ = self.app.emit("peers", self.peer_list());
    }

    // ---- per-IP connection limit ----

    pub fn ip_acquire(&self, ip: IpAddr) -> bool {
        let mut m = self.per_ip.lock().unwrap();
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_PER_IP {
            return false;
        }
        *n += 1;
        true
    }

    pub fn ip_release(&self, ip: IpAddr) {
        let mut m = self.per_ip.lock().unwrap();
        if let Some(n) = m.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&ip);
            }
        }
    }

    // ---- transfers ----

    pub fn begin_transfer(&self, outgoing: bool, peer_id: String, peer_name: String, name: String, total: u64) -> (u64, CancellationToken) {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let token = CancellationToken::new();
        let view = TransferView { id, outgoing, peer_id, peer_name, name, done: 0, total, state: "active".into(), message: String::new() };
        let _ = self.app.emit("transfer", &view);
        self.transfers.lock().unwrap().insert(id, Transfer { view, token: token.clone(), last_emit: Instant::now() });
        crate::tray::refresh(&self.app);
        (id, token)
    }

    pub fn progress(&self, id: u64, done: u64) {
        let mut m = self.transfers.lock().unwrap();
        if let Some(t) = m.get_mut(&id) {
            t.view.done = done;
            if t.last_emit.elapsed() >= Duration::from_millis(100) {
                t.last_emit = Instant::now();
                let _ = self.app.emit("transfer", &t.view);
            }
        }
    }

    pub fn end_transfer(&self, id: u64, state: &str, message: String) {
        let t = self.transfers.lock().unwrap().remove(&id);
        if let Some(mut t) = t {
            t.view.state = state.into();
            t.view.message = message;
            if state == "done" {
                t.view.done = t.view.total;
            }
            let _ = self.app.emit("transfer", &t.view);
        }
        crate::tray::refresh(&self.app);
    }

    pub fn cancel_transfer(&self, id: u64) {
        if let Some(t) = self.transfers.lock().unwrap().get(&id) {
            t.token.cancel();
        }
    }

    pub fn active_transfers(&self) -> Vec<TransferView> {
        self.transfers.lock().unwrap().values().map(|t| t.view.clone()).collect()
    }

    pub fn notify(&self, title: &str, body: &str) {
        let _ = self.app.notification().builder().title(title).body(body).show();
    }
}

/// Start/stop the listener and mDNS advertisement together.
pub async fn set_receiving(core: Arc<Core>, on: bool) {
    let mut server = core.server.lock().await;
    core.discovery.unregister();
    *server = None; // drops (stops) any running listener
    if !on {
        return;
    }
    match crate::server::start(core.clone()).await {
        Ok(h) => {
            let s = core.settings();
            if let Err(e) = core.discovery.register(&s.device_id, &s.device_name, h.port, &core.identity.fingerprint) {
                eprintln!("mdns register failed: {e:#}");
            }
            *server = Some(h);
        }
        Err(e) => {
            eprintln!("server start failed: {e:#}");
            core.notify("Wormhole can't receive files", &format!("{e}"));
        }
    }
}
