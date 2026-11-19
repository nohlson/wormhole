//! mDNS / DNS-SD: advertise this device and browse for other Wormhole devices.

use crate::core::Core;
use crate::safety::is_lan_ip;
use anyhow::Result;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

pub const SERVICE: &str = "_wormhole._tcp.local.";

#[derive(Serialize, Clone, Debug)]
pub struct Peer {
    pub id: String,
    pub name: String,
    #[serde(skip)]
    pub addrs: Vec<SocketAddr>,
    #[serde(skip)]
    pub fingerprint: String,
}

pub struct Discovery {
    daemon: ServiceDaemon,
    registered: Mutex<Option<String>>,
}

impl Discovery {
    pub fn new() -> Result<Self> {
        Ok(Self { daemon: ServiceDaemon::new()?, registered: Mutex::new(None) })
    }

    pub fn browse(&self, core: Arc<Core>) -> Result<()> {
        let rx = self.daemon.browse(SERVICE)?;
        let my_id = core.settings().device_id;
        std::thread::Builder::new().name("mdns-browse".into()).spawn(move || {
            while let Ok(ev) = rx.recv() {
                match ev {
                    ServiceEvent::ServiceResolved(info) => {
                        let (Some(id), Some(fp)) = (info.get_property_val_str("id"), info.get_property_val_str("fp")) else { continue };
                        if id == my_id || fp.len() != 64 || info.get_property_val_str("v") != Some("1") {
                            continue;
                        }
                        let name = crate::settings::clean_name(info.get_property_val_str("name").unwrap_or("Unknown"));
                        let port = info.get_port();
                        let mut ips: Vec<IpAddr> = info
                            .get_addresses()
                            .iter()
                            .map(|a| a.to_ip_addr())
                            .filter(|ip| is_lan_ip(*ip) && !(matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)))
                            .collect();
                        ips.sort_by_key(|ip| ip.is_ipv6());
                        if ips.is_empty() {
                            continue;
                        }
                        let peer = Peer {
                            id: id.to_string(),
                            name,
                            addrs: ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect(),
                            fingerprint: fp.to_ascii_lowercase(),
                        };
                        core.peers.lock().unwrap().insert(info.get_fullname().to_string(), peer);
                        core.emit_peers();
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        if core.peers.lock().unwrap().remove(&fullname).is_some() {
                            core.emit_peers();
                        }
                    }
                    _ => {}
                }
            }
        })?;
        Ok(())
    }

    pub fn register(&self, id: &str, name: &str, port: u16, fp: &str) -> Result<()> {
        self.unregister();
        let host = format!("wormhole-{}.local.", &id[..id.len().min(12)]);
        let props = [("id", id), ("name", name), ("fp", fp), ("v", "1")];
        let info = ServiceInfo::new(SERVICE, id, &host, "", port, &props[..])?.enable_addr_auto();
        let fullname = info.get_fullname().to_string();
        self.daemon.register(info)?;
        *self.registered.lock().unwrap() = Some(fullname);
        Ok(())
    }

    pub fn unregister(&self) {
        if let Some(f) = self.registered.lock().unwrap().take() {
            if let Ok(rx) = self.daemon.unregister(&f) {
                let _ = rx.recv_timeout(std::time::Duration::from_millis(500));
            }
        }
    }
}
