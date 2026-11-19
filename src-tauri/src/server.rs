//! Receiving side: one TLS endpoint that accepts files and nothing else.

use crate::core::Core;
use crate::protocol::*;
use crate::safety::{is_lan_ip, mark_untrusted, sanitize_rel_path, Staging};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SPACE_MARGIN: u64 = 64 * 1024 * 1024;

pub struct ServerHandle {
    cancel: CancellationToken,
    pub port: u16,
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub async fn start(core: Arc<Core>) -> Result<ServerHandle> {
    let listener = match TcpListener::bind((Ipv4Addr::UNSPECIFIED, core.preferred_port)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?,
    };
    let port = listener.local_addr()?.port();
    let acceptor = TlsAcceptor::from(core.identity.server_config()?);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let (tcp, addr) = tokio::select! {
                _ = stop.cancelled() => break,
                r = listener.accept() => match r {
                    Ok(v) => v,
                    Err(_) => { tokio::time::sleep(Duration::from_millis(100)).await; continue; }
                },
            };
            let ip = addr.ip();
            if !is_lan_ip(ip) {
                continue; // dropped immediately
            }
            let Ok(permit) = core.recv_slots.clone().try_acquire_owned() else { continue };
            if !core.ip_acquire(ip) {
                continue;
            }
            let (core, acc) = (core.clone(), acceptor.clone());
            tauri::async_runtime::spawn(async move {
                let _permit = permit;
                if let Err(e) = handle(&core, acc, tcp).await {
                    eprintln!("receive from {ip}: {e:#}");
                }
                core.ip_release(ip);
            });
        }
    });
    Ok(ServerHandle { cancel, port })
}

pub struct Plan {
    pub entries: Vec<(PathBuf, Item)>,
    pub tops: Vec<(String, bool)>,
    pub total: u64,
}

impl Plan {
    pub fn build(h: &Header) -> Result<Plan> {
        if h.items.is_empty() || h.items.len() > MAX_ITEMS {
            bail!("invalid item count");
        }
        let mut entries = Vec::with_capacity(h.items.len());
        let mut tops: Vec<(String, bool)> = Vec::new();
        let mut seen = HashSet::new();
        let mut total: u64 = 0;
        for it in &h.items {
            let rel = sanitize_rel_path(&it.path)?;
            let mut comps = rel.components();
            let top = comps.next().unwrap().as_os_str().to_string_lossy().to_string();
            let top_is_dir = it.dir || comps.next().is_some();
            if seen.insert(top.clone()) {
                tops.push((top, top_is_dir));
            } else if top_is_dir {
                if let Some(t) = tops.iter_mut().find(|t| t.0 == top) {
                    t.1 = true;
                }
            }
            if !it.dir {
                total = total.checked_add(it.size).ok_or_else(|| anyhow!("size overflow"))?;
            }
            entries.push((rel, it.clone()));
        }
        Ok(Plan { entries, tops, total })
    }

    pub fn display_name(&self) -> String {
        if self.tops.len() == 1 {
            self.tops[0].0.clone()
        } else {
            format!("{} items", self.tops.len())
        }
    }
}

async fn handle(core: &Arc<Core>, acc: TlsAcceptor, tcp: TcpStream) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acc.accept(tcp)).await.map_err(|_| anyhow!("handshake timeout"))??;
    let (mut r, mut w) = tokio::io::split(tls);
    tokio::time::timeout(HANDSHAKE_TIMEOUT, read_preamble(&mut r)).await.map_err(|_| anyhow!("timeout"))??;
    let header: Header = read_frame(&mut r, MAX_HEADER).await?;

    let pre = async {
        let plan = Plan::build(&header)?;
        if !core.settings().receiving {
            bail!("Receiving is paused on that device");
        }
        let dest = dirs::desktop_dir().ok_or_else(|| anyhow!("no Desktop folder"))?;
        let free = fs4::available_space(&dest).unwrap_or(u64::MAX);
        if plan.total.saturating_add(SPACE_MARGIN) > free {
            bail!("Not enough disk space on the receiving device");
        }
        let staging = Staging::new(&dest)?;
        Ok::<_, anyhow::Error>((plan, dest, staging))
    };
    let (plan, dest, staging) = match pre.await {
        Ok(v) => v,
        Err(e) => {
            let _ = write_frame(&mut w, &Reply::err(e.to_string())).await;
            return Err(e);
        }
    };
    write_frame(&mut w, &Reply::ok()).await?;

    let sender = crate::settings::clean_name(&header.sender_name);
    let name = plan.display_name();
    let (id, token) = core.begin_transfer(false, header.sender_id.clone(), sender.clone(), name.clone(), plan.total);
    let res = tokio::select! {
        r = receive(&mut r, &plan, &staging.dir, |d| core.progress(id, d)) => r,
        _ = token.cancelled() => Err(anyhow!("cancelled")),
    };
    let res = res.and_then(|_| staging_commit(staging, &dest, &plan));
    match res {
        Ok(paths) => {
            let _ = write_frame(&mut w, &Reply::ok()).await;
            let _ = w.shutdown().await;
            core.end_transfer(id, "done", String::new());
            let title = if paths.len() == 1 { format!("Received {name}") } else { format!("Received {} items", paths.len()) };
            core.notify(&title, &format!("From {sender} — saved to Desktop"));
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            let cancelled = msg == "cancelled";
            let reply = if cancelled { "Cancelled by receiver".to_string() } else { msg.clone() };
            let _ = tokio::time::timeout(Duration::from_secs(2), write_frame(&mut w, &Reply::err(reply))).await;
            core.end_transfer(id, if cancelled { "cancelled" } else { "failed" }, msg.clone());
            if msg == "stalled" {
                core.notify("Transfer stalled — cancelled", &format!("{name} from {sender}"));
            }
            Err(e)
        }
    }
}

fn staging_commit(staging: Staging, dest: &Path, plan: &Plan) -> Result<Vec<PathBuf>> {
    staging.commit(dest, &plan.tops)
}

pub async fn receive<R: AsyncRead + Unpin>(r: &mut R, plan: &Plan, root: &Path, progress: impl Fn(u64)) -> Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    for (rel, item) in &plan.entries {
        let path = root.join(rel);
        if item.dir {
            tokio::fs::create_dir_all(&path).await?;
            continue;
        }
        if let Some(p) = path.parent() {
            tokio::fs::create_dir_all(p).await?;
        }
        // create_new: never overwrite, never follow an existing entry
        let mut f = tokio::fs::OpenOptions::new().write(true).create_new(true).open(&path).await?;
        let mut hasher = Sha256::new();
        let mut left = item.size;
        while left > 0 {
            let n = left.min(CHUNK as u64) as usize;
            let got = timed(r.read(&mut buf[..n])).await?;
            if got == 0 {
                bail!("sender disconnected");
            }
            hasher.update(&buf[..got]);
            f.write_all(&buf[..got]).await?;
            left -= got as u64;
            done += got as u64;
            progress(done);
        }
        let mut sum = [0u8; 32];
        timed(r.read_exact(&mut sum)).await?;
        if sum[..] != hasher.finalize()[..] {
            bail!("checksum mismatch for {}", item.path);
        }
        f.flush().await?;
        drop(f);
        mark_untrusted(&path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{scan, send_stream};

    /// Minimal receiver mirroring `handle` without app state.
    async fn serve<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(s: S, dest: PathBuf) -> Result<Vec<PathBuf>> {
        let (mut r, mut w) = tokio::io::split(s);
        read_preamble(&mut r).await?;
        let h: Header = read_frame(&mut r, MAX_HEADER).await?;
        let plan = match Plan::build(&h) {
            Ok(p) => p,
            Err(e) => {
                write_frame(&mut w, &Reply::err(e.to_string())).await?;
                return Err(e);
            }
        };
        let staging = Staging::new(&dest)?;
        write_frame(&mut w, &Reply::ok()).await?;
        match receive(&mut r, &plan, &staging.dir, |_| {}).await.and_then(|_| staging.commit(&dest, &plan.tops)) {
            Ok(p) => {
                write_frame(&mut w, &Reply::ok()).await?;
                Ok(p)
            }
            Err(e) => {
                let _ = write_frame(&mut w, &Reply::err(e.to_string())).await;
                Err(e)
            }
        }
    }

    fn no_partials(d: &Path) -> bool {
        std::fs::read_dir(d).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(crate::safety::PARTIAL_PREFIX))
    }

    fn header(items: Vec<Item>) -> Header {
        Header { sender_id: "x".into(), sender_name: "Tester".into(), items }
    }

    #[tokio::test]
    async fn roundtrip_files_and_folder() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), "hello").unwrap();
        std::fs::write(dst.path().join("a.txt"), "existing").unwrap();
        let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::create_dir_all(src.path().join("Proj/sub/empty")).unwrap();
        std::fs::write(src.path().join("Proj/sub/big.bin"), &big).unwrap();
        std::fs::write(src.path().join("Proj/.DS_Store"), "junk").unwrap();

        let entries = scan(&[src.path().join("a.txt"), src.path().join("Proj")]).unwrap();
        let (c, s) = tokio::io::duplex(64 * 1024);
        let dpath = dst.path().to_path_buf();
        let server = tokio::spawn(serve(s, dpath));
        let (mut cr, mut cw) = tokio::io::split(c);
        let h = header(entries.iter().map(|e| e.0.clone()).collect());
        send_stream(&mut cr, &mut cw, &h, &entries, |_| {}).await.unwrap();
        server.await.unwrap().unwrap();

        assert_eq!(std::fs::read(dst.path().join("a.txt")).unwrap(), b"existing");
        assert_eq!(std::fs::read(dst.path().join("a (1).txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(dst.path().join("Proj/sub/big.bin")).unwrap(), big);
        assert!(dst.path().join("Proj/sub/empty").is_dir());
        assert!(!dst.path().join("Proj/.DS_Store").exists());
        assert!(no_partials(dst.path()));
    }

    #[tokio::test]
    async fn traversal_rejected() {
        let dst = tempfile::tempdir().unwrap();
        let (c, s) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve(s, dst.path().to_path_buf()));
        let (mut cr, mut cw) = tokio::io::split(c);
        let h = header(vec![Item { path: "../../evil.txt".into(), size: 1, dir: false }]);
        let err = send_stream(&mut cr, &mut cw, &h, &[], |_| {}).await.unwrap_err();
        assert!(err.to_string().contains("unsafe path"), "{err}");
        assert!(server.await.unwrap().is_err());
        assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn truncated_and_corrupt_streams_cleaned_up() {
        // sender claims 1000 bytes, sends 10 then disconnects
        let dst = tempfile::tempdir().unwrap();
        let (c, s) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve(s, dst.path().to_path_buf()));
        let (mut cr, mut cw) = tokio::io::split(c);
        write_preamble(&mut cw).await.unwrap();
        write_frame(&mut cw, &header(vec![Item { path: "f.bin".into(), size: 1000, dir: false }])).await.unwrap();
        let rep: Reply = read_frame(&mut cr, MAX_REPLY).await.unwrap();
        assert!(rep.ok);
        cw.write_all(&[1u8; 10]).await.unwrap();
        drop(cw);
        drop(cr);
        assert!(server.await.unwrap().is_err());
        assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);

        // wrong checksum
        let (c, s) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve(s, dst.path().to_path_buf()));
        let (mut cr, mut cw) = tokio::io::split(c);
        write_preamble(&mut cw).await.unwrap();
        write_frame(&mut cw, &header(vec![Item { path: "f.bin".into(), size: 4, dir: false }])).await.unwrap();
        let _: Reply = read_frame(&mut cr, MAX_REPLY).await.unwrap();
        cw.write_all(b"abcd").await.unwrap();
        cw.write_all(&[0u8; 32]).await.unwrap();
        let fin: Reply = read_frame(&mut cr, MAX_REPLY).await.unwrap();
        assert!(!fin.ok && fin.reason.contains("checksum"));
        assert!(server.await.unwrap().is_err());
        assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn bad_preamble_and_oversize_header() {
        let (c, s) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve(s, std::env::temp_dir()));
        let (_cr, mut cw) = tokio::io::split(c);
        cw.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        assert!(server.await.unwrap().is_err());

        let (c, s) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve(s, std::env::temp_dir()));
        let (_cr, mut cw) = tokio::io::split(c);
        write_preamble(&mut cw).await.unwrap();
        cw.write_all(&(MAX_HEADER + 1).to_be_bytes()).await.unwrap();
        let e = server.await.unwrap().unwrap_err();
        assert!(e.to_string().contains("too large"));
    }

    #[test]
    fn identity_and_tls_pinning() {
        let d = tempfile::tempdir().unwrap();
        let a = crate::tls::Identity::load_or_create(d.path()).unwrap();
        let b = crate::tls::Identity::load_or_create(d.path()).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint, "identity persists");
        assert!(a.server_config().is_ok());
        assert!(crate::tls::client_config(&a.fingerprint).is_ok());
    }

    #[tokio::test]
    async fn tls_pin_mismatch_fails() {
        let d = tempfile::tempdir().unwrap();
        let id = crate::tls::Identity::load_or_create(d.path()).unwrap();
        let acc = TlsAcceptor::from(id.server_config().unwrap());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((t, _)) = l.accept().await {
                let acc = acc.clone();
                tokio::spawn(async move { let _ = acc.accept(t).await; });
            }
        });
        let good = tokio_rustls::TlsConnector::from(crate::tls::client_config(&id.fingerprint).unwrap());
        let t = TcpStream::connect(addr).await.unwrap();
        assert!(good.connect(crate::tls::server_name(), t).await.is_ok());
        let bad = tokio_rustls::TlsConnector::from(crate::tls::client_config(&"0".repeat(64)).unwrap());
        let t = TcpStream::connect(addr).await.unwrap();
        assert!(bad.connect(crate::tls::server_name(), t).await.is_err());
    }
}
