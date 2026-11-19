//! Sending side.

use crate::core::Core;
use crate::discovery::Peer;
use crate::protocol::*;
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const UNREACHABLE: &str = "Can't reach this device";
const JUNK: &[&str] = &[".DS_Store", "Thumbs.db", "desktop.ini", ".localized"];

pub type Entry = (Item, Option<PathBuf>);

pub fn spawn_send(core: Arc<Core>, peer: Peer, paths: Vec<PathBuf>) {
    tauri::async_runtime::spawn(async move {
        let entries = match tokio::task::spawn_blocking(move || scan(&paths)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return core.notify("Couldn't send", &e.to_string()),
            Err(e) => return core.notify("Couldn't send", &e.to_string()),
        };
        let total: u64 = entries.iter().filter(|e| !e.0.dir).map(|e| e.0.size).sum();
        let (id, token) = core.begin_transfer(true, peer.id.clone(), peer.name.clone(), display_name(&entries), total);
        let res = tokio::select! {
            r = run(&core, id, &peer, &entries) => r,
            _ = token.cancelled() => Err(anyhow!("cancelled")),
        };
        match res {
            Ok(()) => core.end_transfer(id, "done", String::new()),
            Err(e) => {
                let msg = e.to_string();
                let state = if msg == "cancelled" { "cancelled" } else { "failed" };
                if state == "failed" {
                    let body = if msg == UNREACHABLE {
                        "Make sure Wormhole is running there. On Windows, the network must be set to Private (see Wormhole → Settings on that PC).".to_string()
                    } else {
                        msg.clone()
                    };
                    core.notify(&format!("Couldn't send to {}", peer.name), &body);
                }
                core.end_transfer(id, state, msg);
            }
        }
    });
}

fn display_name(entries: &[Entry]) -> String {
    let tops: HashSet<&str> = entries.iter().map(|e| e.0.path.split('/').next().unwrap_or("")).collect();
    if tops.len() == 1 {
        tops.into_iter().next().unwrap().to_string()
    } else {
        format!("{} items", tops.len())
    }
}

/// Build the item list. Folders are walked without following symlinks.
pub fn scan(paths: &[PathBuf]) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut used = HashSet::new();
    for p in paths {
        let meta = std::fs::metadata(p)?;
        let base = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "Untitled".into());
        let mut name = base.clone();
        let mut n = 1;
        while !used.insert(name.to_lowercase()) {
            name = format!("{base} ({n})");
            n += 1;
        }
        if meta.is_file() {
            out.push((Item { path: name, size: meta.len(), dir: false }, Some(p.clone())));
        } else if meta.is_dir() {
            out.push((Item { path: name.clone(), size: 0, dir: true }, None));
            for e in walkdir::WalkDir::new(p).min_depth(1).follow_links(false).sort_by_file_name() {
                let e = e?;
                let fname = e.file_name().to_string_lossy();
                if JUNK.contains(&fname.as_ref()) {
                    continue;
                }
                let rel = e.path().strip_prefix(p)?;
                let path = rel_string(&name, rel);
                let ft = e.file_type();
                if ft.is_dir() {
                    out.push((Item { path, size: 0, dir: true }, None));
                } else if ft.is_file() {
                    out.push((Item { path, size: e.metadata()?.len(), dir: false }, Some(e.path().to_path_buf())));
                }
            }
        }
    }
    if out.is_empty() {
        bail!("Nothing to send");
    }
    if out.len() > MAX_ITEMS {
        bail!("Too many files (max {MAX_ITEMS})");
    }
    Ok(out)
}

fn rel_string(top: &str, rel: &Path) -> String {
    let mut s = top.to_string();
    for c in rel.components() {
        s.push('/');
        s.push_str(&c.as_os_str().to_string_lossy());
    }
    s
}

async fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream> {
    for a in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => eprintln!("connect {a}: {e}"),
            Err(_) => eprintln!("connect {a}: timed out"),
        }
    }
    Err(anyhow!("{UNREACHABLE}"))
}

async fn run(core: &Core, id: u64, peer: &Peer, entries: &[Entry]) -> Result<()> {
    let tcp = connect_any(&peer.addrs).await?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(crate::tls::client_config(&peer.fingerprint)?);
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(crate::tls::server_name(), tcp))
        .await
        .map_err(|_| anyhow!("secure connection timed out"))??;
    let (mut r, mut w) = tokio::io::split(tls);
    let s = core.settings();
    let header = Header { sender_id: s.device_id, sender_name: s.device_name, items: entries.iter().map(|e| e.0.clone()).collect() };
    send_stream(&mut r, &mut w, &header, entries, |done| core.progress(id, done)).await
}

/// Protocol body, generic so tests can run it over an in-memory pipe.
pub async fn send_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    header: &Header,
    entries: &[Entry],
    progress: impl Fn(u64),
) -> Result<()> {
    write_preamble(w).await?;
    write_frame(w, header).await?;
    let reply: Reply = read_frame(r, MAX_REPLY).await?;
    if !reply.ok {
        bail!("{}", reply.reason);
    }
    let body = async {
        use tokio::io::AsyncWriteExt;
        let mut buf = vec![0u8; CHUNK];
        let mut done = 0u64;
        for (item, src) in entries {
            let Some(src) = src else { continue };
            let mut f = tokio::fs::File::open(src).await?;
            let mut hasher = Sha256::new();
            let mut left = item.size;
            while left > 0 {
                let n = left.min(CHUNK as u64) as usize;
                let got = f.read(&mut buf[..n]).await?;
                if got == 0 {
                    bail!("{} changed while sending", item.path);
                }
                hasher.update(&buf[..got]);
                timed(w.write_all(&buf[..got])).await?;
                left -= got as u64;
                done += got as u64;
                progress(done);
            }
            timed(w.write_all(&hasher.finalize())).await?;
        }
        timed(w.flush()).await?;
        Ok(())
    };
    let sent: Result<()> = body.await;
    // Final reply: on success it's the receiver's verdict; on a write error the
    // receiver may have told us why (e.g. it cancelled).
    let fin = tokio::time::timeout(if sent.is_ok() { STALL } else { Duration::from_secs(2) }, read_frame::<_, Reply>(r, MAX_REPLY)).await;
    match (sent, fin) {
        (_, Ok(Ok(rep))) if !rep.ok => bail!("{}", rep.reason),
        (Ok(()), Ok(Ok(_))) => Ok(()),
        (Ok(()), _) => bail!("receiver didn't confirm"),
        (Err(e), _) => Err(e),
    }
}
