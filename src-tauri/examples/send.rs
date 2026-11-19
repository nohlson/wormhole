//! Dev tool: send one file to a running Wormhole without the UI.
//!   cargo run --example send -- <ip:port> <fingerprint> <file>
#[path = "../src/protocol.rs"]
#[allow(dead_code)]
mod protocol;
#[path = "../src/tls.rs"]
#[allow(dead_code)]
mod tls;

use protocol::*;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let (addr, fp, file) = (&a[1], &a[2], std::path::PathBuf::from(&a[3]));
    let data = std::fs::read(&file)?;
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let tls = tokio_rustls::TlsConnector::from(tls::client_config(fp)?).connect(tls::server_name(), tcp).await?;
    let (mut r, mut w) = tokio::io::split(tls);
    write_preamble(&mut w).await?;
    let name = file.file_name().unwrap().to_string_lossy().to_string();
    write_frame(&mut w, &Header { sender_id: "cli".into(), sender_name: "CLI test".into(), items: vec![Item { path: name, size: data.len() as u64, dir: false }] }).await?;
    let rep: Reply = read_frame(&mut r, MAX_REPLY).await?;
    println!("accept: {rep:?}");
    if !rep.ok { return Ok(()); }
    w.write_all(&data).await?;
    w.write_all(&Sha256::digest(&data)).await?;
    w.flush().await?;
    let fin: Reply = read_frame(&mut r, MAX_REPLY).await?;
    println!("final: {fin:?}");
    Ok(())
}
