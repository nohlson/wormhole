//! Wire format (inside TLS):
//!   sender -> "WHOL" | u8 version | frame(Header)
//!   receiver -> frame(Reply)                       (accept / reject)
//!   sender -> for each file item: <size bytes> | 32-byte SHA-256
//!   receiver -> frame(Reply)                       (final result)
//! frame = u32 BE length | JSON

use anyhow::{anyhow, bail, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAGIC: &[u8; 4] = b"WHOL";
pub const VERSION: u8 = 1;
pub const MAX_HEADER: u32 = 16 * 1024 * 1024;
pub const MAX_REPLY: u32 = 64 * 1024;
pub const MAX_ITEMS: usize = 250_000;
/// No progress for this long in either direction => transfer is considered hung.
pub const STALL: Duration = Duration::from_secs(30);
pub const CHUNK: usize = 256 * 1024;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Header {
    pub sender_id: String,
    pub sender_name: String,
    pub items: Vec<Item>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Item {
    /// '/'-separated relative path; first component is the top-level entry.
    pub path: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub dir: bool,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Reply {
    pub ok: bool,
    #[serde(default)]
    pub reason: String,
}

impl Reply {
    pub fn ok() -> Self {
        Self { ok: true, reason: String::new() }
    }
    pub fn err(r: impl Into<String>) -> Self {
        Self { ok: false, reason: r.into() }
    }
}

pub async fn timed<T, F: Future<Output = std::io::Result<T>>>(f: F) -> Result<T> {
    match tokio::time::timeout(STALL, f).await {
        Ok(r) => Ok(r?),
        Err(_) => Err(anyhow!("stalled")),
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, v: &T) -> Result<()> {
    let data = serde_json::to_vec(v)?;
    timed(w.write_all(&(data.len() as u32).to_be_bytes())).await?;
    timed(w.write_all(&data)).await?;
    timed(w.flush()).await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R, max: u32) -> Result<T> {
    let mut len = [0u8; 4];
    timed(r.read_exact(&mut len)).await?;
    let len = u32::from_be_bytes(len);
    if len > max {
        bail!("message too large");
    }
    let mut buf = vec![0u8; len as usize];
    timed(r.read_exact(&mut buf)).await?;
    Ok(serde_json::from_slice(&buf)?)
}

pub async fn write_preamble<W: AsyncWrite + Unpin>(w: &mut W) -> Result<()> {
    timed(w.write_all(MAGIC)).await?;
    timed(w.write_all(&[VERSION])).await?;
    Ok(())
}

pub async fn read_preamble<R: AsyncRead + Unpin>(r: &mut R) -> Result<()> {
    let mut b = [0u8; 5];
    timed(r.read_exact(&mut b)).await?;
    if &b[..4] != MAGIC {
        bail!("not a wormhole client");
    }
    if b[4] != VERSION {
        bail!("unsupported protocol version {}", b[4]);
    }
    Ok(())
}
