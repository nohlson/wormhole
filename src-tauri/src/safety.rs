//! Everything that protects the receiving machine: path sanitizing, staging/cleanup,
//! LAN-only address filtering and marking received files as untrusted.

use anyhow::{bail, Result};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const PARTIAL_PREFIX: &str = ".wormhole-partial-";
const MAX_COMPONENT_BYTES: usize = 200;
const MAX_DEPTH: usize = 64;
const MAX_PATH_BYTES: usize = 4096;

/// Only accept connections from private / link-local ranges (plus loopback).
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_lan_ip(IpAddr::V4(v4));
            }
            let s0 = v6.segments()[0];
            v6.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    }
}

/// Make one path component safe on every OS we support.
pub fn sanitize_component(name: &str) -> String {
    let mut s: String = name
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c => c,
        })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    let s2 = s.trim_start().to_string();
    s = s2;
    if s.is_empty() {
        s = "_".into();
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved || s.starts_with(PARTIAL_PREFIX) {
        s.insert(0, '_');
    }
    if s.len() > MAX_COMPONENT_BYTES {
        let mut cut = MAX_COMPONENT_BYTES;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// Turn a sender supplied '/'-separated relative path into a safe relative PathBuf.
/// Traversal, absolute paths and empty components are rejected outright.
pub fn sanitize_rel_path(p: &str) -> Result<PathBuf> {
    if p.is_empty() || p.len() > MAX_PATH_BYTES {
        bail!("invalid path length");
    }
    let mut out = PathBuf::new();
    for (i, comp) in p.split('/').enumerate() {
        if i >= MAX_DEPTH {
            bail!("path too deep");
        }
        if comp.is_empty() || comp == "." || comp == ".." {
            bail!("unsafe path: {p}");
        }
        let clean = sanitize_component(comp);
        if clean == ".." || clean == "." {
            bail!("unsafe path: {p}");
        }
        out.push(clean);
    }
    // Defense in depth: result must be purely relative normal components.
    if !out.components().all(|c| matches!(c, std::path::Component::Normal(_))) {
        bail!("unsafe path: {p}");
    }
    Ok(out)
}

/// `name`, `name (1).ext`, `name (2).ext` ... whichever doesn't exist yet in `dir`.
pub fn unique_dest(dir: &Path, name: &str, is_dir: bool) -> PathBuf {
    let first = dir.join(name);
    if first.symlink_metadata().is_err() {
        return first;
    }
    let (stem, ext) = match (is_dir, name.rfind('.')) {
        (false, Some(i)) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 1.. {
        let cand = dir.join(format!("{stem} ({n}){ext}"));
        if cand.symlink_metadata().is_err() {
            return cand;
        }
    }
    unreachable!()
}

/// Hidden temp dir next to the destination. Deleted on drop unless committed,
/// so any error, cancel, disconnect or panic leaves nothing half-written behind.
pub struct Staging {
    pub dir: PathBuf,
    committed: bool,
}

impl Staging {
    pub fn new(parent: &Path) -> Result<Self> {
        let dir = parent.join(format!("{PARTIAL_PREFIX}{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir)?;
        hide(&dir);
        Ok(Self { dir, committed: false })
    }

    /// Move each top-level entry onto `dest` with collision-free names.
    pub fn commit(mut self, dest: &Path, tops: &[(String, bool)]) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for (name, is_dir) in tops {
            let target = unique_dest(dest, name, *is_dir);
            std::fs::rename(self.dir.join(name), &target)?;
            out.push(target);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
        self.committed = true;
        Ok(out)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Remove leftovers from crashes / power loss.
pub fn sweep_partials(dir: &Path) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(PARTIAL_PREFIX) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

#[cfg(windows)]
fn hide(p: &Path) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("attrib")
        .arg("+h")
        .arg(p)
        .creation_flags(0x0800_0000)
        .status();
}
#[cfg(not(windows))]
fn hide(_: &Path) {}

/// Tag a received file as coming from another machine so the OS warns before
/// running it (Gatekeeper quarantine on macOS, Mark-of-the-Web on Windows).
pub fn mark_untrusted(p: &Path) {
    #[cfg(target_os = "macos")]
    {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = xattr::set(p, "com.apple.quarantine", format!("0081;{ts:08x};Wormhole;").as_bytes());
    }
    #[cfg(windows)]
    {
        let mut ads = p.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        let _ = std::fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = p;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_filter() {
        for ok in ["192.168.1.5", "10.0.0.1", "172.20.1.1", "169.254.3.3", "127.0.0.1", "fe80::1", "fd00::5", "::ffff:192.168.0.2"] {
            assert!(is_lan_ip(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["8.8.8.8", "100.64.0.1", "172.32.0.1", "2001:db8::1", "::ffff:1.1.1.1"] {
            assert!(!is_lan_ip(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn components() {
        assert_eq!(sanitize_component("a<b>:c?.txt"), "a_b__c_.txt");
        assert_eq!(sanitize_component("CON"), "_CON");
        assert_eq!(sanitize_component("com1.txt"), "_com1.txt");
        assert_eq!(sanitize_component("console.txt"), "console.txt");
        assert_eq!(sanitize_component("trail. . "), "trail");
        assert_eq!(sanitize_component("\u{0}\u{7}"), "_");
        assert_eq!(sanitize_component(".wormhole-partial-x"), "_.wormhole-partial-x");
        assert!(sanitize_component(&"é".repeat(300)).len() <= 200);
    }

    #[test]
    fn rel_paths() {
        assert_eq!(sanitize_rel_path("a/b/c.txt").unwrap(), PathBuf::from("a").join("b").join("c.txt"));
        for bad in ["", "../x", "a/../../x", "a//b", "/etc/passwd", "./a", "a/.."] {
            assert!(sanitize_rel_path(bad).is_err(), "{bad}");
        }
        // backslashes and drive letters become harmless names
        let p = sanitize_rel_path("..\\..\\x").unwrap();
        assert_eq!(p.components().count(), 1);
        let p = sanitize_rel_path("C:\\Windows").unwrap();
        assert_eq!(p, PathBuf::from("C__Windows"));
    }

    #[test]
    fn unique_names_and_staging() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("a.txt"), "x").unwrap();
        std::fs::write(t.path().join("a (1).txt"), "x").unwrap();
        assert_eq!(unique_dest(t.path(), "a.txt", false), t.path().join("a (2).txt"));
        assert_eq!(unique_dest(t.path(), "b", true), t.path().join("b"));

        let s = Staging::new(t.path()).unwrap();
        let sd = s.dir.clone();
        std::fs::write(sd.join("f"), "x").unwrap();
        drop(s);
        assert!(!sd.exists(), "uncommitted staging must be removed");

        let s = Staging::new(t.path()).unwrap();
        std::fs::write(s.dir.join("a.txt"), "y").unwrap();
        let out = s.commit(t.path(), &[("a.txt".into(), false)]).unwrap();
        assert_eq!(out[0], t.path().join("a (2).txt"));

        std::fs::create_dir(t.path().join(format!("{PARTIAL_PREFIX}old"))).unwrap();
        sweep_partials(t.path());
        assert!(std::fs::read_dir(t.path()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(PARTIAL_PREFIX)));
    }
}
