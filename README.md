# Wormhole

Drop files to your other computers on the same network. A little black hole lives on your desktop (behind your windows, like a desktop icon). Drag a file onto it, nearby computers running Wormhole orbit around it — drop on one and the file lands on that computer's Desktop with a notification.

macOS + Windows. Built with Tauri 2 + Rust.

## Install

Download from the latest GitHub Actions run (Actions → build → Artifacts) or from Releases (tagged `v*`).

- **macOS** (`.dmg`): drag to Applications. App is ad-hoc signed, not notarized: first launch → right-click → Open (or System Settings → Privacy & Security → Open Anyway). Click **Allow** when asked about local network access.
- **Windows** (`*-setup.exe`): SmartScreen → More info → Run anyway. Installer asks for admin once to add a firewall rule.

First launch opens a setup window: name the computer, check permissions, enable start at login.

## Use

- Drag files/folders onto the hole → drop on a device orb (or on the hole itself if there's only one device).
- During a send, hover the device orb and click ✕ to cancel.
- Received transfers can be cancelled from the menu bar / tray icon (or right-click the hole).
- Drag the hole to move it. Right-click for the menu: show/hide, pause receiving, settings, quit.
- Hole is on the desktop layer — use Show Desktop (macOS: F11 / spread gesture; Windows: Win+D) or just an uncovered patch of desktop.

## Security model

- **LAN only**: server drops connections from anything but private/link-local addresses. Windows firewall rule allows only `Wormhole.exe`, only on **Private** networks, only from the **local subnet**. Public networks are not allowed by design.
- **Encrypted**: TLS 1.3. Each device has its own key; senders pin the receiver's certificate fingerprint advertised via mDNS.
- **One job**: the only endpoint accepts files. No browsing, no commands, nothing else exposed. Pause receiving → port closed and device unadvertised.
- **Safe writes**: names sanitized (no `..`, absolute paths, reserved Windows names, control chars), files never overwrite (`name (1).ext`), symlinks never created or followed, free space checked, SHA-256 verified per file.
- **Atomic**: data goes to a hidden `.wormhole-partial-*` folder on the Desktop and is moved into place only when everything arrived intact. Cancel, disconnect, 30 s stall, checksum mismatch or crash → partial data deleted (crash leftovers swept on next launch).
- **Marked untrusted**: received files get macOS quarantine / Windows Mark-of-the-Web, so the OS warns before running them.
- Limits: 4 concurrent incoming connections, 2 per IP, handshake/header timeouts.

Ports: TCP 47474 (transfers), UDP 5353 (mDNS).

## Develop

```sh
npm install
npm run tauri dev                       # run
cargo test --manifest-path src-tauri/Cargo.toml
WORMHOLE_PROFILE=b ./src-tauri/target/debug/wormhole   # 2nd independent instance on same machine
cargo run --manifest-path src-tauri/Cargo.toml --example send -- <ip:port> <fingerprint> <file>
```

Layout: `src/` (hole canvas UI, setup page), `src-tauri/src/` — `server.rs` receive, `client.rs` send, `protocol.rs` wire format, `safety.rs` sanitizing/staging/LAN filter, `tls.rs` identity + pinning, `discovery.rs` mDNS, `hole.rs` desktop-layer window, `setup.rs` permission checks, `tray.rs` menu.
