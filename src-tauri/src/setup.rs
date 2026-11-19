//! First-run / settings window and the OS permission checks it shows.

use crate::core::Core;
use serde::Serialize;
use std::process::Command;
use std::sync::Arc;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

#[cfg_attr(not(windows), allow(dead_code))]
pub const FIREWALL_RULE: &str = "Wormhole";

#[derive(Serialize)]
pub struct Check {
    pub id: &'static str,
    pub label: &'static str,
    /// Some(true)=good, Some(false)=needs fixing, None=info only
    pub ok: Option<bool>,
    pub detail: String,
    pub action: Option<(&'static str, &'static str)>,
}

pub fn open_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("setup") {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let w = WebviewWindowBuilder::new(app, "setup", WebviewUrl::App("setup.html".into()))
        .title("Wormhole")
        .inner_size(540.0, 820.0)
        .resizable(false)
        .maximizable(false)
        .center()
        .focused(true)
        .build();
    if let Ok(w) = w {
        let _ = w.set_focus();
    }
}

fn cmd(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

/// Open a folder or settings URL with the OS.
pub fn open_target(target: &str) {
    #[cfg(target_os = "macos")]
    let _ = cmd("open").arg(target).spawn();
    #[cfg(windows)]
    let _ = cmd("explorer").arg(target).spawn();
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = cmd("xdg-open").arg(target).spawn();
}

pub fn checks(core: &Arc<Core>) -> Vec<Check> {
    let peers = core.peer_list().len();
    let devices = Check {
        id: "devices",
        label: "Nearby devices",
        ok: if peers > 0 { Some(true) } else { None },
        detail: if peers > 0 {
            format!("Found {peers} device{} running Wormhole.", if peers == 1 { "" } else { "s" })
        } else {
            "None yet. Install Wormhole on your other computer — it'll show up here.".into()
        },
        action: None,
    };
    let notif = Check {
        id: "notifications",
        label: "Notifications",
        ok: None,
        detail: "A notification appears whenever a file lands on your Desktop.".into(),
        action: Some(("test_notification", "Send test")),
    };
    let mut v = platform_checks(core);
    v.push(devices);
    v.push(notif);
    v
}

#[cfg(target_os = "macos")]
fn platform_checks(_core: &Arc<Core>) -> Vec<Check> {
    let fw = cmd("/usr/libexec/ApplicationFirewall/socketfilterfw").arg("--getglobalstate").output();
    let fw_on = fw.map(|o| String::from_utf8_lossy(&o.stdout).contains("enabled")).unwrap_or(false);
    vec![
        Check {
            id: "local_network",
            label: "Local network access",
            ok: None,
            detail: "macOS asks “Allow Wormhole to find devices on local networks?” — click Allow. Missed it? Turn Wormhole on in Privacy & Security → Local Network.".into(),
            action: Some(("open_local_network", "Open Settings")),
        },
        Check {
            id: "firewall",
            label: "Firewall",
            ok: if fw_on { None } else { Some(true) },
            detail: if fw_on {
                "macOS Firewall is on. If asked whether Wormhole may accept incoming connections, click Allow.".into()
            } else {
                "Nothing blocking incoming transfers.".into()
            },
            action: if fw_on { Some(("open_firewall", "Open Settings")) } else { None },
        },
    ]
}

#[cfg(windows)]
fn powershell(script: &str) -> String {
    cmd("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// True when every connected network is Public (Wormhole's firewall rule won't apply).
#[cfg(windows)]
pub fn network_is_public() -> bool {
    let cats = powershell("(Get-NetConnectionProfile | Select-Object -ExpandProperty NetworkCategory) -join ','");
    !cats.is_empty() && !(cats.contains("Private") || cats.contains("Domain"))
}

/// (our allow rule present, enabled inbound block rules for this exe)
#[cfg(windows)]
fn firewall_state() -> (bool, usize) {
    let allow = cmd("netsh")
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={FIREWALL_RULE}")])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default().replace('\'', "''");
    let blocks = powershell(&format!(
        "@(Get-NetFirewallApplicationFilter -Program '{exe}' -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object {{ $_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' }}).Count"
    ))
    .parse()
    .unwrap_or(0);
    (allow, blocks)
}

#[cfg(windows)]
fn platform_checks(_core: &Arc<Core>) -> Vec<Check> {
    let (allow, blocks) = firewall_state();
    let rule = allow && blocks == 0;
    let private = !network_is_public();
    vec![
        Check {
            id: "firewall",
            label: "Windows Firewall",
            ok: Some(rule),
            detail: if rule {
                "Wormhole may receive files from your local network (private networks only).".into()
            } else if blocks > 0 {
                "Windows Firewall has a rule blocking Wormhole (often from a dismissed “Allow access?” prompt). Click Fix to replace it.".into()
            } else {
                "Wormhole needs a firewall rule to receive files. It only allows this app, on private networks, from your local subnet.".into()
            },
            action: if rule { None } else { Some(("fix_firewall", "Fix")) },
        },
        Check {
            id: "network_profile",
            label: "Network type",
            ok: Some(private),
            detail: if private {
                "Your network is Private — good.".into()
            } else {
                "Your network is set to Public. For safety Wormhole only works on Private (home/work) networks. Set this network to Private.".into()
            },
            action: if private { None } else { Some(("open_network_settings", "Open Settings")) },
        },
    ]
}

#[cfg(not(any(target_os = "macos", windows)))]
fn platform_checks(_core: &Arc<Core>) -> Vec<Check> {
    vec![]
}

pub fn run_action(core: &Arc<Core>, action: &str) {
    match action {
        "test_notification" => core.notify("Wormhole is ready", "Files you receive will appear on your Desktop."),
        #[cfg(target_os = "macos")]
        "open_local_network" => open_target("x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"),
        #[cfg(target_os = "macos")]
        "open_firewall" => open_target("x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall"),
        #[cfg(windows)]
        "fix_firewall" => add_firewall_rule(core.preferred_port),
        #[cfg(windows)]
        "open_network_settings" => open_target("ms-settings:network-status"),
        _ => {}
    }
}

/// Elevated (UAC) netsh: allow only this exe, Private profile, local subnet.
#[cfg(windows)]
fn add_firewall_rule(port: u16) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let Ok(exe) = std::env::current_exe() else { return };
    let exe = exe.display().to_string();
    let base = format!("netsh advfirewall firewall add rule name=\"{FIREWALL_RULE}\" dir=in action=allow program=\"{exe}\" profile=private remoteip=localsubnet enable=yes");
    // Remove every rule for this exe first (incl. Windows' auto-created block rules, which beat allow rules).
    let params = format!(
        "/c netsh advfirewall firewall delete rule name=all program=\"{exe}\" & netsh advfirewall firewall delete rule name=\"{FIREWALL_RULE}\" & {base} protocol=TCP localport={port} & {base} protocol=UDP localport=5353"
    );
    let w = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, file, params) = (w("runas"), w("cmd.exe"), w(&params));
    unsafe {
        ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), 0);
    }
}
