#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod client;
mod core;
mod discovery;
mod hole;
mod protocol;
mod safety;
mod server;
mod settings;
mod setup;
mod tls;
mod tray;

use crate::core::{set_receiving, Core, TransferView};
use crate::discovery::Peer;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

type CoreState<'a> = State<'a, Arc<Core>>;

#[derive(Serialize)]
struct HoleState {
    device_name: String,
    peers: Vec<Peer>,
    transfers: Vec<TransferView>,
}

#[tauri::command]
fn hole_state(core: CoreState) -> HoleState {
    HoleState { device_name: core.settings().device_name, peers: core.peer_list(), transfers: core.active_transfers() }
}

#[tauri::command]
fn hole_expand(app: AppHandle, core: CoreState, expand: bool) -> Result<hole::Layout, String> {
    hole::set_expanded(&app, &core, expand).map_err(|e| e.to_string())
}

#[tauri::command]
fn send_files(core: CoreState, peer_id: String, paths: Vec<String>) -> Result<(), String> {
    let peer = core.find_peer(&peer_id).ok_or("That device is no longer available")?;
    let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    if paths.is_empty() {
        return Err("Nothing to send".into());
    }
    client::spawn_send(core.inner().clone(), peer, paths);
    Ok(())
}

#[tauri::command]
fn cancel_transfer(core: CoreState, id: u64) {
    core.cancel_transfer(id);
}

#[tauri::command]
fn show_menu(app: AppHandle, window: tauri::Window) {
    if let Ok(m) = tray::build_menu(&app) {
        let _ = window.popup_menu(&m);
    }
}

#[derive(Serialize)]
struct SetupState {
    platform: &'static str,
    device_name: String,
    autostart: bool,
    onboarded: bool,
    checks: Vec<setup::Check>,
}

#[tauri::command]
async fn setup_state(app: AppHandle, core: CoreState<'_>) -> Result<SetupState, String> {
    let c = core.inner().clone();
    let checks = tauri::async_runtime::spawn_blocking(move || setup::checks(&c)).await.map_err(|e| e.to_string())?;
    let s = core.settings();
    Ok(SetupState {
        platform: std::env::consts::OS,
        device_name: s.device_name,
        autostart: app.autolaunch().is_enabled().unwrap_or(false),
        onboarded: s.onboarded,
        checks,
    })
}

#[tauri::command]
fn setup_action(core: CoreState, action: String) {
    setup::run_action(&core, &action);
}

#[tauri::command]
async fn finish_setup(app: AppHandle, core: CoreState<'_>, name: String, autostart: bool) -> Result<(), String> {
    let name = settings::clean_name(&name);
    let changed = core.settings().device_name != name;
    core.update_settings(|s| {
        s.device_name = name;
        s.onboarded = true;
        s.hole_visible = true;
    });
    let al = app.autolaunch();
    let _ = if autostart { al.enable() } else { al.disable() };
    if changed && core.settings().receiving {
        set_receiving(core.inner().clone(), true).await; // re-advertise new name
    }
    if let Some(h) = app.get_webview_window("hole") {
        let _ = h.show();
    }
    if let Some(w) = app.get_webview_window("setup") {
        let _ = w.close();
    }
    tray::refresh(&app);
    Ok(())
}

fn on_menu(app: &AppHandle, id: &str) {
    let core = app.state::<Arc<Core>>().inner().clone();
    match id {
        "show_hole" => {
            let vis = !core.settings().hole_visible;
            core.update_settings(|s| s.hole_visible = vis);
            if let Some(w) = app.get_webview_window("hole") {
                let _ = if vis { w.show() } else { w.hide() };
            }
        }
        "receiving" => {
            let on = !core.settings().receiving;
            core.update_settings(|s| s.receiving = on);
            tauri::async_runtime::spawn(set_receiving(core.clone(), on));
        }
        "open_desktop" => {
            if let Some(d) = dirs::desktop_dir() {
                setup::open_target(&d.to_string_lossy());
            }
        }
        "autostart" => {
            let al = app.autolaunch();
            let _ = if al.is_enabled().unwrap_or(false) { al.disable() } else { al.enable() };
        }
        "settings" => setup::open_window(app),
        "quit" => {
            core.discovery.unregister(); // say goodbye so peers drop us right away
            app.exit(0);
        }
        other => {
            if let Some(id) = other.strip_prefix("cancel:").and_then(|n| n.parse().ok()) {
                core.cancel_transfer(id);
            }
        }
    }
    tray::refresh(app);
}

fn main() {
    // WORMHOLE_PROFILE=b runs a second, independent instance (own identity/settings, random port) for testing.
    let profile = std::env::var("WORMHOLE_PROFILE").ok().filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric()));

    let mut builder = tauri::Builder::default();
    if profile.is_none() {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| setup::open_window(app)));
    }
    let app = builder
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, None))
        .invoke_handler(tauri::generate_handler![
            hole_state,
            hole_expand,
            send_files,
            cancel_transfer,
            show_menu,
            setup_state,
            setup_action,
            finish_setup
        ])
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            let mut data = app.path().app_data_dir()?;
            if let Some(p) = &profile {
                data = data.join(format!("profile-{p}"));
            }
            let identity = tls::Identity::load_or_create(&data)?;
            let settings_path = data.join("settings.json");
            let settings = settings::Settings::load(&settings_path);
            let port = if profile.is_some() { 0 } else { 47474 };
            let core = Arc::new(Core::new(app.handle().clone(), identity, settings, settings_path, port)?);
            app.manage(core.clone());

            if let Some(d) = dirs::desktop_dir() {
                safety::sweep_partials(&d);
            }
            core.discovery.browse(core.clone())?;
            if core.settings().receiving {
                tauri::async_runtime::spawn(set_receiving(core.clone(), true));
            }
            tray::create(app.handle())?;
            app.on_menu_event(|app, e| on_menu(app, e.id().as_ref()));
            hole::create(app.handle(), &core)?;
            if !core.settings().onboarded {
                setup::open_window(app.handle());
            }
            #[cfg(windows)]
            {
                let c = core.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    if setup::network_is_public() {
                        c.notify(
                            "Wormhole can't receive on a Public network",
                            "Windows has this network set to Public. Set it to Private to receive files (Wormhole → Settings).",
                        );
                    }
                });
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "hole" {
                if let WindowEvent::Moved(pos) = event {
                    let core = window.app_handle().state::<Arc<Core>>().inner().clone();
                    hole::on_moved(&core, window, *pos);
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Wormhole");

    app.run(|_app, event| {
        // Closing the settings window must not quit the app.
        if let RunEvent::ExitRequested { api, code: None, .. } = event {
            api.prevent_exit();
        }
    });
}
