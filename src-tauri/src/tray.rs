//! Menu bar / system tray icon and the shared menu (also shown on right-click of the hole).

use crate::core::Core;
use std::sync::Arc;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, Wry};
use tauri_plugin_autostart::ManagerExt;

pub fn build_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let core = app.state::<Arc<Core>>();
    let s = core.settings();
    let m = Menu::new(app)?;
    m.append(&MenuItem::with_id(app, "title", format!("Wormhole · {}", s.device_name), false, None::<&str>)?)?;
    m.append(&PredefinedMenuItem::separator(app)?)?;
    m.append(&CheckMenuItem::with_id(app, "show_hole", "Show on Desktop", true, s.hole_visible, None::<&str>)?)?;
    m.append(&CheckMenuItem::with_id(app, "receiving", "Receive Files", true, s.receiving, None::<&str>)?)?;
    m.append(&MenuItem::with_id(app, "open_desktop", "Open Desktop Folder", true, None::<&str>)?)?;
    let active = core.active_transfers();
    if !active.is_empty() {
        m.append(&PredefinedMenuItem::separator(app)?)?;
        for t in active {
            let pct = if t.total > 0 { t.done * 100 / t.total } else { 0 };
            let arrow = if t.outgoing { "to" } else { "from" };
            let label = format!("Cancel “{}” {} {} ({}%)", t.name, arrow, t.peer_name, pct);
            m.append(&MenuItem::with_id(app, format!("cancel:{}", t.id), label, true, None::<&str>)?)?;
        }
    }
    m.append(&PredefinedMenuItem::separator(app)?)?;
    let auto = app.autolaunch().is_enabled().unwrap_or(false);
    m.append(&CheckMenuItem::with_id(app, "autostart", "Launch at Login", true, auto, None::<&str>)?)?;
    m.append(&MenuItem::with_id(app, "settings", "Settings…", true, None::<&str>)?)?;
    m.append(&PredefinedMenuItem::separator(app)?)?;
    m.append(&MenuItem::with_id(app, "quit", "Quit Wormhole", true, None::<&str>)?)?;
    Ok(m)
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let tray = TrayIconBuilder::with_id("main")
        .icon(tray_icon())
        .tooltip("Wormhole")
        .menu(&build_menu(app)?)
        .show_menu_on_left_click(true);
    #[cfg(target_os = "macos")]
    let tray = tray.icon_as_template(true);
    tray.build(app)?;
    Ok(())
}

pub fn refresh(app: &AppHandle) {
    if let (Some(tray), Ok(menu)) = (app.tray_by_id("main"), build_menu(app)) {
        let _ = tray.set_menu(Some(menu));
    }
}

/// Procedurally drawn ring-with-core icon (template style: black + alpha).
fn tray_icon() -> Image<'static> {
    const S: usize = 44;
    let mut px = vec![0u8; S * S * 4];
    let c = (S as f32 - 1.0) / 2.0;
    for y in 0..S {
        for x in 0..S {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            // outer ring 15..19, inner dot r<6, soft edges
            let ring = (1.0 - ((d - 17.0).abs() - 2.0).clamp(0.0, 1.0)).max(0.0);
            let dot = (6.5 - d).clamp(0.0, 1.0);
            let a = ring.max(dot);
            let i = (y * S + x) * 4;
            #[cfg(target_os = "macos")]
            let rgb = 0u8;
            #[cfg(not(target_os = "macos"))]
            let rgb = 255u8;
            px[i] = rgb;
            px[i + 1] = rgb;
            px[i + 2] = rgb;
            px[i + 3] = (a * 255.0) as u8;
        }
    }
    Image::new_owned(px, S as u32, S as u32)
}
