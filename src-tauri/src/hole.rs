//! The floating black-hole window: lives on the desktop layer, behind every app window.

use crate::core::Core;
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, LogicalPosition, LogicalSize, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

pub const COMPACT: f64 = 132.0;
pub const EXPANDED: f64 = 400.0;

#[derive(Serialize, Clone)]
pub struct Layout {
    pub size: f64,
    pub cx: f64,
    pub cy: f64,
    pub expanded: bool,
}

pub fn compact_layout() -> Layout {
    Layout { size: COMPACT, cx: COMPACT / 2.0, cy: COMPACT / 2.0, expanded: false }
}

pub fn create(app: &AppHandle, core: &Arc<Core>) -> tauri::Result<WebviewWindow> {
    let s = core.settings();
    let pos = match (s.hole_x, s.hole_y) {
        (Some(x), Some(y)) if on_some_monitor(app, x, y) => (x, y),
        _ => default_position(app),
    };
    core.update_settings(|s| {
        s.hole_x = Some(pos.0);
        s.hole_y = Some(pos.1);
    });
    // Created visible and already in place: on Windows, wry hooks drag-and-drop into the
    // WebView2 child windows that exist at creation; a hidden window can miss them (=> 🚫 cursor).
    let b = WebviewWindowBuilder::new(app, "hole", WebviewUrl::App("hole.html".into()))
        .title("Wormhole")
        .inner_size(COMPACT, COMPACT)
        .decorations(false)
        .transparent(true)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .skip_taskbar(true)
        .shadow(false)
        .focused(false)
        .position(pos.0, pos.1)
        .visible(true);
    #[cfg(windows)]
    let b = b.always_on_bottom(true);
    #[cfg(target_os = "macos")]
    let b = b.visible_on_all_workspaces(true);
    let w = b.build()?;
    pin_to_desktop(&w);
    if !s.hole_visible {
        w.hide()?;
    }
    Ok(w)
}

fn monitors_logical(app: &AppHandle) -> Vec<(f64, f64, f64, f64)> {
    app.available_monitors()
        .unwrap_or_default()
        .iter()
        .map(|m| {
            let sf = m.scale_factor();
            let p = m.position().to_logical::<f64>(sf);
            let z = m.size().to_logical::<f64>(sf);
            (p.x, p.y, z.width, z.height)
        })
        .collect()
}

fn on_some_monitor(app: &AppHandle, x: f64, y: f64) -> bool {
    let (cx, cy) = (x + COMPACT / 2.0, y + COMPACT / 2.0);
    monitors_logical(app).iter().any(|(mx, my, mw, mh)| cx >= *mx && cy >= *my && cx < mx + mw && cy < my + mh)
}

fn default_position(app: &AppHandle) -> (f64, f64) {
    let m = app.primary_monitor().ok().flatten();
    match m {
        Some(m) => {
            let sf = m.scale_factor();
            let p = m.position().to_logical::<f64>(sf);
            let z = m.size().to_logical::<f64>(sf);
            (p.x + z.width - COMPACT - 48.0, p.y + z.height - COMPACT - 140.0)
        }
        None => (200.0, 200.0),
    }
}

/// Grow around the hole while a drag hovers (room for device orbs), shrink back after.
pub fn set_expanded(app: &AppHandle, core: &Arc<Core>, expand: bool) -> tauri::Result<Layout> {
    let Some(w) = app.get_webview_window("hole") else { return Ok(compact_layout()) };
    let s = core.settings();
    let (hx, hy) = (s.hole_x.unwrap_or(0.0), s.hole_y.unwrap_or(0.0));
    if !expand {
        if core.expanded.swap(false, Ordering::SeqCst) {
            w.set_size(LogicalSize::new(COMPACT, COMPACT))?;
            w.set_position(LogicalPosition::new(hx, hy))?;
        }
        return Ok(compact_layout());
    }
    let (cx, cy) = (hx + COMPACT / 2.0, hy + COMPACT / 2.0);
    let mut nx = cx - EXPANDED / 2.0;
    let mut ny = cy - EXPANDED / 2.0;
    // keep the expanded window on the hole's monitor; hole stays put, orbs shift
    if let Some((mx, my, mw, mh)) = monitors_logical(app).into_iter().find(|(mx, my, mw, mh)| cx >= *mx && cy >= *my && cx < mx + mw && cy < my + mh) {
        nx = nx.clamp(mx, (mx + mw - EXPANDED).max(mx));
        ny = ny.clamp(my, (my + mh - EXPANDED).max(my));
    }
    core.expanded.store(true, Ordering::SeqCst);
    w.set_size(LogicalSize::new(EXPANDED, EXPANDED))?;
    w.set_position(LogicalPosition::new(nx, ny))?;
    Ok(Layout { size: EXPANDED, cx: cx - nx, cy: cy - ny, expanded: true })
}

/// Called on window Moved: remember where the user put the hole.
pub fn on_moved(core: &Arc<Core>, w: &tauri::Window, pos: tauri::PhysicalPosition<i32>) {
    if core.expanded.load(Ordering::SeqCst) {
        return;
    }
    let sf = w.scale_factor().unwrap_or(1.0);
    let p = pos.to_logical::<f64>(sf);
    core.update_settings_lazy(|s| {
        s.hole_x = Some(p.x);
        s.hole_y = Some(p.y);
    });
}

#[cfg(target_os = "macos")]
pub fn pin_to_desktop(w: &WebviewWindow) {
    use objc2::msg_send;
    use objc2::runtime::AnyObject;
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGWindowLevelForKey(key: i32) -> i32;
    }
    const DESKTOP_ICON_LEVEL_KEY: i32 = 18;
    // canJoinAllSpaces | stationary | ignoresCycle
    const BEHAVIOR: usize = (1 << 0) | (1 << 4) | (1 << 6);
    let win = w.clone();
    let _ = w.run_on_main_thread(move || {
        if let Ok(ptr) = win.ns_window() {
            unsafe {
                let obj = &*(ptr as *const AnyObject);
                let level = CGWindowLevelForKey(DESKTOP_ICON_LEVEL_KEY) as isize + 1;
                let _: () = msg_send![obj, setLevel: level];
                let _: () = msg_send![obj, setCollectionBehavior: BEHAVIOR];
                let _: () = msg_send![obj, setHidesOnDeactivate: false];
            }
        }
    });
}

#[cfg(not(target_os = "macos"))]
pub fn pin_to_desktop(_w: &WebviewWindow) {
    // Windows: `always_on_bottom` (tao forces HWND_BOTTOM on every WM_WINDOWPOSCHANGING).
}
