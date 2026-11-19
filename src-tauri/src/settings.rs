use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Settings {
    pub device_id: String,
    pub device_name: String,
    pub receiving: bool,
    pub hole_visible: bool,
    pub hole_x: Option<f64>,
    pub hole_y: Option<f64>,
    pub onboarded: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            device_id: uuid::Uuid::new_v4().simple().to_string(),
            device_name: default_name(),
            receiving: true,
            hole_visible: true,
            hole_x: None,
            hole_y: None,
            onboarded: false,
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Self {
        let s = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
            .unwrap_or_default();
        if !path.exists() {
            s.save(path);
        }
        s
    }

    pub fn save(&self, path: &Path) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("tmp");
        if let Ok(data) = serde_json::to_vec_pretty(self) {
            if std::fs::write(&tmp, data).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

pub fn clean_name(n: &str) -> String {
    let n: String = n.chars().filter(|c| !c.is_control()).take(48).collect();
    let n = n.trim().to_string();
    if n.is_empty() {
        "Wormhole device".into()
    } else {
        n
    }
}

fn default_name() -> String {
    #[cfg(target_os = "macos")]
    if let Ok(o) = std::process::Command::new("scutil").args(["--get", "ComputerName"]).output() {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if o.status.success() && !s.is_empty() {
            return clean_name(&s);
        }
    }
    let h = hostname::get().map(|h| h.to_string_lossy().to_string()).unwrap_or_default();
    clean_name(h.trim_end_matches(".local"))
}
