//! Persisted TUI settings (XDG `volcrypt/settings.json`).

use std::path::PathBuf;

use super::App;

fn settings_config_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("volcrypt").join("settings.json"))
}

pub(super) fn load_persisted_settings(app: &mut App<'_>, explicit_crypttab: bool) {
    let Some(path) = settings_config_path() else {
        return;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    if !explicit_crypttab {
        if let Some(v) = value.get("crypttab_path").and_then(|v| v.as_str()) {
            app.ctx.crypttab_path = PathBuf::from(v);
        }
    }
    if let Some(v) = value.get("target_unlock_secs").and_then(|v| v.as_f64()) {
        app.settings.target_unlock_secs = v;
    }
    if let Some(v) = value.get("worker_count").and_then(|v| v.as_u64()) {
        app.ctx.workers = (v as usize).max(1);
    }
    if let Some(v) = value.get("df_units").and_then(|v| v.as_str()) {
        app.ctx.df_human = v == "human";
    }
    if let Some(v) = value.get("color").and_then(|v| v.as_bool()) {
        app.settings.color = v;
    }
}

pub(super) fn save_persisted_settings(app: &App<'_>) {
    let Some(path) = settings_config_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let value = serde_json::json!({
        "crypttab_path": app.ctx.crypttab_path.to_string_lossy(),
        "target_unlock_secs": app.settings.target_unlock_secs,
        "worker_count": app.ctx.workers,
        "df_units": if app.ctx.df_human { "human" } else { "bytes" },
        "color": app.settings.color,
    });
    let _ = std::fs::write(path, value.to_string());
}
