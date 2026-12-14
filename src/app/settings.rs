//! Persisted TUI settings (XDG `volcrypt/settings.json`).

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use super::App;

fn current_user_is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn settings_base_dir(
    is_root: bool,
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if is_root {
        // Do not let inherited XDG_CONFIG_HOME / HOME redirect root settings.
        return Some(PathBuf::from("/root").join(".config"));
    }
    xdg_config_home.or_else(|| home.map(|h| h.join(".config")))
}

fn settings_config_path() -> Option<std::path::PathBuf> {
    let base = settings_base_dir(
        current_user_is_root(),
        std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from),
        std::env::var_os("HOME").map(std::path::PathBuf::from),
    )?;
    Some(base.join("volcrypt").join("settings.json"))
}

/// Apply shared settings values without discarding fields the source omits.
fn apply_settings(
    app: &mut App<'_>,
    value: &serde_json::Value,
    explicit_crypttab: bool,
    trusted_crypttab_path: bool,
) {
    if !explicit_crypttab {
        if let Some(v) = value.get("crypttab_path").and_then(|v| v.as_str()) {
            if !v.is_empty() && (trusted_crypttab_path || persisted_crypttab_path_is_trusted(v)) {
                app.ctx.crypttab_path = PathBuf::from(v);
            }
        }
    }
    if let Some(v) = value.get("target_unlock_secs").and_then(|v| v.as_f64()) {
        if v.is_finite() && v > 0.0 {
            app.settings.target_unlock_secs = v;
        }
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

/// Package-level settings supplied by Nix at build time.
fn read_nix_defined_settings() -> Option<serde_json::Value> {
    let rendered = option_env!("VOLCRYPT_CONFIG_JSON")?;
    if rendered.trim().is_empty() {
        return None;
    }

    Some(
        serde_json::from_str::<serde_json::Value>(rendered)
            .expect("VOLCRYPT_CONFIG_JSON must contain valid JSON"),
    )
}

/// Apply package-level settings supplied by Nix at build time.
fn apply_nix_defined_settings(app: &mut App<'_>, explicit_crypttab: bool) {
    if let Some(value) = read_nix_defined_settings() {
        apply_settings(app, &value, explicit_crypttab, true);
    }
}

/// Read trusted per-user settings, if a valid settings file is present.
fn read_persisted_settings() -> Option<serde_json::Value> {
    let path = settings_config_path()?;
    if !settings_file_is_trusted(&path) {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<serde_json::Value>(&text).ok()
}

pub(super) fn load_persisted_settings(app: &mut App<'_>, explicit_crypttab: bool) {
    apply_nix_defined_settings(app, explicit_crypttab);

    if let Some(value) = read_persisted_settings() {
        apply_settings(app, &value, explicit_crypttab, false);
    }
}

/// Shared setting value after package-level then per-user overrides.
fn shared_f64(key: &str) -> Option<f64> {
    let mut result = None;
    if let Some(value) = read_nix_defined_settings() {
        if let Some(v) = value.get(key).and_then(|v| v.as_f64()) {
            result = Some(v);
        }
    }
    if let Some(value) = read_persisted_settings() {
        if let Some(v) = value.get(key).and_then(|v| v.as_f64()) {
            result = Some(v);
        }
    }
    result
}

/// Shared `target_unlock_secs`, when configured by Nix or per-user settings.
pub fn shared_target_unlock_secs() -> Option<f64> {
    shared_f64("target_unlock_secs")
}

/// Shared `worker_count`, clamped to at least one, when configured.
pub fn shared_worker_count() -> Option<usize> {
    let mut result = None;
    if let Some(value) = read_nix_defined_settings() {
        if let Some(v) = value.get("worker_count").and_then(|v| v.as_u64()) {
            result = Some((v as usize).max(1));
        }
    }
    if let Some(value) = read_persisted_settings() {
        if let Some(v) = value.get("worker_count").and_then(|v| v.as_u64()) {
            result = Some((v as usize).max(1));
        }
    }
    result
}

pub(super) fn save_persisted_settings(app: &App<'_>) {
    let Some(path) = settings_config_path() else {
        return;
    };
    if current_user_is_root() && !settings_save_location_is_trusted(&path) {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        if current_user_is_root() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    if current_user_is_root() && !settings_save_location_is_trusted(&path) {
        return;
    }
    let value = serde_json::json!({
        "crypttab_path": app.ctx.crypttab_path.to_string_lossy(),
        "target_unlock_secs": app.settings.target_unlock_secs,
        "worker_count": app.ctx.workers,
        "df_units": if app.ctx.df_human { "human" } else { "bytes" },
        "color": app.settings.color,
    });
    let _ = atomic_write_settings(&path, value.to_string().as_bytes());
}

fn settings_file_is_trusted(path: &PathBuf) -> bool {
    if !current_user_is_root() {
        return true;
    }
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink()
            || meta.uid() != euid
            || meta.permissions().mode() & 0o077 != 0
            || crate::actions::header::has_posix_acl(path)
        {
            return false;
        }
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if parent_meta.file_type().is_symlink()
        || parent_meta.uid() != euid
        || parent_meta.permissions().mode() & 0o077 != 0
        || crate::actions::header::has_posix_acl(parent)
    {
        return false;
    }
    no_symlinked_ancestors(path)
}

fn settings_save_location_is_trusted(path: &PathBuf) -> bool {
    if !current_user_is_root() {
        return true;
    }
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink()
            || meta.uid() != euid
            || meta.permissions().mode() & 0o077 != 0
            || crate::actions::header::has_posix_acl(path)
        {
            return false;
        }
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if let Ok(parent_meta) = std::fs::symlink_metadata(parent) {
        if parent_meta.file_type().is_symlink()
            || parent_meta.uid() != euid
            || parent_meta.permissions().mode() & 0o077 != 0
            || crate::actions::header::has_posix_acl(parent)
        {
            return false;
        }
    }
    no_symlinked_ancestors(path)
}

fn persisted_crypttab_path_is_trusted(value: &str) -> bool {
    if !current_user_is_root() {
        return true;
    }
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    let path = PathBuf::from(value);
    if !path.is_absolute() || value.is_empty() {
        return false;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink()
            || meta.uid() != euid
            || meta.permissions().mode() & 0o022 != 0
            || crate::actions::header::has_posix_acl(&path)
        {
            return false;
        }
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if parent_meta.file_type().is_symlink()
        || parent_meta.uid() != euid
        || parent_meta.permissions().mode() & 0o022 != 0
        || crate::actions::header::has_posix_acl(parent)
    {
        return false;
    }
    no_symlinked_ancestors(&path)
}

fn no_symlinked_ancestors(path: &std::path::Path) -> bool {
    let mut current = path.parent();
    while let Some(ancestor) = current {
        if !ancestor.as_os_str().is_empty() {
            if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
                if meta.file_type().is_symlink() || crate::actions::header::has_posix_acl(ancestor)
                {
                    return false;
                }
            }
        }
        current = ancestor.parent();
    }
    true
}

fn atomic_write_settings(path: &PathBuf, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("settings.json");
    let temp = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_settings_base_ignores_inherited_xdg_and_home() {
        let attacker = PathBuf::from("/tmp/attacker");
        let base = settings_base_dir(true, Some(attacker.clone()), Some(attacker.clone()));
        let base = base.unwrap();
        assert!(!base.starts_with(&attacker));
        assert_eq!(base, PathBuf::from("/root").join(".config"));
    }

    #[test]
    fn non_root_settings_base_honors_xdg_and_home() {
        let xdg = PathBuf::from("/tmp/xdg");
        let home = PathBuf::from("/tmp/home");
        assert_eq!(
            settings_base_dir(false, Some(xdg.clone()), Some(home.clone())),
            Some(xdg)
        );
        assert_eq!(
            settings_base_dir(false, None, Some(home.clone())),
            Some(home.join(".config"))
        );
    }

    #[test]
    fn shared_settings_apply_all_supported_values_and_preserve_omitted_values() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::default();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let mut app = App::new(&ctx);
        app.settings.color = true;
        app.settings.target_unlock_secs = 6.0;
        app.ctx.workers = 4;
        app.ctx.df_human = true;

        apply_settings(
            &mut app,
            &serde_json::json!({
                "crypttab_path": "/tmp/volcrypt-crypttab",
                "target_unlock_secs": 8.5,
                "worker_count": 2,
                "df_units": "bytes",
                "color": false,
                "unknown_setting": "ignored",
            }),
            false,
            true,
        );

        assert_eq!(
            app.ctx.crypttab_path,
            PathBuf::from("/tmp/volcrypt-crypttab")
        );
        assert_eq!(app.settings.target_unlock_secs, 8.5);
        assert_eq!(app.ctx.workers, 2);
        assert!(!app.ctx.df_human);
        assert!(!app.settings.color);

        apply_settings(&mut app, &serde_json::json!({}), false, true);
        assert_eq!(
            app.ctx.crypttab_path,
            PathBuf::from("/tmp/volcrypt-crypttab")
        );
        assert_eq!(app.settings.target_unlock_secs, 8.5);
        assert_eq!(app.ctx.workers, 2);
        assert!(!app.ctx.df_human);
        assert!(!app.settings.color);
    }

    #[test]
    fn shared_settings_explicit_crypttab_wins_and_worker_count_is_at_least_one() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::default();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let mut app = App::new(&ctx);
        app.ctx.crypttab_path = PathBuf::from("/original/crypttab");

        apply_settings(
            &mut app,
            &serde_json::json!({
                "crypttab_path": "/nix/defined/crypttab",
                "worker_count": 0,
            }),
            true,
            true,
        );

        assert_eq!(app.ctx.crypttab_path, PathBuf::from("/original/crypttab"));
        assert_eq!(app.ctx.workers, 1);
    }

    #[test]
    fn invalid_target_unlock_values_do_not_replace_valid_setting() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::default();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let mut app = App::new(&ctx);
        app.settings.target_unlock_secs = 6.0;

        for invalid in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!("8"),
        ] {
            apply_settings(
                &mut app,
                &serde_json::json!({ "target_unlock_secs": invalid }),
                false,
                true,
            );
            assert_eq!(app.settings.target_unlock_secs, 6.0);
        }

        apply_settings(
            &mut app,
            &serde_json::json!({ "target_unlock_secs": 0.5 }),
            false,
            true,
        );
        assert_eq!(app.settings.target_unlock_secs, 0.5);
    }

    #[test]
    fn per_user_settings_override_package_defaults() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::default();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let mut app = App::new(&ctx);

        apply_settings(
            &mut app,
            &serde_json::json!({
                "color": true,
                "target_unlock_secs": 6.0,
                "df_units": "human",
            }),
            false,
            true,
        );
        apply_settings(
            &mut app,
            &serde_json::json!({
                "color": false,
                "target_unlock_secs": 12.0,
                "df_units": "bytes",
            }),
            false,
            false,
        );

        assert!(!app.settings.color);
        assert_eq!(app.settings.target_unlock_secs, 12.0);
        assert!(!app.ctx.df_human);
    }
}
