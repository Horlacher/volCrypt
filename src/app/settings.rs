//! Persisted TUI settings (XDG `volcrypt/settings.json`).

use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use super::{App, VOLUME_KEYS_DIR};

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

/// Validate an absolute path without lexically resolving `.`/`..`:
/// trim, reject control chars/empty/relative values, keep the rest as-is.
pub fn normalize_absolute_path(value: &str) -> Result<PathBuf, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("path must not be empty".into());
    }
    if value.chars().any(|c| c.is_control()) {
        return Err("path must not contain control characters".into());
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err("path must be absolute".into());
    }
    Ok(path.to_path_buf())
}

/// Lexically normalize an absolute private directory: drop `.`, resolve `..`
/// by popping, reject escapes above `/` and the filesystem root itself
/// (key material can never land directly in `/` privately).
/// Does not resolve symlinks.
pub fn normalize_private_dir(value: &str) -> Result<PathBuf, String> {
    let path = normalize_absolute_path(value)?;
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err("path escapes /".into());
                }
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(_) => return Err("unsupported path prefix".into()),
        }
    }
    if normalized.as_path() == Path::new("/") {
        return Err("path must not be the filesystem root".into());
    }
    Ok(normalized)
}

/// Whether a persisted path value is trusted.
///
/// Non-root: always true.
/// Root: reject non-absolute values, then walk from the path up to `/`.
/// For every component that exists: reject symlinks, non-root owners,
/// `mode & 0o022 != 0`, and POSIX ACLs. Missing components are skipped.
pub fn persisted_path_is_trusted(value: &str) -> bool {
    if !current_user_is_root() {
        return true;
    }
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        return false;
    }
    let euid = unsafe { libc::geteuid() };
    let mut current = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                use std::os::unix::fs::MetadataExt;
                if meta.file_type().is_symlink()
                    || meta.uid() != euid
                    || meta.permissions().mode() & 0o022 != 0
                    || crate::actions::header::has_posix_acl(&current)
                {
                    return false;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        if !current.pop() {
            break;
        }
    }
    true
}

fn trusted_or_normalized_private_dir(value: &str, trusted_source: bool) -> Option<PathBuf> {
    let normalized = normalize_private_dir(value).ok()?;
    if trusted_source || persisted_path_is_trusted(normalized.to_string_lossy().as_ref()) {
        Some(normalized)
    } else {
        None
    }
}

/// Check a normalized private directory (key or backup root) before accepting it.
///
/// Returns an error when the path exists but is not a directory. Otherwise
/// returns warnings for unsafe ownership/permissions/ACLs, a symlink, or a
/// path root would not trust when reading it back from `settings.json`.
pub fn private_dir_check(
    path: &Path,
    fs: &dyn crate::backend::FsProbe,
) -> Result<Vec<String>, String> {
    let display = path.to_string_lossy();
    let mut warnings = Vec::new();
    if fs.path_exists(&display) {
        if !fs.is_dir(&display) {
            return Err(format!("{} exists but is not a directory", path.display()));
        }
        if let Some(meta) = fs.path_metadata(&display) {
            if meta.is_symlink {
                warnings.push(format!("{} is a symbolic link", path.display()));
            }
            if meta.is_dir {
                let euid = unsafe { libc::geteuid() };
                if meta.uid != euid {
                    warnings.push(format!(
                        "directory is owned by uid {}, not current user ({euid})",
                        meta.uid
                    ));
                }
                if meta.mode & 0o077 != 0 {
                    warnings.push(format!(
                        "directory permissions are {:04o} (expected 0700)",
                        meta.mode & 0o777
                    ));
                }
                if meta.has_posix_acl {
                    warnings.push("directory has POSIX ACLs".to_string());
                }
            }
        }
    }
    if !persisted_path_is_trusted(&display) {
        warnings.push(
            "as root, this path would not be trusted when read back from settings.json; \
             use a root-owned path with no group/other permissions and no symlinked ancestors"
                .to_string(),
        );
    }
    Ok(warnings)
}

/// Apply shared settings values without discarding fields the source omits.
fn apply_settings(
    app: &mut App<'_>,
    value: &serde_json::Value,
    explicit_crypttab: bool,
    trusted_source: bool,
) {
    if !explicit_crypttab {
        if let Some(v) = value.get("crypttab_path").and_then(|v| v.as_str()) {
            let v = v.trim();
            if !v.is_empty() && (trusted_source || persisted_path_is_trusted(v)) {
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
    if let Some(v) = value.get("color").and_then(|v| v.as_bool()) {
        app.settings.color = v;
    }
    if let Some(v) = value.get("keyfile_dir").and_then(|v| v.as_str()) {
        if let Some(path) = trusted_or_normalized_private_dir(v, trusted_source) {
            app.settings.keyfile_dir = path;
        }
    }
    if let Some(v) = value.get("backup_dir").and_then(|v| v.as_str()) {
        if let Some(path) = trusted_or_normalized_private_dir(v, trusted_source) {
            app.settings.backup_dir = path.clone();
            app.ctx.backup_dir = path;
        }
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

/// Shared configured keyfile directory, or the built-in default.
pub fn keyfile_dir() -> PathBuf {
    shared_keyfile_dir().unwrap_or_else(|| PathBuf::from(VOLUME_KEYS_DIR))
}

/// Shared `keyfile_dir`, when configured by Nix or per-user settings.
pub fn shared_keyfile_dir() -> Option<PathBuf> {
    shared_private_dir("keyfile_dir")
}

/// Shared configured backup root, or the built-in default.
pub fn backup_dir() -> PathBuf {
    shared_backup_dir().unwrap_or_else(|| PathBuf::from(crate::paths::DEFAULT_BACKUP_DIR))
}

/// Shared `backup_dir`, when configured by Nix or per-user settings.
pub fn shared_backup_dir() -> Option<PathBuf> {
    shared_private_dir("backup_dir")
}

/// Last configured value for a private-directory setting, package defaults
/// first and per-user settings second.
fn shared_private_dir(key: &str) -> Option<PathBuf> {
    let mut result = None;
    if let Some(value) = read_nix_defined_settings() {
        if let Some(v) = value.get(key).and_then(|v| v.as_str()) {
            if let Some(path) = trusted_or_normalized_private_dir(v, true) {
                result = Some(path);
            }
        }
    }
    if let Some(value) = read_persisted_settings() {
        if let Some(v) = value.get(key).and_then(|v| v.as_str()) {
            if let Some(path) = trusted_or_normalized_private_dir(v, false) {
                result = Some(path);
            }
        }
    }
    result
}

/// The settings values the TUI can persist.
pub(super) fn persisted_settings_json(app: &App<'_>) -> serde_json::Value {
    serde_json::json!({
        "crypttab_path": app.ctx.crypttab_path.to_string_lossy(),
        "target_unlock_secs": app.settings.target_unlock_secs,
        "worker_count": app.ctx.workers,
        "color": app.settings.color,
        "keyfile_dir": app.settings.keyfile_dir.to_string_lossy(),
        "backup_dir": app.settings.backup_dir.to_string_lossy(),
    })
}

/// Merge current settings into the persisted file, keeping only values that
/// changed since startup.
///
/// Unchanged values are left as they were: package defaults and one-shot CLI
/// overrides must not become sticky per-user settings that shadow later Nix
/// configuration changes.
fn merged_persisted_settings(
    existing: Option<&serde_json::Value>,
    baseline: &serde_json::Value,
    current: &serde_json::Value,
) -> Option<serde_json::Value> {
    let mut merged = existing.cloned().unwrap_or_else(|| serde_json::json!({}));
    if !merged.is_object() {
        merged = serde_json::json!({});
    }
    for (key, value) in current.as_object()? {
        if baseline.get(key) != Some(value) {
            merged[key] = value.clone();
        }
    }
    if merged.as_object().is_some_and(|object| object.is_empty()) {
        return None;
    }
    if existing == Some(&merged) {
        return None;
    }
    Some(merged)
}

pub(super) fn save_persisted_settings(app: &App<'_>, baseline: &serde_json::Value) {
    let Some(path) = settings_config_path() else {
        return;
    };
    if current_user_is_root() && !settings_save_location_is_trusted(&path) {
        return;
    }
    let existing = read_persisted_settings();
    let current = persisted_settings_json(app);
    let Some(value) = merged_persisted_settings(existing.as_ref(), baseline, &current) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        if current_user_is_root() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    if current_user_is_root() && !settings_save_location_is_trusted(&path) {
        return;
    }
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

fn no_symlinked_ancestors(path: &Path) -> bool {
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

        apply_settings(
            &mut app,
            &serde_json::json!({
                "crypttab_path": "/tmp/volcrypt-crypttab",
                "target_unlock_secs": 8.5,
                "worker_count": 2,
                "df_units": "bytes",
                "color": false,
                "backup_dir": "/srv/volcrypt-backups",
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
        assert!(!app.settings.color);
        assert_eq!(
            app.settings.backup_dir,
            PathBuf::from("/srv/volcrypt-backups")
        );
        assert_eq!(app.ctx.backup_dir, PathBuf::from("/srv/volcrypt-backups"));

        apply_settings(&mut app, &serde_json::json!({}), false, true);
        assert_eq!(
            app.ctx.crypttab_path,
            PathBuf::from("/tmp/volcrypt-crypttab")
        );
        assert_eq!(app.settings.target_unlock_secs, 8.5);
        assert_eq!(app.ctx.workers, 2);
        assert!(!app.settings.color);
        assert_eq!(
            app.settings.backup_dir,
            PathBuf::from("/srv/volcrypt-backups")
        );
        assert_eq!(app.ctx.backup_dir, PathBuf::from("/srv/volcrypt-backups"));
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
            }),
            false,
            true,
        );
        apply_settings(
            &mut app,
            &serde_json::json!({
                "color": false,
                "target_unlock_secs": 12.0,
            }),
            false,
            false,
        );

        assert!(!app.settings.color);
        assert_eq!(app.settings.target_unlock_secs, 12.0);
    }

    #[test]
    fn normalize_private_dir_rejects_invalid_values() {
        assert!(normalize_private_dir("").is_err());
        assert!(normalize_private_dir("relative/path").is_err());
        assert!(normalize_private_dir("/ok/\0bad").is_err());
        assert!(normalize_private_dir("/ok/\n bad").is_err());
    }

    #[test]
    fn normalize_private_dir_rejects_root_and_escapes() {
        for root in ["/", "/a/.."] {
            let err = normalize_private_dir(root).unwrap_err();
            assert!(err.contains("filesystem root"), "{root}: {err}");
        }
        for escaping in ["/a/../..", "/.."] {
            let err = normalize_private_dir(escaping).unwrap_err();
            assert!(err.contains("path escapes /"), "{escaping}: {err}");
        }
        // Resolving to a non-root parent stays valid.
        assert_eq!(
            normalize_private_dir("/a/b/..").unwrap(),
            PathBuf::from("/a")
        );
    }

    #[test]
    fn normalize_absolute_path_does_not_collapse_dotdot() {
        assert_eq!(
            normalize_absolute_path("/srv/../etc/crypttab").unwrap(),
            PathBuf::from("/srv/../etc/crypttab")
        );
        assert!(normalize_absolute_path("relative/crypttab").is_err());
        assert!(normalize_absolute_path("").is_err());
        assert!(normalize_absolute_path("/ok/\0bad").is_err());
    }

    #[test]
    fn normalize_private_dir_normalizes_lexically() {
        assert_eq!(
            normalize_private_dir("/srv/keys/./sub/../").unwrap(),
            PathBuf::from("/srv/keys")
        );
        assert_eq!(
            normalize_private_dir("  /etc/volume-keys  ").unwrap(),
            PathBuf::from("/etc/volume-keys")
        );
    }

    #[test]
    fn apply_settings_reads_keyfile_dir_and_ignores_invalid() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::default();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let mut app = App::new(&ctx);
        let default = app.settings.keyfile_dir.clone();

        apply_settings(
            &mut app,
            &serde_json::json!({ "keyfile_dir": "/srv/keys" }),
            false,
            true,
        );
        assert_eq!(app.settings.keyfile_dir, PathBuf::from("/srv/keys"));

        apply_settings(
            &mut app,
            &serde_json::json!({ "keyfile_dir": "relative" }),
            false,
            true,
        );
        assert_eq!(app.settings.keyfile_dir, PathBuf::from("/srv/keys"));

        apply_settings(
            &mut app,
            &serde_json::json!({ "keyfile_dir": "" }),
            false,
            true,
        );
        assert_eq!(app.settings.keyfile_dir, PathBuf::from("/srv/keys"));

        apply_settings(
            &mut app,
            &serde_json::json!({ "keyfile_dir": "/" }),
            false,
            true,
        );
        assert_eq!(app.settings.keyfile_dir, PathBuf::from("/srv/keys"));

        // omitted keeps existing
        apply_settings(
            &mut app,
            &serde_json::json!({ "color": false }),
            false,
            true,
        );
        assert_eq!(app.settings.keyfile_dir, PathBuf::from("/srv/keys"));
        assert!(!app.settings.color);
        assert_eq!(default, PathBuf::from(VOLUME_KEYS_DIR));
    }

    #[test]
    fn apply_settings_reads_backup_dir_and_syncs_context() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::default();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let mut app = App::new(&ctx);
        assert_eq!(
            app.settings.backup_dir,
            PathBuf::from(crate::paths::DEFAULT_BACKUP_DIR)
        );

        apply_settings(
            &mut app,
            &serde_json::json!({ "backup_dir": "/srv/backups" }),
            false,
            true,
        );
        assert_eq!(app.settings.backup_dir, PathBuf::from("/srv/backups"));
        assert_eq!(app.ctx.backup_dir, PathBuf::from("/srv/backups"));

        for invalid in ["relative", "", "/"] {
            apply_settings(
                &mut app,
                &serde_json::json!({ "backup_dir": invalid }),
                false,
                true,
            );
            assert_eq!(
                app.settings.backup_dir,
                PathBuf::from("/srv/backups"),
                "{invalid}"
            );
            assert_eq!(app.ctx.backup_dir, PathBuf::from("/srv/backups"));
        }
    }

    #[test]
    fn only_changed_settings_are_merged_into_the_persisted_file() {
        let baseline = serde_json::json!({
            "crypttab_path": "/etc/crypttab",
            "worker_count": 4,
            "backup_dir": "/var/backups/volcrypt",
        });

        // Nothing changed: nothing to write.
        assert_eq!(merged_persisted_settings(None, &baseline, &baseline), None);

        // A changed value is the only one written.
        let mut changed = baseline.clone();
        changed["backup_dir"] = "/srv/backups".into();
        assert_eq!(
            merged_persisted_settings(None, &baseline, &changed).unwrap(),
            serde_json::json!({ "backup_dir": "/srv/backups" })
        );

        // Existing entries (including unknown keys) survive an unrelated change.
        let existing = serde_json::json!({
            "backup_dir": "/var/backups/volcrypt",
            "unknown_setting": 1,
        });
        assert_eq!(
            merged_persisted_settings(Some(&existing), &baseline, &baseline),
            None
        );
        assert_eq!(
            merged_persisted_settings(Some(&existing), &baseline, &changed).unwrap(),
            serde_json::json!({
                "backup_dir": "/srv/backups",
                "unknown_setting": 1,
            })
        );
    }
}
