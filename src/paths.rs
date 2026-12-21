//! Well-known filesystem locations shared by the TUI, CLI and action layers.

use std::path::{Path, PathBuf};

/// Built-in default directory for generated and browsed keyfiles.
pub const VOLUME_KEYS_DIR: &str = "/etc/volume-keys";

/// Built-in default root for volcrypt-managed backups.
pub const DEFAULT_BACKUP_DIR: &str = "/var/backups/volcrypt";

/// Pre-consolidation header backup location. Never written; only used to
/// point users at existing files.
pub const LEGACY_HEADER_BACKUP_DIR: &str = "/var/backups/disk-headers";

/// Default header backup file for `name` in the pre-consolidation location.
pub fn legacy_header_backup_path(name: &str) -> PathBuf {
    PathBuf::from(LEGACY_HEADER_BACKUP_DIR).join(format!("{name}.bak"))
}

/// Directory holding LUKS header images.
pub fn header_backup_dir(backup_dir: &Path) -> PathBuf {
    backup_dir.join("headers")
}

/// Default header backup file for `name`.
pub fn header_backup_path(backup_dir: &Path, name: &str) -> PathBuf {
    header_backup_dir(backup_dir).join(format!("{name}.bak"))
}

/// Header backup file for `name` tagged with an operation suffix such as
/// `pre-repair` (`<name>.pre-repair.bak`).
pub fn header_backup_path_tagged(backup_dir: &Path, name: &str, tag: &str) -> PathBuf {
    header_backup_dir(backup_dir).join(format!("{name}.{tag}.bak"))
}

/// Directory holding exported LUKS2 token JSON.
pub fn token_export_dir(backup_dir: &Path) -> PathBuf {
    backup_dir.join("tokens")
}

/// Export path for token `token_id` of `name`.
pub fn token_export_path(backup_dir: &Path, name: &str, token_id: u32) -> PathBuf {
    token_export_dir(backup_dir).join(format!("{name}.token-{token_id}.json"))
}

/// Directory holding timestamped crypttab copies.
pub fn crypttab_backup_dir(backup_dir: &Path) -> PathBuf {
    backup_dir.join("crypttab")
}

/// Timestamped crypttab backup name; `attempt` disambiguates same-timestamp
/// collisions.
pub fn crypttab_backup_path(
    backup_dir: &Path,
    source: &Path,
    stamp: u128,
    attempt: u32,
) -> PathBuf {
    let file_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("crypttab");
    let suffix = if attempt == 0 {
        format!("{stamp}")
    } else {
        format!("{stamp}-{attempt}")
    };
    crypttab_backup_dir(backup_dir).join(format!("{file_name}.{suffix}.bak"))
}
