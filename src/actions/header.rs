//! Header backup/restore + private directory helpers.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, Context as _, Result};

use crate::backend::{cryptsetup, CommandOutput, CommandRunner};
use crate::model::{HeaderBackupCheck, HeaderBackupVerdict, LuksHeader, MetadataDifference};

use super::CommandPlan;

pub fn default_header_backup_path(name: &str) -> PathBuf {
    PathBuf::from("/var/backups/disk-headers").join(format!("{name}.bak"))
}

/// Return `base` if it does not exist, otherwise `base-1`, `base-2`, ...
pub fn available_header_backup_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let stem = base
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("header-backup");
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    for i in 1.. {
        let candidate = parent.join(format!("{stem}-{i}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    base.to_path_buf()
}

pub fn prepare_header_dir(path: &Path) -> Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    prepare_private_directory(parent)
}

/// Require/create a private directory owned by the current user.
pub fn prepare_private_directory(dir: &Path) -> Result<()> {
    reject_symlinked_ancestors(dir)?;
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "{} is a symlink; choose a real private directory",
                    dir.display()
                );
            }
            if !meta.is_dir() {
                bail!("{} is not a directory", dir.display());
            }
            // Never chmod a directory the user pointed us at. Refuse to write key
            // material into one that is not already private.
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!(
                    "{} is not private (mode {mode:04o}); choose a private directory or chmod it to 0700",
                    dir.display()
                );
            }
            if has_posix_acl(dir) {
                bail!(
                    "{} has POSIX ACLs; choose a private directory without ACL grants",
                    dir.display()
                );
            }
            check_directory_owner(dir, &meta)?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
            let meta = std::fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!("{} is not a real directory", dir.display());
            }
            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(dir, perms)?;
            check_directory_owner(dir, &std::fs::symlink_metadata(dir)?)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn has_posix_acl(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        let size =
            unsafe { libc::lgetxattr(c_path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if size >= 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code)
                if code == libc::ENODATA
                    || code == libc::ENOTSUP
                    || code == libc::EOPNOTSUPP
                    || code == libc::ENOENT => {}
            _ => return true,
        }
    }
    false
}

fn reject_symlinked_ancestors(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    let mut ancestors = Vec::new();
    let mut current = Some(dir);
    while let Some(path) = current {
        ancestors.push(path);
        current = path.parent();
    }
    for path in ancestors.into_iter().rev() {
        if path.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                bail!("{} has a symlinked directory component", dir.display());
            }
            if meta.is_dir() {
                if !ancestor_owner_allows(meta.uid(), euid) {
                    bail!(
                        "{} has an ancestor {} owned by uid {}, not current uid {}; choose a private directory",
                        dir.display(),
                        path.display(),
                        meta.uid(),
                        euid
                    );
                }
                let mode = meta.permissions().mode();
                let writable_by_others = mode & 0o022 != 0;
                let sticky = mode & 0o1000 != 0;
                if writable_by_others && !sticky {
                    bail!(
                        "{} has an ancestor {} writable by group/others (mode {:04o}); choose a private directory",
                        dir.display(),
                        path.display(),
                        mode & 0o7777
                    );
                }
                if has_posix_acl(path) {
                    bail!(
                        "{} has an ancestor {} with POSIX ACLs; choose a private directory without ACL grants",
                        dir.display(),
                        path.display()
                    );
                }
            }
        }
    }
    Ok(())
}

fn directory_owner_allows(owner_uid: u32, euid: u32) -> bool {
    owner_uid == euid
}

fn ancestor_owner_allows(owner_uid: u32, euid: u32) -> bool {
    owner_uid == euid || owner_uid == 0
}

fn check_directory_owner(dir: &Path, meta: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    if !directory_owner_allows(meta.uid(), euid) {
        bail!(
            "{} is owned by uid {}, not current uid {}; choose a directory you own",
            dir.display(),
            meta.uid(),
            euid
        );
    }
    Ok(())
}

/// A header backup contains key material: keep it root-only.
pub fn restrict_header_backup(path: &Path) -> Result<()> {
    let symlink_meta =
        std::fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if symlink_meta.file_type().is_symlink() {
        bail!(
            "refusing to restrict symlinked header backup {}",
            path.display()
        );
    }
    let mut perms = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms)
        .with_context(|| format!("restricting {}", path.display()))?;
    Ok(())
}

/// Pre-create a header backup file as 0600 so cryptsetup does not create it
/// with a permissive umask.
pub fn precreate_header_backup(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("refusing symlinked header backup {}", path.display());
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => {
            drop(file);
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(err).with_context(|| format!("pre-creating {}", path.display()));
        }
    }
    restrict_header_backup(path)
}

/// Run `cryptsetup luksHeaderBackup` to a private temporary file and rename it
/// over `output` only after the command succeeds, preserving any old backup on
/// failure.
pub fn run_header_backup(
    runner: &dyn CommandRunner,
    device: &str,
    output: &Path,
) -> Result<CommandOutput> {
    if std::fs::symlink_metadata(output)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!(
            "refusing symlinked header backup output {}; choose a regular file path",
            output.display()
        );
    }
    // cryptsetup refuses to write into an existing file, so it must create the
    // temporary file itself. The private parent directory keeps the header
    // unreadable by others until restrict_header_backup runs below.
    prepare_header_dir(output)?;
    let temp = temporary_header_backup_path(output);
    if let Err(err) = std::fs::remove_file(&temp) {
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err).with_context(|| format!("clearing stale {}", temp.display()));
        }
    }
    let plan = header_backup_plan(device, &temp);
    let command_output = plan.run(runner);
    if !command_output.success {
        let _ = std::fs::remove_file(&temp);
        return Ok(command_output);
    }
    if let Err(err) = (|| -> Result<()> {
        restrict_header_backup(&temp)?;
        if let Ok(file) = std::fs::File::open(&temp) {
            let _ = file.sync_all();
        }
        std::fs::rename(&temp, output)
            .with_context(|| format!("moving header backup into {}", output.display()))?;
        if let Some(parent) = output.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })() {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    Ok(command_output)
}

fn temporary_header_backup_path(output: &Path) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("header-backup");
    let temp_name = format!(
        ".{file_name}.volcrypt-{}-{nanos}-{counter}.tmp",
        std::process::id()
    );
    output.with_file_name(temp_name)
}

pub fn header_backup_plan(device: &str, output: &Path) -> CommandPlan {
    let output = output.to_string_lossy().into_owned();
    if device.starts_with('-') {
        CommandPlan::new(
            "cryptsetup",
            vec![
                "luksHeaderBackup".into(),
                "--header-backup-file".into(),
                output,
                "--".into(),
                device.to_string(),
            ],
        )
    } else {
        CommandPlan::new(
            "cryptsetup",
            vec![
                "luksHeaderBackup".into(),
                device.to_string(),
                "--header-backup-file".into(),
                output,
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRestorePreflight {
    pub backup_uuid: Option<String>,
    pub target_uuid: Option<String>,
    pub warning: Option<String>,
}

pub fn preflight_header_restore(
    runner: &dyn CommandRunner,
    device: &str,
    input: &Path,
) -> Result<HeaderRestorePreflight> {
    let meta = std::fs::symlink_metadata(input)
        .with_context(|| format!("reading header backup {}", input.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked header backup {}; provide a regular file",
            input.display()
        );
    }
    if !meta.is_file() {
        bail!("header backup {} is not a regular file", input.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    let warning = if mode & 0o077 != 0 {
        Some(format!(
            "header backup {} is readable by group/others (mode {mode:04o}); it contains key material",
            input.display()
        ))
    } else {
        None
    };

    let dump = runner.run("cryptsetup", &["luksDump", &input.to_string_lossy()]);
    if !dump.success {
        bail!(
            "header backup {} is not a readable LUKS header: {}",
            input.display(),
            dump.stderr.trim()
        );
    }
    let backup_uuid = parse_uuid_from_luks_dump(&dump.stdout);

    let target_dump = runner.run("cryptsetup", &["luksDump", device]);
    let target_uuid = if target_dump.success {
        parse_uuid_from_luks_dump(&target_dump.stdout)
    } else {
        None
    };

    if let (Some(backup), Some(target)) = (&backup_uuid, &target_uuid) {
        if backup != target {
            bail!(
                "header backup UUID {backup} does not match target device UUID {target}; refusing restore"
            );
        }
    }

    Ok(HeaderRestorePreflight {
        backup_uuid,
        target_uuid,
        warning,
    })
}

fn parse_uuid_from_luks_dump(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("UUID:") {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Verify a header backup file against the live device header.
///
/// Never panics and never returns a hard error for a bad backup: every outcome
/// is represented as a verdict plus an optional message.
pub fn verify_header_backup(
    runner: &dyn CommandRunner,
    device: &str,
    input: &Path,
) -> HeaderBackupCheck {
    let mut check = HeaderBackupCheck {
        path: input.to_path_buf(),
        exists: false,
        size: 0,
        age_secs: None,
        backup_header: None,
        live_header: None,
        uuid_match: None,
        version_match: None,
        metadata_limited: false,
        differences: Vec::new(),
        verdict: HeaderBackupVerdict::Missing,
        permission_warning: None,
        error: None,
    };

    let meta = match std::fs::symlink_metadata(input) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return check,
        Err(err) => {
            check.verdict = HeaderBackupVerdict::Unreadable;
            check.error = Some(format!("cannot read backup metadata: {err}"));
            return check;
        }
    };
    check.exists = true;
    check.size = meta.len();
    check.age_secs = meta.modified().ok().and_then(|mtime| {
        SystemTime::now()
            .duration_since(mtime)
            .ok()
            .map(|d| d.as_secs())
    });

    if meta.file_type().is_symlink() {
        check.verdict = HeaderBackupVerdict::Invalid;
        check.error = Some("backup is a symlink; choose a real file".into());
        return check;
    }
    if !meta.is_file() {
        check.verdict = HeaderBackupVerdict::Invalid;
        check.error = Some("backup is not a regular file".into());
        return check;
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        check.permission_warning = Some(format!(
            "backup permissions are too broad (mode {mode:04o}); contains key material"
        ));
    }

    let backup_dump = cryptsetup::luks_dump(runner, &input.to_string_lossy());
    if !backup_dump.success {
        check.verdict = HeaderBackupVerdict::Invalid;
        check.error = Some(
            first_nonempty_line(&backup_dump.stderr)
                .unwrap_or_else(|| "cryptsetup could not read the backup header".into()),
        );
        return check;
    }
    let Some(backup_header) = cryptsetup::parse_luks_dump(&backup_dump.stdout) else {
        check.verdict = HeaderBackupVerdict::Invalid;
        check.error = Some("backup is not a valid LUKS header".into());
        return check;
    };
    check.backup_header = Some(backup_header.clone());

    let live_dump = cryptsetup::luks_dump(runner, device);
    if !live_dump.success {
        check.verdict = HeaderBackupVerdict::Unreadable;
        check.error = Some(
            first_nonempty_line(&live_dump.stderr)
                .unwrap_or_else(|| "cannot read the live device header".into()),
        );
        return check;
    }
    let Some(live_header) = cryptsetup::parse_luks_dump(&live_dump.stdout) else {
        check.verdict = HeaderBackupVerdict::Unreadable;
        check.error = Some("live device header is not a readable LUKS header".into());
        return check;
    };
    check.live_header = Some(live_header.clone());

    let uuid_match = !backup_header.uuid.is_empty() && backup_header.uuid == live_header.uuid;
    let version_match = backup_header.version == live_header.version;
    check.uuid_match = Some(uuid_match);
    check.version_match = Some(version_match);
    if !uuid_match || !version_match {
        check.verdict = HeaderBackupVerdict::Invalid;
        check.error = Some("backup belongs to a different header (UUID/version mismatch)".into());
        return check;
    }

    let (differences, metadata_limited) =
        compare_headers(runner, device, input, &live_header, &backup_header);
    check.metadata_limited = metadata_limited;
    check.differences = differences;
    check.verdict = if check.differences.is_empty() {
        HeaderBackupVerdict::Match
    } else {
        HeaderBackupVerdict::Stale
    };
    check
}

fn first_nonempty_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.to_string())
}

fn compare_headers(
    runner: &dyn CommandRunner,
    device: &str,
    backup: &Path,
    live: &LuksHeader,
    backup_header: &LuksHeader,
) -> (Vec<MetadataDifference>, bool) {
    if live.version == 2 && backup_header.version == 2 {
        let live_json = cryptsetup::luks_dump_json(runner, device);
        let backup_json = cryptsetup::luks_dump_json(runner, &backup.to_string_lossy());
        if let (Some(live_json), Some(backup_json)) = (live_json, backup_json) {
            return (compare_luks2_json(&live_json, &backup_json), false);
        }
    }
    (compare_text_headers(live, backup_header), true)
}

fn compare_luks2_json(
    live: &serde_json::Value,
    backup: &serde_json::Value,
) -> Vec<MetadataDifference> {
    let mut diffs = Vec::new();
    for (json_key, section) in [
        ("keyslots", "keyslot"),
        ("tokens", "token"),
        ("digests", "digest"),
        ("segments", "segment"),
    ] {
        compare_object_section(
            &mut diffs,
            section,
            live.get(json_key),
            backup.get(json_key),
        );
    }
    compare_config_section(&mut diffs, live.get("config"), backup.get("config"));
    diffs
}

fn compare_object_section(
    diffs: &mut Vec<MetadataDifference>,
    section: &str,
    live: Option<&serde_json::Value>,
    backup: Option<&serde_json::Value>,
) {
    let live_obj = live.and_then(|v| v.as_object());
    let backup_obj = backup.and_then(|v| v.as_object());
    let mut keys: Vec<String> = Vec::new();
    if let Some(obj) = live_obj {
        keys.extend(obj.keys().cloned());
    }
    if let Some(obj) = backup_obj {
        for k in obj.keys() {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
    }
    keys.sort();
    for key in keys {
        let l = live_obj.and_then(|o| o.get(&key));
        let b = backup_obj.and_then(|o| o.get(&key));
        match (l, b) {
            (Some(_), None) => diffs.push(MetadataDifference {
                section: section.into(),
                id: Some(key),
                kind: "only_in_live".into(),
            }),
            (None, Some(_)) => diffs.push(MetadataDifference {
                section: section.into(),
                id: Some(key),
                kind: "only_in_backup".into(),
            }),
            (Some(lv), Some(bv)) if lv != bv => diffs.push(MetadataDifference {
                section: section.into(),
                id: Some(key),
                kind: "changed".into(),
            }),
            _ => {}
        }
    }
}

fn compare_config_section(
    diffs: &mut Vec<MetadataDifference>,
    live: Option<&serde_json::Value>,
    backup: Option<&serde_json::Value>,
) {
    let live_obj = live.and_then(|v| v.as_object());
    let backup_obj = backup.and_then(|v| v.as_object());
    let mut keys: Vec<String> = Vec::new();
    if let Some(obj) = live_obj {
        keys.extend(obj.keys().cloned());
    }
    if let Some(obj) = backup_obj {
        for k in obj.keys() {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
    }
    keys.sort();
    for key in keys {
        let l = live_obj.and_then(|o| o.get(&key));
        let b = backup_obj.and_then(|o| o.get(&key));
        match (l, b) {
            (Some(_), None) => diffs.push(MetadataDifference {
                section: "config".into(),
                id: Some(key),
                kind: "only_in_live".into(),
            }),
            (None, Some(_)) => diffs.push(MetadataDifference {
                section: "config".into(),
                id: Some(key),
                kind: "only_in_backup".into(),
            }),
            (Some(lv), Some(bv)) if lv != bv => diffs.push(MetadataDifference {
                section: "config".into(),
                id: Some(key),
                kind: "changed".into(),
            }),
            _ => {}
        }
    }
}

fn compare_text_headers(live: &LuksHeader, backup: &LuksHeader) -> Vec<MetadataDifference> {
    let mut diffs = Vec::new();
    let mut live_slots: Vec<u32> = live
        .keyslots
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id)
        .collect();
    let mut backup_slots: Vec<u32> = backup
        .keyslots
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id)
        .collect();
    live_slots.sort();
    live_slots.dedup();
    backup_slots.sort();
    backup_slots.dedup();
    for id in &live_slots {
        if !backup_slots.contains(id) {
            diffs.push(MetadataDifference {
                section: "keyslot".into(),
                id: Some(id.to_string()),
                kind: "only_in_live".into(),
            });
        }
    }
    for id in &backup_slots {
        if !live_slots.contains(id) {
            diffs.push(MetadataDifference {
                section: "keyslot".into(),
                id: Some(id.to_string()),
                kind: "only_in_backup".into(),
            });
        }
    }
    // Compare token ids if present.
    let mut live_tokens = live.tokens.clone();
    let mut backup_tokens = backup.tokens.clone();
    live_tokens.sort();
    backup_tokens.sort();
    for t in &live_tokens {
        if !backup_tokens.contains(t) {
            diffs.push(MetadataDifference {
                section: "token".into(),
                id: Some(t.clone()),
                kind: "only_in_live".into(),
            });
        }
    }
    for t in &backup_tokens {
        if !live_tokens.contains(t) {
            diffs.push(MetadataDifference {
                section: "token".into(),
                id: Some(t.clone()),
                kind: "only_in_backup".into(),
            });
        }
    }
    // For LUKS1/text-limited mode, also compare basic fields as a coarse check.
    if live.cipher != backup.cipher || live.key_size != backup.key_size {
        diffs.push(MetadataDifference {
            section: "segment".into(),
            id: Some("0".into()),
            kind: "changed".into(),
        });
    }
    diffs
}

/// Human-readable one-line summary of verification differences.
pub fn summarize_backup_check(check: &HeaderBackupCheck) -> String {
    match check.verdict {
        HeaderBackupVerdict::Missing => "backup missing".into(),
        HeaderBackupVerdict::Match => "matches the current header".into(),
        HeaderBackupVerdict::Unreadable => check
            .error
            .clone()
            .unwrap_or_else(|| "cannot compare backup".into()),
        HeaderBackupVerdict::Invalid => check
            .error
            .clone()
            .unwrap_or_else(|| "backup is invalid".into()),
        HeaderBackupVerdict::Stale => {
            if check.differences.is_empty() {
                return "backup differs from the current header".into();
            }
            let mut parts: Vec<String> = Vec::new();
            for (section, kind, label) in [
                ("keyslot", "only_in_live", "keyslot only in the live header"),
                ("keyslot", "only_in_backup", "keyslot only in the backup"),
                ("keyslot", "changed", "keyslot changed"),
                ("token", "only_in_live", "token only in the live header"),
                ("token", "only_in_backup", "token only in the backup"),
                ("token", "changed", "token changed"),
                ("digest", "only_in_live", "digest only in the live header"),
                ("digest", "only_in_backup", "digest only in the backup"),
                ("digest", "changed", "digest changed"),
                ("segment", "only_in_live", "segment only in the live header"),
                ("segment", "only_in_backup", "segment only in the backup"),
                ("segment", "changed", "segment changed"),
                (
                    "config",
                    "only_in_live",
                    "config key only in the live header",
                ),
                ("config", "only_in_backup", "config key only in the backup"),
                ("config", "changed", "config key changed"),
            ] {
                let ids: Vec<String> = check
                    .differences
                    .iter()
                    .filter(|d| d.section == section && d.kind == kind)
                    .filter_map(|d| d.id.clone())
                    .collect();
                if !ids.is_empty() {
                    parts.push(format!("{} {} ({})", ids.len(), label, ids.join(", ")));
                }
            }
            if parts.is_empty() {
                format!("{} metadata difference(s)", check.differences.len())
            } else {
                parts.join("; ")
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepairPreflight {
    pub device: String,
    pub version: Option<u8>,
    pub uuid: Option<String>,
    pub in_use_by: Vec<String>,
    pub dump_failed: bool,
}

pub fn preflight_header_repair(
    runner: &dyn CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
) -> Result<RepairPreflight> {
    let dump = cryptsetup::luks_dump(runner, device);
    let mut pre = RepairPreflight {
        device: device.to_string(),
        version: None,
        uuid: None,
        in_use_by: Vec::new(),
        dump_failed: !dump.success,
    };
    if dump.success {
        if let Some(h) = cryptsetup::parse_luks_dump(&dump.stdout) {
            if h.version == 1 {
                bail!("LUKS1 has no repair path; restore a header backup instead");
            }
            pre.version = Some(h.version);
            if !h.uuid.is_empty() {
                pre.uuid = Some(h.uuid);
            }
        } else {
            // Unparseable but dump succeeded - treat as damaged LUKS2 candidate.
            pre.dump_failed = true;
        }
    }
    pre.in_use_by = super::device_in_use_reasons(runner, fs, device);
    if !pre.in_use_by.is_empty() {
        bail!(
            "device is in use ({}); close/unmount it before repairing the header",
            pre.in_use_by.join(", ")
        );
    }
    Ok(pre)
}

pub fn repair_plan(device: &str) -> CommandPlan {
    let args = if device.starts_with('-') {
        vec!["repair".into(), "--".into(), device.to_string()]
    } else {
        vec!["repair".into(), device.to_string()]
    };
    CommandPlan::new("cryptsetup", args)
        .with_note("DESTRUCTIVE: rewrites LUKS2 metadata from the remaining header copy")
}

#[derive(Debug, Clone, Default)]
pub struct RepairOutcome {
    pub backup: PathBuf,
    pub backup_output: Option<CommandOutput>,
    pub repair_output: Option<CommandOutput>,
    pub before: Option<LuksHeader>,
    pub after: Option<LuksHeader>,
    pub problems: Vec<String>,
}

/// Backup (unique path), verify backup, run repair, verify after.
/// Caller must ensure preflight passed and backup path was chosen.
pub fn run_header_repair(
    runner: &dyn CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
    backup: &Path,
) -> Result<RepairOutcome> {
    let pre = preflight_header_repair(runner, fs, device)?;
    let mut outcome = RepairOutcome {
        backup: backup.to_path_buf(),
        backup_output: None,
        repair_output: None,
        before: None,
        after: None,
        problems: Vec::new(),
    };
    // Capture before state when readable.
    let before_dump = cryptsetup::luks_dump(runner, device);
    if before_dump.success {
        outcome.before = cryptsetup::parse_luks_dump(&before_dump.stdout);
    }

    // Backup + verify.
    let backup_out = run_header_backup(runner, device, backup)?;
    if !backup_out.success {
        outcome.backup_output = Some(backup_out);
        bail!("header backup failed; repair was not started");
    }
    let backup_check = verify_header_backup(runner, device, backup);
    outcome.backup_output = Some(backup_out);
    if backup_check.verdict != HeaderBackupVerdict::Match {
        outcome.problems.push(format!(
            "backup verification failed before repair: {}",
            summarize_backup_check(&backup_check)
        ));
        bail!(
            "backup verification failed ({}); repair was not started. Backup: {}",
            summarize_backup_check(&backup_check),
            backup.display()
        );
    }

    // Repair.
    let repair_out = repair_plan(device).run(runner);
    let repair_ok = repair_out.success;
    outcome.repair_output = Some(repair_out);
    if !repair_ok {
        bail!(
            "cryptsetup repair failed; header may be unchanged or damaged. Backup: {}",
            backup.display()
        );
    }

    // Verify after.
    let after_dump = cryptsetup::luks_dump(runner, device);
    if !after_dump.success {
        outcome
            .problems
            .push("header cannot be read after repair".into());
    } else if let Some(after) = cryptsetup::parse_luks_dump(&after_dump.stdout) {
        if after.version != 2 {
            outcome.problems.push(format!(
                "header version is {} after repair (expected 2)",
                after.version
            ));
        }
        if let Some(before_uuid) = pre.uuid.as_ref() {
            if &after.uuid != before_uuid {
                outcome.problems.push("UUID changed after repair".into());
            }
        }
        if let Some(before) = &outcome.before {
            let before_ids: std::collections::BTreeSet<u32> = before
                .keyslots
                .iter()
                .filter(|s| s.enabled)
                .map(|s| s.id)
                .collect();
            let after_ids: std::collections::BTreeSet<u32> = after
                .keyslots
                .iter()
                .filter(|s| s.enabled)
                .map(|s| s.id)
                .collect();
            for id in before_ids {
                if !after_ids.contains(&id) {
                    outcome
                        .problems
                        .push(format!("keyslot {} missing after repair", id));
                }
            }
        }
        outcome.after = Some(after);
    } else {
        outcome
            .problems
            .push("header is unreadable after repair".into());
    }

    if !outcome.problems.is_empty() {
        bail!(
            "repair completed but verification found problems: {}. Backup: {}",
            outcome.problems.join("; "),
            backup.display()
        );
    }
    Ok(outcome)
}

pub fn header_restore_plan(device: &str, input: &Path) -> CommandPlan {
    let input = input.to_string_lossy().into_owned();
    let args = if device.starts_with('-') {
        vec![
            "luksHeaderRestore".into(),
            "--batch-mode".into(),
            "--header-backup-file".into(),
            input,
            "--".into(),
            device.to_string(),
        ]
    } else {
        vec![
            "luksHeaderRestore".into(),
            "--batch-mode".into(),
            device.to_string(),
            "--header-backup-file".into(),
            input,
        ]
    };
    CommandPlan::new("cryptsetup", args).with_note("DESTRUCTIVE: replaces the on-disk LUKS header")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_owner_check_allows_current_uid_and_rejects_other_uid() {
        assert!(directory_owner_allows(0, 0));
        assert!(directory_owner_allows(1000, 1000));
        assert!(!directory_owner_allows(1000, 0));
        assert!(!directory_owner_allows(0, 1000));
    }

    #[test]
    fn ancestor_owner_check_allows_root_but_rejects_other_unprivileged_uids() {
        assert!(ancestor_owner_allows(0, 0));
        assert!(ancestor_owner_allows(1000, 1000));
        assert!(ancestor_owner_allows(0, 1000));
        assert!(!ancestor_owner_allows(1001, 1000));
        assert!(!ancestor_owner_allows(1000, 0));
    }

    #[test]
    fn compare_text_headers_reports_slot_differences() {
        let live = LuksHeader {
            version: 1,
            uuid: "u1".into(),
            label: None,
            subsystem: None,
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some("256 bits".into()),
            pbkdf: None,
            keyslots: vec![
                crate::model::KeySlot {
                    id: 0,
                    kind: "luks1".into(),
                    enabled: true,
                    pbkdf: None,
                    iterations: None,
                    memory_kib: None,
                    threads: None,
                },
                crate::model::KeySlot {
                    id: 2,
                    kind: "luks1".into(),
                    enabled: true,
                    pbkdf: None,
                    iterations: None,
                    memory_kib: None,
                    threads: None,
                },
            ],
            tokens: vec![],
            requirements: Vec::new(),
        };
        let backup = LuksHeader {
            keyslots: vec![crate::model::KeySlot {
                id: 0,
                kind: "luks1".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            }],
            ..live.clone()
        };
        let diffs = compare_text_headers(&live, &backup);
        assert!(diffs.iter().any(|d| d.section == "keyslot"
            && d.id.as_deref() == Some("2")
            && d.kind == "only_in_live"));
    }

    #[test]
    fn compare_luks2_json_reports_changed_and_missing_ids() {
        let live: serde_json::Value = serde_json::json!({
            "keyslots": {"0": {"type":"luks2"}, "1": {"type":"luks2"}},
            "tokens": {"0": {"type":"systemd-tpm2"}},
            "digests": {"0": {"type":"pbkdf2"}},
            "segments": {"0": {"offset":"32768"}},
            "config": {"json_size":"12288"}
        });
        let backup: serde_json::Value = serde_json::json!({
            "keyslots": {"0": {"type":"luks2"}},
            "tokens": {},
            "digests": {"0": {"type":"pbkdf2"}},
            "segments": {"0": {"offset":"4096"}},
            "config": {"json_size":"12288"}
        });
        let diffs = compare_luks2_json(&live, &backup);
        assert!(diffs.contains(&MetadataDifference {
            section: "keyslot".into(),
            id: Some("1".into()),
            kind: "only_in_live".into()
        }));
        assert!(diffs.contains(&MetadataDifference {
            section: "token".into(),
            id: Some("0".into()),
            kind: "only_in_live".into()
        }));
        assert!(diffs.contains(&MetadataDifference {
            section: "segment".into(),
            id: Some("0".into()),
            kind: "changed".into()
        }));
        assert!(diffs.contains(&MetadataDifference {
            section: "token".into(),
            id: Some("0".into()),
            kind: "only_in_live".into()
        }));
        assert!(diffs.contains(&MetadataDifference {
            section: "segment".into(),
            id: Some("0".into()),
            kind: "changed".into()
        }));
    }

    #[test]
    fn summarize_backup_check_reports_match_and_stale() {
        let mut check = HeaderBackupCheck {
            path: PathBuf::from("/tmp/a.bak"),
            exists: true,
            size: 1,
            age_secs: Some(0),
            backup_header: None,
            live_header: None,
            uuid_match: Some(true),
            version_match: Some(true),
            metadata_limited: false,
            differences: vec![MetadataDifference {
                section: "keyslot".into(),
                id: Some("2".into()),
                kind: "only_in_live".into(),
            }],
            verdict: HeaderBackupVerdict::Stale,
            permission_warning: None,
            error: None,
        };
        let s = summarize_backup_check(&check);
        assert!(s.contains("keyslot only in the live header"));
        assert!(s.contains("2"));
        check.verdict = HeaderBackupVerdict::Match;
        check.differences.clear();
        assert_eq!(summarize_backup_check(&check), "matches the current header");
    }
}
