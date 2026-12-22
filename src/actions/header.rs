//! Header backup/restore + private directory helpers.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, Context as _, Result};

use crate::backend::{cryptsetup, CommandOutput, CommandRunner};
use crate::model::{
    CrypttabEntry, HeaderBackupCheck, HeaderBackupVerdict, LuksHeader, MetadataDifference,
};

use super::{CommandPlan, HeaderSource};

/// Refuse operations that would touch a LUKS2 volume mid-reencryption.
pub fn ensure_no_reencryption(
    ctx: &crate::gather::Context<'_>,
    header_target: &str,
    display_target: &str,
) -> Result<()> {
    let header = crate::backend::cryptsetup::probe_header(ctx.runner, ctx.fs, header_target);
    if let crate::model::HeaderProbe::Valid(h) = header {
        if h.requirements
            .iter()
            .any(|r| r.contains("online-reencrypt"))
        {
            bail!(
                "reencryption is in progress on {}; resume it before any other operation: volcrypt reencrypt --resume {} (do not restore an old header over it)",
                display_target,
                display_target
            );
        }
    }
    Ok(())
}

/// Return `base` if it does not exist, otherwise a sibling with a counter
/// appended to the file stem (`name-1.bak`, `name-2.bak`, ...).
pub fn available_header_backup_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let file_name = base
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("header-backup");
    let (stem, extension) = match file_name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, Some(extension)),
        _ => (file_name, None),
    };
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    for i in 1.. {
        let name = match extension {
            Some(extension) => format!("{stem}-{i}.{extension}"),
            None => format!("{stem}-{i}"),
        };
        let candidate = parent.join(name);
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
    run_header_backup_with_header(runner, device, output, &HeaderSource::default())
}

/// [`run_header_backup`] with an explicit header location (`--header`).
pub fn run_header_backup_with_header(
    runner: &dyn CommandRunner,
    device: &str,
    output: &Path,
    header: &HeaderSource,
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
    let mut plan = header_backup_plan(device, &temp);
    header.apply(&mut plan);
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
    let mut warnings = Vec::new();
    if mode & 0o077 != 0 {
        warnings.push(format!(
            "header backup {} is readable by group/others (mode {mode:04o}); it contains key material",
            input.display()
        ));
    }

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
        warnings.push(format!(
            "target header {device} is not readable ({}); the backup UUID could not be checked",
            first_nonempty_line(&target_dump.stderr)
                .unwrap_or_else(|| "cryptsetup luksDump failed".to_string())
        ));
        None
    };

    if let (Some(backup), Some(target)) = (&backup_uuid, &target_uuid) {
        if backup != target {
            bail!(
                "header backup UUID {backup} does not match target device UUID {target}; refusing restore"
            );
        }
    }

    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));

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
    verify_header_backup_with_live(runner, device, input, None, None)
}

/// Like [`verify_header_backup`], but reuses an already-parsed live header and
/// optionally a pre-fetched live LUKS2 JSON dump.
pub fn verify_header_backup_with_live(
    runner: &dyn CommandRunner,
    device: &str,
    input: &Path,
    live: Option<&LuksHeader>,
    live_json: Option<&serde_json::Value>,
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

    let live_header = if let Some(live) = live {
        live.clone()
    } else {
        let live_dump = cryptsetup::luks_dump(runner, device);
        if !live_dump.success {
            check.verdict = HeaderBackupVerdict::Unreadable;
            check.error = Some(
                first_nonempty_line(&live_dump.stderr)
                    .unwrap_or_else(|| "cannot read the live device header".into()),
            );
            return check;
        }
        let Some(parsed) = cryptsetup::parse_luks_dump(&live_dump.stdout) else {
            check.verdict = HeaderBackupVerdict::Unreadable;
            check.error = Some("live device header is not a readable LUKS header".into());
            return check;
        };
        parsed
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

    let (differences, metadata_limited) = compare_headers(
        runner,
        device,
        input,
        &live_header,
        &backup_header,
        live_json,
    );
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
    live_json: Option<&serde_json::Value>,
) -> (Vec<MetadataDifference>, bool) {
    if live.version == 2 && backup_header.version == 2 {
        let live_json_owned;
        let live_json = match live_json {
            Some(v) => Some(v),
            None => {
                live_json_owned = cryptsetup::luks_dump_json(runner, device);
                live_json_owned.as_ref()
            }
        };
        let backup_json = cryptsetup::luks_dump_json(runner, &backup.to_string_lossy());
        if let (Some(live_json), Some(backup_json)) = (live_json, backup_json) {
            return (compare_luks2_json(live_json, &backup_json), false);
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
    let mut live_tokens: Vec<(u32, String)> =
        live.tokens.iter().map(|t| (t.id, t.kind.clone())).collect();
    let mut backup_tokens: Vec<(u32, String)> = backup
        .tokens
        .iter()
        .map(|t| (t.id, t.kind.clone()))
        .collect();
    live_tokens.sort();
    backup_tokens.sort();
    for t in &live_tokens {
        if !backup_tokens.contains(t) {
            diffs.push(MetadataDifference {
                section: "token".into(),
                id: Some(format!("{}:{}", t.0, t.1)),
                kind: "only_in_live".into(),
            });
        }
    }
    for t in &backup_tokens {
        if !live_tokens.contains(t) {
            diffs.push(MetadataDifference {
                section: "token".into(),
                id: Some(format!("{}:{}", t.0, t.1)),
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

/// A one-line hint when a legacy backup exists but the new default does not.
pub fn legacy_backup_hint(
    fs: &dyn crate::backend::FsProbe,
    backup_dir: &Path,
    name: &str,
) -> Option<String> {
    legacy_backup_hint_in(
        fs,
        &crate::paths::header_backup_path(backup_dir, name),
        Path::new(crate::paths::LEGACY_HEADER_BACKUP_DIR),
        name,
    )
}

fn legacy_backup_hint_in(
    fs: &dyn crate::backend::FsProbe,
    new_path: &Path,
    legacy_dir: &Path,
    name: &str,
) -> Option<String> {
    if fs.path_exists(&new_path.to_string_lossy()) {
        return None;
    }
    let legacy = legacy_backup_candidates(fs, legacy_dir, name);
    let first = legacy.first()?;
    let more = match legacy.len() {
        0 | 1 => String::new(),
        count => format!(" (and {} more)", count - 1),
    };
    Some(format!(
        "note: found a header backup at the legacy location {}{}; it is no longer read automatically - move it to {} or pass it explicitly",
        first.display(),
        more,
        new_path.display()
    ))
}

/// Old backups in `legacy_dir` that belong to `name`: the plain `<name>.bak`
/// first, then tagged and uniquely numbered variants.
fn legacy_backup_candidates(
    fs: &dyn crate::backend::FsProbe,
    legacy_dir: &Path,
    name: &str,
) -> Vec<PathBuf> {
    let exact = legacy_dir.join(format!("{name}.bak"));
    let mut found = Vec::new();
    if fs.path_exists(&exact.to_string_lossy()) {
        found.push(exact);
    }
    let mut scanned: Vec<PathBuf> = fs
        .read_dir(&legacy_dir.to_string_lossy())
        .into_iter()
        .filter(|entry| is_legacy_backup_entry(name, entry))
        .map(|entry| legacy_dir.join(entry))
        .filter(|path| !found.contains(path))
        .collect();
    scanned.sort();
    found.append(&mut scanned);
    found
}

/// Match the names the pre-consolidation code produced: `<name>.bak`,
/// `<name>.<tag>.bak`, `<name>-<n>.bak` and `<name>.bak-<n>`.
fn is_legacy_backup_entry(name: &str, entry: &str) -> bool {
    let Some(rest) = entry.strip_prefix(name) else {
        return false;
    };
    if !rest.starts_with('.') && !rest.starts_with('-') {
        return false;
    }
    entry.ends_with(".bak") || entry.contains(".bak-")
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
    header: &HeaderSource,
) -> Result<RepairPreflight> {
    let header_target = match &header.detached {
        Some(path) => path.to_string_lossy().into_owned(),
        None => device.to_string(),
    };
    let dump = cryptsetup::luks_dump(runner, &header_target);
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
    pre.in_use_by = super::in_place_guard_reasons(runner, fs, device);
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
    header: &HeaderSource,
    backup: &Path,
) -> Result<RepairOutcome> {
    let pre = preflight_header_repair(runner, fs, device, header)?;
    let header_target = match &header.detached {
        Some(path) => path.to_string_lossy().into_owned(),
        None => device.to_string(),
    };
    let mut outcome = RepairOutcome {
        backup: backup.to_path_buf(),
        backup_output: None,
        repair_output: None,
        before: None,
        after: None,
        problems: Vec::new(),
    };
    // Capture before state when readable.
    let before_dump = cryptsetup::luks_dump(runner, &header_target);
    if before_dump.success {
        outcome.before = cryptsetup::parse_luks_dump(&before_dump.stdout);
    }

    // Backup + verify.
    let backup_out = run_header_backup_with_header(runner, device, backup, header)?;
    if !backup_out.success {
        outcome.backup_output = Some(backup_out);
        bail!("header backup failed; repair was not started");
    }
    let backup_check = verify_header_backup(runner, &header_target, backup);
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
    let mut repair = repair_plan(device);
    header.apply(&mut repair);
    let repair_out = repair.run(runner);
    let repair_ok = repair_out.success;
    outcome.repair_output = Some(repair_out);
    if !repair_ok {
        bail!(
            "cryptsetup repair failed; header may be unchanged or damaged. Backup: {}",
            backup.display()
        );
    }

    // Verify after.
    let after_dump = cryptsetup::luks_dump(runner, &header_target);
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

/// LUKS1 payload offset (in 512-byte sectors) from a text `luksDump`.
pub fn luks1_payload_offset(dump: &str) -> Option<u64> {
    for line in dump.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Payload offset:") {
            return value.trim().parse().ok();
        }
    }
    None
}

/// LUKS2 data-segment offset (in 512-byte sectors) from JSON metadata.
///
/// cryptsetup stores the segment offset in bytes in the LUKS2 JSON (for
/// example `"offset":"2097152"` for a 2 MiB payload), so it is converted to
/// 512-byte sectors to match the LUKS1 `Payload offset` unit.
pub fn luks2_payload_offset(json: &serde_json::Value) -> Option<u64> {
    let value = json.get("segments")?.get("0")?.get("offset")?;
    let bytes = match value {
        serde_json::Value::String(value) => value.parse().ok(),
        serde_json::Value::Number(value) => value.as_u64(),
        _ => None,
    }?;
    Some(bytes / 512)
}

fn enabled_keyslot_ids(header: &LuksHeader) -> Vec<u32> {
    let mut ids: Vec<u32> = header
        .keyslots
        .iter()
        .filter(|slot| slot.enabled)
        .map(|slot| slot.id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Facts gathered before converting a LUKS1 header to LUKS2.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ConvertPreflight {
    pub device: String,
    pub uuid: String,
    pub keyslots: Vec<u32>,
    pub payload_offset: Option<u64>,
    pub in_use: Vec<String>,
    pub crypttab_options: Vec<String>,
}

/// Validate a closed, on-device LUKS1 volume before conversion.
pub fn preflight_luks2_conversion(
    runner: &dyn CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
    entry: Option<&CrypttabEntry>,
) -> Result<ConvertPreflight> {
    let mut crypttab_options = Vec::new();
    let mut header_device: Option<String> = None;
    if let Some(entry) = entry {
        let mode = super::parse_crypttab_mode(&entry.options);
        if mode.kind != crate::crypttab::OpenKind::Luks {
            bail!(
                "crypttab entry '{}' is not a LUKS volume ({}); only LUKS1 can be converted",
                entry.name,
                mode.kind.label()
            );
        }
        if let Some(raw) = entry.header_option() {
            match entry.header_path() {
                Some(path) => {
                    if !fs.path_exists(path) {
                        bail!("detached header {path} is missing; restore it before converting");
                    }
                    header_device = Some(path.to_string());
                }
                None => bail!(
                    "crypttab entry '{}' has an invalid header= path '{raw}'; it must be absolute with no control characters",
                    entry.name
                ),
            }
        }
        crypttab_options = entry.options.clone();
    }

    let header_target = header_device.as_deref().unwrap_or(device);
    let dump = cryptsetup::luks_dump(runner, header_target);
    if !dump.success {
        bail!(
            "cannot read a LUKS header on {}: {}; repair or restore the header first",
            device,
            first_nonempty_line(&dump.stderr)
                .unwrap_or_else(|| "cryptsetup luksDump failed".into())
        );
    }
    let Some(header) = cryptsetup::parse_luks_dump(&dump.stdout) else {
        bail!("{device} is not a readable LUKS header; repair or restore it first");
    };
    match header.version {
        1 => {}
        2 => bail!("{device} is already LUKS2"),
        version => bail!("unsupported LUKS header version {version}"),
    }

    let in_use = super::in_place_guard_reasons(runner, fs, device);
    if !in_use.is_empty() {
        bail!(
            "device is in use ({}); close/unmount it before converting",
            in_use.join(", ")
        );
    }

    Ok(ConvertPreflight {
        device: device.to_string(),
        uuid: header.uuid.clone(),
        keyslots: enabled_keyslot_ids(&header),
        payload_offset: luks1_payload_offset(&dump.stdout),
        in_use,
        crypttab_options,
    })
}

pub fn convert_to_luks2_plan(device: &str) -> CommandPlan {
    let args = if device.starts_with('-') {
        vec![
            "convert".into(),
            "--type".into(),
            "luks2".into(),
            "--".into(),
            device.to_string(),
        ]
    } else {
        vec![
            "convert".into(),
            device.to_string(),
            "--type".into(),
            "luks2".into(),
        ]
    };
    CommandPlan::new("cryptsetup", args).with_note(
        "converts the LUKS1 header in place to LUKS2; the encrypted data is not reencrypted",
    )
}

/// Result of checking the header after a conversion.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ConvertVerification {
    pub version: Option<u8>,
    pub uuid: Option<String>,
    pub keyslots_before: Vec<u32>,
    pub keyslots_after: Vec<u32>,
    pub payload_offset_before: Option<u64>,
    pub payload_offset_after: Option<u64>,
    pub key_test: Option<bool>,
    pub problems: Vec<String>,
}

/// Re-read the header after conversion and prove nothing moved or was lost.
pub fn verify_luks2_conversion(
    runner: &dyn CommandRunner,
    device: &str,
    header: &HeaderSource,
    before: &ConvertPreflight,
    key_file: Option<&Path>,
) -> ConvertVerification {
    let header_target = match &header.detached {
        Some(path) => path.to_string_lossy().into_owned(),
        None => device.to_string(),
    };
    let mut verification = ConvertVerification {
        keyslots_before: before.keyslots.clone(),
        payload_offset_before: before.payload_offset,
        ..Default::default()
    };

    let dump = cryptsetup::luks_dump(runner, &header_target);
    if !dump.success {
        verification
            .problems
            .push("header cannot be read after conversion".into());
        return verification;
    }
    match cryptsetup::parse_luks_dump(&dump.stdout) {
        Some(header) => {
            verification.version = Some(header.version);
            if !header.uuid.is_empty() {
                verification.uuid = Some(header.uuid.clone());
            }
            verification.keyslots_after = enabled_keyslot_ids(&header);
            if header.version != 2 {
                verification.problems.push(format!(
                    "header version is {} after conversion (expected 2)",
                    header.version
                ));
            }
            if !before.uuid.is_empty() && header.uuid != before.uuid {
                verification.problems.push(format!(
                    "UUID changed after conversion ({} -> {})",
                    before.uuid, header.uuid
                ));
            }
            for id in &before.keyslots {
                if !verification.keyslots_after.contains(id) {
                    verification
                        .problems
                        .push(format!("keyslot {id} missing after conversion"));
                }
            }
        }
        None => verification
            .problems
            .push("header is unreadable after conversion".into()),
    }

    if let Some(json) = cryptsetup::luks_dump_json(runner, &header_target) {
        verification.payload_offset_after = luks2_payload_offset(&json);
    }
    if let (Some(before_offset), Some(after_offset)) = (
        verification.payload_offset_before,
        verification.payload_offset_after,
    ) {
        if before_offset != after_offset {
            verification.problems.push(format!(
                "payload offset changed ({before_offset} -> {after_offset} sectors); the data segment moved"
            ));
        }
    }

    if let Some(key_file) = key_file {
        let mut plan = super::verify_key_plan(device, key_file);
        header.apply(&mut plan);
        let output = plan.run(runner);
        verification.key_test = Some(output.success);
        if !output.success {
            verification.problems.push(format!(
                "the supplied key no longer unlocks the volume: {}",
                first_nonempty_line(&output.stderr)
                    .unwrap_or_else(|| "cryptsetup open --test-passphrase failed".into())
            ));
        }
    }
    verification
}

#[derive(Debug, Clone, Default)]
pub struct ConvertOutcome {
    pub backup: PathBuf,
    pub preflight: ConvertPreflight,
    pub backup_output: Option<CommandOutput>,
    pub convert_output: Option<CommandOutput>,
    pub verification: ConvertVerification,
    pub problems: Vec<String>,
}

/// Backup (unique path), verify the backup, convert, verify the result.
/// Preflight failures and backup failures abort before any header write.
pub fn run_luks2_conversion(
    runner: &dyn CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
    entry: Option<&CrypttabEntry>,
    header: &HeaderSource,
    backup: &Path,
    key_file: Option<&Path>,
) -> Result<ConvertOutcome> {
    let preflight = preflight_luks2_conversion(runner, fs, device, entry)?;
    let header_target = match &header.detached {
        Some(path) => path.to_string_lossy().into_owned(),
        None => device.to_string(),
    };
    let mut outcome = ConvertOutcome {
        backup: backup.to_path_buf(),
        preflight: preflight.clone(),
        ..Default::default()
    };

    let backup_output = run_header_backup_with_header(runner, device, backup, header)?;
    if !backup_output.success {
        outcome.backup_output = Some(backup_output);
        bail!("header backup failed; conversion was not started");
    }
    let check = verify_header_backup(runner, &header_target, backup);
    outcome.backup_output = Some(backup_output);
    if check.verdict != HeaderBackupVerdict::Match {
        bail!(
            "backup verification failed ({}); conversion was not started. Backup: {}",
            summarize_backup_check(&check),
            backup.display()
        );
    }

    let mut convert_plan = convert_to_luks2_plan(device);
    header.apply(&mut convert_plan);
    let convert_output = convert_plan.run(runner);
    let convert_ok = convert_output.success;
    let convert_stderr = first_nonempty_line(&convert_output.stderr);
    outcome.convert_output = Some(convert_output);
    if !convert_ok {
        bail!(
            "cryptsetup convert failed{}; the header may be in a mixed state. Backup: {}. Restore it with restore-header if the volume no longer opens.",
            convert_stderr
                .map(|line| format!(": {line}"))
                .unwrap_or_default(),
            backup.display()
        );
    }

    outcome.verification = verify_luks2_conversion(runner, device, header, &preflight, key_file);
    outcome.problems = outcome.verification.problems.clone();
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
    use crate::testkit::{FakeFs, MockRunner};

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
    fn legacy_backup_hint_finds_tagged_and_numbered_backups() {
        let dir = tempfile::tempdir().unwrap();
        let fs = crate::testkit::RealFs;
        let new_path = dir.path().join("headers/cryptroot.bak");
        let legacy_dir = dir.path().join("legacy");
        std::fs::create_dir_all(&legacy_dir).unwrap();

        // Nothing legacy -> None.
        assert!(legacy_backup_hint_in(&fs, &new_path, &legacy_dir, "cryptroot").is_none());

        // Token exports are not header backups.
        std::fs::write(legacy_dir.join("cryptroot.token-0.json"), b"{}").unwrap();
        assert!(legacy_backup_hint_in(&fs, &new_path, &legacy_dir, "cryptroot").is_none());

        // A tagged backup is found even without the plain one.
        std::fs::write(legacy_dir.join("cryptroot.pre-token.bak"), b"old").unwrap();
        let hint = legacy_backup_hint_in(&fs, &new_path, &legacy_dir, "cryptroot").unwrap();
        assert!(hint.contains("cryptroot.pre-token.bak"), "{hint}");
        assert!(hint.contains(&new_path.display().to_string()), "{hint}");
        assert!(hint.contains("no longer read automatically"), "{hint}");

        // The plain backup wins; the rest are summarized.
        std::fs::write(legacy_dir.join("cryptroot.bak"), b"old").unwrap();
        std::fs::write(legacy_dir.join("cryptroot-1.bak"), b"old").unwrap();
        let hint = legacy_backup_hint_in(&fs, &new_path, &legacy_dir, "cryptroot").unwrap();
        assert!(
            hint.contains(&format!(
                "{} (and 2 more)",
                legacy_dir.join("cryptroot.bak").display()
            )),
            "{hint}"
        );

        // A device whose name is only a prefix of another is not matched.
        assert!(legacy_backup_hint_in(&fs, &new_path, &legacy_dir, "crypt").is_none());

        // New path present -> None (even if legacy exists).
        std::fs::create_dir_all(new_path.parent().unwrap()).unwrap();
        std::fs::write(&new_path, b"new").unwrap();
        assert!(legacy_backup_hint_in(&fs, &new_path, &legacy_dir, "cryptroot").is_none());

        // Public entry point: an existing new backup suppresses the hint.
        let backup_dir = dir.path().join("backups");
        std::fs::create_dir_all(crate::paths::header_backup_dir(&backup_dir)).unwrap();
        std::fs::write(
            crate::paths::header_backup_path(&backup_dir, "cryptroot"),
            b"x",
        )
        .unwrap();
        assert!(legacy_backup_hint(&fs, &backup_dir, "cryptroot").is_none());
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

    #[test]
    fn available_header_backup_path_puts_the_counter_before_the_extension() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("cryptroot.bak");
        assert_eq!(available_header_backup_path(&base), base);
        std::fs::write(&base, b"x").unwrap();
        assert_eq!(
            available_header_backup_path(&base),
            dir.path().join("cryptroot-1.bak")
        );
        std::fs::write(dir.path().join("cryptroot-1.bak"), b"x").unwrap();
        assert_eq!(
            available_header_backup_path(&base),
            dir.path().join("cryptroot-2.bak")
        );
    }

    #[test]
    fn available_header_backup_path_handles_multi_part_and_extensionless_names() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("cryptroot.token-0.json");
        std::fs::write(&token, b"x").unwrap();
        assert_eq!(
            available_header_backup_path(&token),
            dir.path().join("cryptroot.token-0-1.json")
        );
        let plain = dir.path().join("backup");
        std::fs::write(&plain, b"x").unwrap();
        assert_eq!(
            available_header_backup_path(&plain),
            dir.path().join("backup-1")
        );
    }

    const LUKS1_DUMP: &str = "\
Version:        1
Cipher name:    aes
Cipher mode:    xts-plain64
Hash spec:      sha256
Payload offset: 4096
MK bits:        512
MK iterations:  100000
UUID:           uuid-1

Key Slot 0: ENABLED
\tIterations:     100000
Key Slot 1: DISABLED
";

    const LUKS2_DUMP: &str = "\
Version:        2
UUID:           uuid-1

Keyslots:
  0: luks2
";

    fn quiet_host(runner: &MockRunner) {
        runner.on("findmnt", |_, _| CommandOutput::ok(""));
        runner.on("lsblk", |_, _| CommandOutput::ok(""));
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
    }

    #[test]
    fn payload_offset_helpers_read_sectors_from_both_formats() {
        assert_eq!(luks1_payload_offset(LUKS1_DUMP), Some(4096));
        assert_eq!(luks1_payload_offset("Version: 1\n"), None);
        // cryptsetup writes the LUKS2 offset in bytes: 16 MiB, 1 MiB.
        let json = serde_json::json!({"segments": {"0": {"offset": "16777216"}}});
        assert_eq!(luks2_payload_offset(&json), Some(32768));
        let numeric = serde_json::json!({"segments": {"0": {"offset": 1048576}}});
        assert_eq!(luks2_payload_offset(&numeric), Some(2048));
        assert_eq!(luks2_payload_offset(&serde_json::json!({})), None);
    }

    #[test]
    fn convert_plan_keeps_options_before_the_terminator() {
        let normal = convert_to_luks2_plan("/dev/sda1");
        assert_eq!(normal.args, ["convert", "/dev/sda1", "--type", "luks2"]);
        let dashed = convert_to_luks2_plan("-disk.img");
        assert_eq!(
            dashed.args,
            ["convert", "--type", "luks2", "--", "-disk.img"]
        );
    }

    #[test]
    fn preflight_accepts_closed_luks1_and_records_slots_and_offset() {
        let runner = MockRunner::new();
        quiet_host(&runner);
        runner.on("cryptsetup", |args, _| {
            if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS1_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new().with_block("/dev/sda1");
        let preflight = preflight_luks2_conversion(&runner, &fs, "/dev/sda1", None).unwrap();
        assert_eq!(preflight.uuid, "uuid-1");
        assert_eq!(preflight.keyslots, vec![0]);
        assert_eq!(preflight.payload_offset, Some(4096));
        assert!(preflight.in_use.is_empty());
    }

    #[test]
    fn preflight_accepts_a_closed_luks1_file_container() {
        let runner = MockRunner::new();
        quiet_host(&runner);
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        runner.on("cryptsetup", |args, _| {
            if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS1_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new().with_regular("/tmp/verify1.img");

        let preflight = preflight_luks2_conversion(&runner, &fs, "/tmp/verify1.img", None).unwrap();
        assert!(
            preflight.in_use.is_empty(),
            "a closed container's own header is not an in-use reason: {:?}",
            preflight.in_use
        );
    }

    #[test]
    fn preflight_refuses_luks2_and_unreadable_headers() {
        let runner = MockRunner::new();
        quiet_host(&runner);
        runner.on("cryptsetup", |args, _| {
            if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS2_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new().with_block("/dev/sda1");
        let err = preflight_luks2_conversion(&runner, &fs, "/dev/sda1", None).unwrap_err();
        assert!(err.to_string().contains("already LUKS2"), "{err}");

        let broken = MockRunner::new();
        quiet_host(&broken);
        broken.on("cryptsetup", |_, _| CommandOutput::fail(1, "bad header"));
        let err = preflight_luks2_conversion(&broken, &fs, "/dev/sda1", None).unwrap_err();
        assert!(err.to_string().contains("bad header"), "{err}");
    }

    #[test]
    fn preflight_refuses_detached_headers_and_non_luks_entries() {
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1");
        let detached = CrypttabEntry {
            name: "data".into(),
            device: "/dev/sda1".into(),
            keyfile: "-".into(),
            options: vec!["luks".into(), "header=/mnt/usb/hdr".into()],
        };
        let err =
            preflight_luks2_conversion(&runner, &fs, "/dev/sda1", Some(&detached)).unwrap_err();
        assert!(err.to_string().contains("detached header"), "{err}");

        let plain = CrypttabEntry {
            name: "data".into(),
            device: "/dev/sda1".into(),
            keyfile: "-".into(),
            options: vec!["plain".into()],
        };
        let err = preflight_luks2_conversion(&runner, &fs, "/dev/sda1", Some(&plain)).unwrap_err();
        assert!(err.to_string().contains("not a LUKS volume"), "{err}");
    }

    #[test]
    fn preflight_refuses_an_in_use_device() {
        let runner = MockRunner::new();
        quiet_host(&runner);
        runner.on("dmsetup", |_, _| CommandOutput::ok("cryptroot\n"));
        runner.on("cryptsetup", |args, _| {
            match args.first().map(String::as_str) {
                Some("luksDump") => CommandOutput::ok(LUKS1_DUMP),
                Some("status") => CommandOutput::ok("  device: /dev/sda1\n"),
                _ => CommandOutput::ok(""),
            }
        });
        let fs = FakeFs::new().with_block("/dev/sda1");
        let err = preflight_luks2_conversion(&runner, &fs, "/dev/sda1", None).unwrap_err();
        assert!(err.to_string().contains("in use"), "{err}");
    }

    #[test]
    fn verification_flags_uuid_keyslot_and_payload_offset_changes() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.iter().any(|arg| arg == "--dump-json-metadata") {
                // 4 MiB in bytes, as cryptsetup writes it.
                CommandOutput::ok(r#"{"segments":{"0":{"offset":"4194304"}}}"#)
            } else if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS2_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let before = ConvertPreflight {
            device: "/dev/sda1".into(),
            uuid: "uuid-1".into(),
            keyslots: vec![0, 2],
            payload_offset: Some(4096),
            ..Default::default()
        };
        let verification = verify_luks2_conversion(
            &runner,
            "/dev/sda1",
            &HeaderSource::default(),
            &before,
            Some(Path::new("/tmp/key")),
        );
        assert_eq!(verification.version, Some(2));
        assert_eq!(verification.keyslots_after, vec![0]);
        assert_eq!(verification.payload_offset_after, Some(8192));
        assert!(verification
            .problems
            .iter()
            .any(|p| p.contains("keyslot 2 missing")));
        assert!(verification
            .problems
            .iter()
            .any(|p| p.contains("payload offset changed")));
    }

    #[test]
    fn verification_does_not_flag_a_luks2_offset_expressed_in_bytes() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.iter().any(|arg| arg == "--dump-json-metadata") {
                // The same 2 MiB payload offset the LUKS1 dump reports as
                // 4096 sectors, but in bytes as cryptsetup writes it.
                CommandOutput::ok(r#"{"segments":{"0":{"offset":"2097152"}}}"#)
            } else if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS2_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let before = ConvertPreflight {
            uuid: "uuid-1".into(),
            keyslots: vec![0],
            payload_offset: Some(4096),
            ..Default::default()
        };
        let verification = verify_luks2_conversion(
            &runner,
            "/dev/sda1",
            &HeaderSource::default(),
            &before,
            None,
        );
        assert_eq!(verification.payload_offset_after, Some(4096));
        assert!(
            verification
                .problems
                .iter()
                .all(|p| !p.contains("payload offset changed")),
            "{:?}",
            verification.problems
        );
    }

    #[test]
    fn verification_flags_a_failed_key_test() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("open") {
                CommandOutput::fail(2, "No key available with this passphrase.")
            } else if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS2_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let before = ConvertPreflight {
            uuid: "uuid-1".into(),
            keyslots: vec![0],
            ..Default::default()
        };
        let verification = verify_luks2_conversion(
            &runner,
            "/dev/sda1",
            &HeaderSource::default(),
            &before,
            Some(Path::new("/tmp/key")),
        );
        assert_eq!(verification.key_test, Some(false));
        assert!(verification
            .problems
            .iter()
            .any(|p| p.contains("no longer unlocks")));
    }

    #[test]
    fn verify_conversion_without_key_skips_key_test() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.iter().any(|arg| arg == "--dump-json-metadata") {
                CommandOutput::ok(r#"{"segments":{"0":{"offset":"2097152"}}}"#)
            } else if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(LUKS2_DUMP)
            } else {
                CommandOutput::ok("")
            }
        });
        let before = ConvertPreflight {
            uuid: "uuid-1".into(),
            keyslots: vec![0],
            payload_offset: Some(4096),
            ..Default::default()
        };
        let verification = verify_luks2_conversion(
            &runner,
            "/dev/sda1",
            &HeaderSource::default(),
            &before,
            None,
        );
        assert_eq!(verification.key_test, None);
        assert!(runner
            .calls()
            .iter()
            .all(|call| !(call.program == "cryptsetup" && call.args.iter().any(|a| a == "open"))));
    }

    #[test]
    fn verify_header_backup_reuses_live_header_and_json() {
        let runner = MockRunner::new();
        let luks2_text = "\
LUKS2 header:
  Version:        2
  UUID:           uuid-2
  Label:          (no label)
  Subsystem:      (no subsystem)
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id
  Keyslots:
    0: luks2
";
        let luks2_json = r#"{"keyslots":{"0":{"type":"luks2"}},"tokens":{},"digests":{"0":{"type":"pbkdf2"}},"segments":{"0":{"type":"crypt"}},"config":{"json_size":"12288","keyslots_size":"16744448"}}"#;
        let luks2_text = luks2_text.to_string();
        let luks2_json = luks2_json.to_string();
        let luks2_text2 = luks2_text.clone();
        let luks2_json2 = luks2_json.clone();
        runner.on("cryptsetup", move |args, _| {
            if args.iter().any(|a| a == "luksDump")
                && args.iter().any(|a| a == "--dump-json-metadata")
            {
                return CommandOutput::ok(luks2_json2.clone());
            }
            if args.first().map(String::as_str) == Some("luksDump") {
                return CommandOutput::ok(luks2_text2.clone());
            }
            CommandOutput::ok("")
        });
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("header.img");
        std::fs::write(&backup, b"backup").unwrap();

        let baseline = verify_header_backup_with_live(&runner, "/dev/sda1", &backup, None, None);
        let baseline_calls = runner.calls_for("cryptsetup").len();

        runner.clear_calls();

        let live = crate::backend::cryptsetup::parse_luks_dump(&luks2_text).unwrap();
        let live_json: serde_json::Value = serde_json::from_str(&luks2_json).unwrap();
        let reused = verify_header_backup_with_live(
            &runner,
            "/dev/sda1",
            &backup,
            Some(&live),
            Some(&live_json),
        );
        let reused_calls = runner.calls_for("cryptsetup");

        assert_eq!(baseline.verdict, reused.verdict);
        assert_eq!(baseline.metadata_limited, reused.metadata_limited);
        assert_eq!(baseline.uuid_match, reused.uuid_match);
        let live_dumps: Vec<_> = reused_calls
            .iter()
            .filter(|c| c.args.iter().any(|a| a == "/dev/sda1"))
            .collect();
        assert!(
            live_dumps.is_empty(),
            "live device dumped again: {live_dumps:?}"
        );
        assert!(reused_calls.len() < baseline_calls);
    }

    #[test]
    fn verify_header_backup_reuse_matches_baseline_across_verdicts() {
        use crate::model::HeaderBackupVerdict;

        fn text(uuid: &str, token: bool) -> String {
            let tokens = if token {
                "Tokens:\n  0: systemd-fido2\n\tKeyslot:    1\n"
            } else {
                ""
            };
            format!(
                "LUKS2 header:\n  Version:        2\n  UUID:           {uuid}\n  Label:          (no label)\n  Subsystem:      (no subsystem)\n  Cipher:         aes-xts-plain64\n  Cipher key:     256 bits\n  PBKDF:          argon2id\n  Keyslots:\n    0: luks2\n{tokens}"
            )
        }
        fn json(token: bool, extra_keyslot: bool) -> String {
            let keyslots = if extra_keyslot {
                r#"{"0":{"type":"luks2"},"1":{"type":"luks2"}}"#
            } else {
                r#"{"0":{"type":"luks2"}}"#
            };
            let tokens = if token {
                r#"{"0":{"type":"systemd-fido2","keyslots":[1]}}"#
            } else {
                "{}"
            };
            format!(
                r#"{{"keyslots":{keyslots},"tokens":{tokens},"digests":{{"0":{{"type":"pbkdf2"}}}},"segments":{{"0":{{"type":"crypt"}}}},"config":{{"json_size":"12288"}}}}"#
            )
        }

        struct VerdictCase {
            name: &'static str,
            live_text: String,
            backup_text: String,
            live_json: Option<String>,
            backup_json: Option<String>,
            verdict: HeaderBackupVerdict,
            limited: bool,
        }
        let cases = vec![
            VerdictCase {
                name: "match tokenless",
                live_text: text("uuid-2", false),
                backup_text: text("uuid-2", false),
                live_json: Some(json(false, false)),
                backup_json: Some(json(false, false)),
                verdict: HeaderBackupVerdict::Match,
                limited: false,
            },
            VerdictCase {
                name: "match token",
                live_text: text("uuid-2", true),
                backup_text: text("uuid-2", true),
                live_json: Some(json(true, false)),
                backup_json: Some(json(true, false)),
                verdict: HeaderBackupVerdict::Match,
                limited: false,
            },
            VerdictCase {
                name: "stale token in json",
                live_text: text("uuid-2", true),
                backup_text: text("uuid-2", false),
                live_json: Some(json(true, false)),
                backup_json: Some(json(false, false)),
                verdict: HeaderBackupVerdict::Stale,
                limited: false,
            },
            VerdictCase {
                name: "stale extra keyslot in json",
                live_text: text("uuid-2", false),
                backup_text: text("uuid-2", false),
                live_json: Some(json(false, true)),
                backup_json: Some(json(false, false)),
                verdict: HeaderBackupVerdict::Stale,
                limited: false,
            },
            VerdictCase {
                name: "invalid uuid",
                live_text: text("uuid-2", false),
                backup_text: text("uuid-other", false),
                live_json: Some(json(false, false)),
                backup_json: Some(json(false, false)),
                verdict: HeaderBackupVerdict::Invalid,
                limited: false,
            },
            VerdictCase {
                name: "stale token text fallback",
                live_text: text("uuid-2", true),
                backup_text: text("uuid-2", false),
                live_json: None,
                backup_json: None,
                verdict: HeaderBackupVerdict::Stale,
                limited: true,
            },
        ];

        for VerdictCase {
            name,
            live_text,
            backup_text,
            live_json,
            backup_json,
            verdict,
            limited,
        } in cases
        {
            let runner = MockRunner::new();
            let dir = tempfile::tempdir().unwrap();
            let backup = dir.path().join("header.img");
            std::fs::write(&backup, b"backup").unwrap();
            let backup_str = backup.to_string_lossy().into_owned();
            let live_text_c = live_text.clone();
            let backup_text_c = backup_text.clone();
            let live_json_c = live_json.clone();
            let backup_json_c = backup_json.clone();
            let backup_str_c = backup_str.clone();
            runner.on("cryptsetup", move |args, _| {
                let is_backup = args.iter().any(|a| a == &backup_str_c);
                if args.iter().any(|a| a == "--dump-json-metadata") {
                    let body = if is_backup {
                        &backup_json_c
                    } else {
                        &live_json_c
                    };
                    return match body {
                        Some(s) => CommandOutput::ok(s.clone()),
                        None => CommandOutput::fail(1, "no json"),
                    };
                }
                if args.first().map(String::as_str) == Some("luksDump") {
                    return CommandOutput::ok(if is_backup {
                        backup_text_c.clone()
                    } else {
                        live_text_c.clone()
                    });
                }
                CommandOutput::ok("")
            });
            let _ = backup_str;

            let baseline =
                verify_header_backup_with_live(&runner, "/dev/sda1", &backup, None, None);
            let baseline_calls = runner.calls_for("cryptsetup").len();
            assert_eq!(baseline.verdict, verdict, "{name}: baseline verdict");
            assert_eq!(
                baseline.metadata_limited, limited,
                "{name}: baseline metadata_limited"
            );

            runner.clear_calls();
            let live = crate::backend::cryptsetup::parse_luks_dump(&live_text).unwrap();
            let live_json_value: Option<serde_json::Value> = live_json
                .as_deref()
                .map(|s| serde_json::from_str(s).unwrap());
            let reused = verify_header_backup_with_live(
                &runner,
                "/dev/sda1",
                &backup,
                Some(&live),
                live_json_value.as_ref(),
            );
            let reused_calls = runner.calls_for("cryptsetup");

            assert_eq!(reused.verdict, baseline.verdict, "{name}: verdict");
            assert_eq!(
                reused.metadata_limited, baseline.metadata_limited,
                "{name}: metadata_limited"
            );
            assert_eq!(reused.uuid_match, baseline.uuid_match, "{name}: uuid_match");
            assert_eq!(
                format!("{:?}", reused.differences),
                format!("{:?}", baseline.differences),
                "{name}: differences"
            );
            let live_text_dumps: Vec<_> = reused_calls
                .iter()
                .filter(|c| {
                    c.args.first().map(String::as_str) == Some("luksDump")
                        && !c.args.iter().any(|a| a == "--dump-json-metadata")
                        && c.args.iter().any(|a| a == "/dev/sda1")
                })
                .collect();
            assert!(
                live_text_dumps.is_empty(),
                "{name}: live text dumped again: {live_text_dumps:?}"
            );
            if live_json.is_some() {
                let live_any: Vec<_> = reused_calls
                    .iter()
                    .filter(|c| c.args.iter().any(|a| a == "/dev/sda1"))
                    .collect();
                assert!(
                    live_any.is_empty(),
                    "{name}: live device dumped again: {live_any:?}"
                );
                assert!(
                    reused_calls.len() < baseline_calls,
                    "{name}: reused calls {} !< baseline {baseline_calls}",
                    reused_calls.len()
                );
            }
        }
    }
}
