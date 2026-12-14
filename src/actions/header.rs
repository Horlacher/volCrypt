//! Header backup/restore + private directory helpers.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};

use crate::backend::{CommandOutput, CommandRunner};

use super::CommandPlan;

pub fn default_header_backup_path(name: &str) -> PathBuf {
    PathBuf::from("/var/backups/disk-headers").join(format!("{name}.bak"))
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
}
