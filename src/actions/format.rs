//! LUKS format planning + keyfile creation.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use super::header::prepare_header_dir;
use super::CommandPlan;

/// Minimum size of a newly created file container (LUKS2 needs roughly
/// 16 MiB of header/keyslot area; 32 MiB leaves headroom).
pub const MIN_CONTAINER_SIZE_BYTES: u64 = 32 * 1024 * 1024;

/// Parse a container size such as `1G`, `512M`, `32MiB` or a plain byte
/// count, enforcing [`MIN_CONTAINER_SIZE_BYTES`].
pub fn parse_container_size(input: &str) -> std::result::Result<u64, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("size is required".into());
    }
    let number_end = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number_text, suffix) = text.split_at(number_end);
    let number: f64 = number_text
        .parse()
        .map_err(|_| format!("invalid size '{input}'"))?;
    if !number.is_finite() || number <= 0.0 {
        return Err(format!("invalid size '{input}'"));
    }
    let suffix = suffix.trim().to_ascii_lowercase();
    let multiplier: f64 = match suffix.as_str() {
        "" | "b" => 1.0,
        "k" | "kib" => 1024.0,
        "m" | "mib" => 1024.0_f64.powi(2),
        "g" | "gib" => 1024.0_f64.powi(3),
        "t" | "tib" => 1024.0_f64.powi(4),
        "p" | "pib" => 1024.0_f64.powi(5),
        "kb" | "mb" | "gb" | "tb" | "pb" => {
            return Err(format!(
                "invalid size '{input}': ambiguous unit '{suffix}'; use K/M/G/T/P or KiB/MiB/GiB/TiB/PiB (binary)"
            ))
        }
        _ => return Err(format!("invalid size '{input}': unknown unit '{suffix}'")),
    };
    let bytes = number * multiplier;
    if bytes > u64::MAX as f64 {
        return Err(format!("invalid size '{input}': size is too large"));
    }
    let size = bytes.round() as u64;
    if size < MIN_CONTAINER_SIZE_BYTES {
        return Err(format!(
            "size {size} bytes is below the minimum container size of 32 MiB"
        ));
    }
    Ok(size)
}

/// Human-readable form of a container size (`1G`, `512M`, ...).
pub fn format_container_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "K", "M", "G", "T", "P"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else if value.fract() == 0.0 {
        format!("{}{}", value as u64, UNITS[unit])
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

/// Create a new sparse container file of `size_bytes` with mode 0600.
///
/// Uses `create_new`, so an existing file (or symlink) is never followed or
/// truncated, and writes no data blocks beyond what the filesystem needs
/// for the sparse length (`set_len`).
pub fn create_container_file(path: &Path, size_bytes: u64) -> Result<PathBuf> {
    if size_bytes < MIN_CONTAINER_SIZE_BYTES {
        anyhow::bail!(
            "container size {} bytes is below the minimum of {} bytes (32 MiB)",
            size_bytes,
            MIN_CONTAINER_SIZE_BYTES
        );
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if !parent.exists() {
                anyhow::bail!("parent directory {} does not exist", parent.display());
            }
            if !parent.is_dir() {
                anyhow::bail!("parent path {} is not a directory", parent.display());
            }
        }
    }
    let mut created = false;
    let result = (|| -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating container file {}", path.display()))?;
        created = true;
        // Explicit fchmod: the open mode above is still masked by umask.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on container file {}", path.display()))?;
        file.set_len(size_bytes)
            .with_context(|| format!("sizing container file {}", path.display()))?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = result {
        if created {
            let _ = std::fs::remove_file(path);
        }
        return Err(err);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(path.to_path_buf())
}

/// Warnings about the directory a new container file would be created in.
pub fn container_parent_warnings(path: &Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Vec::new();
    };
    match std::fs::metadata(parent) {
        Ok(meta) if meta.permissions().mode() & 0o002 != 0 => vec![format!(
            "parent directory {} is world-writable",
            parent.display()
        )],
        _ => Vec::new(),
    }
}

/// Create a random 64-byte keyfile with mode 0600.
pub fn create_random_keyfile(path: &Path) -> Result<PathBuf> {
    use zeroize::Zeroize;
    let mut random = [0u8; 64];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut random))
        .with_context(|| "reading /dev/urandom")?;
    prepare_header_dir(path)?;
    let mut created = false;
    let result = (|| -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating keyfile {}", path.display()))?;
        created = true;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on keyfile {}", path.display()))?;
        file.write_all(&random)?;
        file.sync_all()?;
        Ok(())
    })();
    random.zeroize();
    if let Err(err) = result {
        if created {
            let _ = std::fs::remove_file(path);
        }
        return Err(err);
    }
    if let Some(parent) = path.parent() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(path.to_path_buf())
}

/// Remove a generated key file after a failed action and describe the outcome.
pub fn remove_generated_keyfile(path: &Path) -> String {
    match std::fs::remove_file(path) {
        Ok(()) => format!("Generated key file {} was removed.", path.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            format!("Generated key file {} was removed.", path.display())
        }
        Err(err) => format!(
            "Generated key file {} could not be removed: {err}.",
            path.display()
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LuksVersion {
    Luks1,
    Luks2,
}

impl LuksVersion {
    pub fn label(self) -> &'static str {
        match self {
            LuksVersion::Luks1 => "luks1",
            LuksVersion::Luks2 => "luks2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatPbkdf {
    Argon2id {
        memory_kib: u64,
        /// Target time cryptsetup spends deriving the key, in milliseconds.
        iter_time_ms: u64,
        threads: u32,
    },
    Pbkdf2 {
        iterations: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatOptions {
    pub device: String,
    pub version: LuksVersion,
    pub cipher: String,
    pub key_size: u32,
    pub pbkdf: FormatPbkdf,
    /// LUKS2 header label written at format time.
    pub label: Option<String>,
    /// LUKS2 header subsystem written at format time.
    pub subsystem: Option<String>,
    pub key_file: Option<PathBuf>,
    /// The key file does not exist yet; create it when the format is confirmed.
    pub create_key_file: bool,
    /// Detached header file. When set, LUKS metadata is written there instead
    /// of the data device (cryptsetup `--header`).
    pub header_path: Option<PathBuf>,
}

impl FormatOptions {
    pub fn defaults(device: impl Into<String>, version: LuksVersion) -> Self {
        let (cipher, key_size) = match version {
            LuksVersion::Luks1 => ("aes-xts-plain64", 512),
            LuksVersion::Luks2 => ("aes-xts-plain64", 512),
        };
        Self {
            device: device.into(),
            version,
            cipher: cipher.into(),
            key_size,
            pbkdf: match version {
                LuksVersion::Luks1 => FormatPbkdf::Pbkdf2 {
                    iterations: 100_000,
                },
                LuksVersion::Luks2 => FormatPbkdf::Argon2id {
                    memory_kib: 1_048_576,
                    iter_time_ms: 2000,
                    threads: 4,
                },
            },
            label: None,
            subsystem: None,
            key_file: None,
            create_key_file: false,
            header_path: None,
        }
    }
}

pub fn format_plan_with_passphrase(options: &FormatOptions, passphrase: &[u8]) -> CommandPlan {
    let mut plan = format_plan(options);
    if let Some(index) = plan.args.iter().position(|arg| arg == "--") {
        plan.args.insert(index, "--key-file=-".into());
    } else {
        let device = plan.args.pop().expect("format plan ends with the device");
        plan.args.push("--key-file=-".into());
        plan.args.push(device);
    }
    plan.stdin = Some(passphrase.to_vec());
    plan.note = Some(if passphrase.is_empty() {
        "would read passphrase from stdin at execution time (--key-file=-)".into()
    } else {
        "formatting with the provided passphrase (sent via stdin, not visible in the process list)"
            .into()
    });
    plan
}

/// Reasons a format target must not be written (mounted/active/root, or a
/// file container that already holds a LUKS header).
pub fn format_device_guard_reasons(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
) -> Vec<String> {
    let inv = crate::backend::findmnt_df::MountInventory::scan(runner, fs);
    guard_reasons_scanned(runner, fs, device, &inv, true)
}

/// In-use reasons for an in-place operation on an existing volume (e.g.
/// reencryption, header conversion or repair): like the format guard, but an
/// existing LUKS header is expected rather than a reason to refuse.
pub fn in_place_guard_reasons(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
) -> Vec<String> {
    let inv = crate::backend::findmnt_df::MountInventory::scan(runner, fs);
    guard_reasons_scanned(runner, fs, device, &inv, false)
}

fn guard_reasons_scanned(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
    inv: &crate::backend::findmnt_df::MountInventory,
    reject_existing_header: bool,
) -> Vec<String> {
    let mut reasons = Vec::new();
    let resolved = fs
        .resolve_link(device)
        .unwrap_or_else(|| device.to_string());
    let candidates = |value: &str| {
        let mut out = vec![value.to_string()];
        if let Some(r) = fs.resolve_link(value) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
        out
    };
    let targets = candidates(device);
    let resolved_targets = candidates(&resolved);

    // Mounted as a source itself (or has mounted descendants).
    let mut mount_roots: Vec<String> = Vec::new();
    for target in targets.iter().chain(resolved_targets.iter()) {
        if let Some(devno) = crate::backend::findmnt_df::device_devno(&inv.graph, fs, target) {
            if !mount_roots.iter().any(|r| r == &devno) {
                mount_roots.push(devno);
            }
        }
    }
    if !mount_roots.is_empty() {
        for m in inv.under(
            runner,
            &mount_roots,
            crate::backend::findmnt_df::DfRequest::None,
        ) {
            let msg = format!("mounted at {}", m.target);
            if !reasons.contains(&msg) {
                reasons.push(msg);
            }
        }
    }
    // Also check direct source match for non-graph/block-name cases.
    let mut mount_lookup_ok = inv.mount_scan_ok;
    for target in targets.iter().chain(resolved_targets.iter()) {
        let out = runner.run("findmnt", &["-n", "-o", "TARGET", "--", target]);
        if out.success {
            mount_lookup_ok = true;
            for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let msg = format!("mounted at {line}");
                if !reasons.contains(&msg) {
                    reasons.push(msg);
                }
            }
        }
    }
    if !mount_lookup_ok {
        reasons.push("mount state cannot be determined (findmnt failed)".into());
    }

    // Active mapper backing device.
    let is_file = fs.is_regular_file(device)
        || std::fs::metadata(device)
            .map(|meta| meta.is_file())
            .unwrap_or(false);
    let loop_files = if is_file {
        crate::backend::lsblk::loop_backing_files(runner)
    } else {
        std::collections::HashMap::new()
    };
    let open = crate::backend::dmsetup::open_mappings(runner);
    for name in open {
        let status = crate::backend::cryptsetup::status(runner, &name);
        if let Some(backing) = &status.device {
            let backing_candidates = candidates(backing);
            if backing_candidates
                .iter()
                .any(|b| targets.contains(b) || resolved_targets.contains(b))
            {
                reasons.push(format!("active mapper backing device for '{name}'"));
            }
        }
        // Loop-backed file containers report `/dev/loopN` as the device;
        // compare the backing file so a format target file is still caught.
        let mut file_candidates: Vec<String> = Vec::new();
        if let Some(file) = &status.loop_backing {
            file_candidates.push(file.clone());
        }
        if let Some(backing) = &status.device {
            if let Some(file) = loop_files.get(backing) {
                file_candidates.push(file.clone());
            }
        }
        let loop_device = status.device.clone().unwrap_or_default();
        for file in &file_candidates {
            let file_candidates_resolved = candidates(file);
            if file_candidates_resolved
                .iter()
                .any(|b| targets.contains(b) || resolved_targets.contains(b))
            {
                reasons.push(format!(
                    "attached to loop device {loop_device} (open mapper '{name}')"
                ));
            }
        }
    }

    if is_file
        && reject_existing_header
        && matches!(
            crate::backend::cryptsetup::detect_format(runner, fs, device, None),
            crate::model::HeaderProbe::Valid(_)
        )
    {
        reasons.push("already contains a LUKS header".into());
    }
    if is_file {
        let out = runner.run("losetup", &["-j", &resolved]);
        if !out.success {
            reasons.push("cannot check loop attachment (losetup failed)".into());
        } else {
            for line in out.stdout.lines() {
                if let Some(dev) = line
                    .split(':')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let dominated = reasons.iter().any(|r| {
                        r.starts_with(&format!("attached to loop device {dev}"))
                            && r.contains("open mapper")
                    });
                    if !dominated {
                        reasons.push(format!("attached to loop device {dev}"));
                    }
                }
            }
        }
    }

    // Root filesystem source.
    let root = runner.run("findmnt", &["-n", "-o", "SOURCE", "/"]);
    if root.success {
        let source = root.stdout.trim();
        if !source.is_empty() {
            let source_candidates = candidates(source);
            let source_real = fs
                .resolve_link(source)
                .unwrap_or_else(|| source.to_string());
            let mut all_source = source_candidates;
            if !all_source.contains(&source_real) {
                all_source.push(source_real);
            }
            if all_source
                .iter()
                .any(|s| targets.contains(s) || resolved_targets.contains(s))
            {
                reasons.push("backs the root filesystem".to_string());
            }
        }
    }

    reasons.sort();
    reasons.dedup();
    reasons
}

/// Guard reasons for a disk target: its own reasons plus, per child
/// partition, its reasons prefixed with the child path.
pub fn format_disk_guard_reasons(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
    child_paths: &[String],
) -> Vec<String> {
    let inv = crate::backend::findmnt_df::MountInventory::scan(runner, fs);
    let mut reasons = guard_reasons_scanned(runner, fs, device, &inv, true);
    for child in child_paths {
        for reason in guard_reasons_scanned(runner, fs, child, &inv, true) {
            reasons.push(format!("{child}: {reason}"));
        }
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

/// Guard reasons for a format target, aggregating over child partitions
/// when the device is a whole disk. Shared by the CLI and the TUI so both
/// enforce identical disk-child guards.
pub fn format_guard_reasons(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
) -> Vec<String> {
    let targets = crate::backend::lsblk::list_format_targets(runner, fs);
    let resolved = fs.resolve_link(device);
    let is_match = |block: &crate::backend::lsblk::BlockTarget| {
        block.path == device || resolved.as_deref() == Some(block.path.as_str())
    };
    let disk_path = match targets.iter().find(|block| {
        matches!(block.kind, crate::backend::lsblk::BlockTargetKind::Disk) && is_match(block)
    }) {
        Some(block) => Some(block.path.clone()),
        None if matches!(
            crate::backend::lsblk::device_block_kind(runner, device),
            Some(crate::backend::lsblk::BlockTargetKind::Disk)
        ) =>
        {
            Some(resolved.unwrap_or_else(|| device.to_string()))
        }
        None => None,
    };
    match disk_path {
        Some(disk_path) => {
            let children = crate::backend::lsblk::disk_child_paths(&disk_path, &targets);
            format_disk_guard_reasons(runner, fs, device, &children)
        }
        None => format_device_guard_reasons(runner, fs, device),
    }
}

pub fn format_plan(options: &FormatOptions) -> CommandPlan {
    let mut args = vec![
        "luksFormat".into(),
        "--batch-mode".into(),
        "--type".into(),
        options.version.label().into(),
        "--cipher".into(),
        options.cipher.clone(),
        "--key-size".into(),
        options.key_size.to_string(),
    ];
    if let Some(header) = &options.header_path {
        args.push("--header".into());
        args.push(header.to_string_lossy().into_owned());
    }
    match &options.pbkdf {
        FormatPbkdf::Argon2id {
            memory_kib,
            iter_time_ms,
            threads,
        } => {
            args.extend([
                "--pbkdf".into(),
                "argon2id".into(),
                "--pbkdf-memory".into(),
                memory_kib.to_string(),
                "--iter-time".into(),
                iter_time_ms.to_string(),
                "--pbkdf-parallel".into(),
                threads.to_string(),
            ]);
        }
        FormatPbkdf::Pbkdf2 { iterations } => {
            args.extend([
                "--pbkdf".into(),
                "pbkdf2".into(),
                "--pbkdf-force-iterations".into(),
                iterations.to_string(),
            ]);
        }
    }
    if let Some(key_file) = &options.key_file {
        args.push("--key-file".into());
        args.push(key_file.to_string_lossy().into_owned());
    }
    if options.version == LuksVersion::Luks2 {
        if let Some(label) = options.label.as_deref().filter(|label| !label.is_empty()) {
            args.push("--label".into());
            args.push(label.to_string());
        }
        if let Some(subsystem) = options
            .subsystem
            .as_deref()
            .filter(|subsystem| !subsystem.is_empty())
        {
            args.push("--subsystem".into());
            args.push(subsystem.to_string());
        }
    }
    if options.device.starts_with('-') {
        args.push("--".into());
    }
    args.push(options.device.clone());
    let mut plan = CommandPlan::new("cryptsetup", args);
    if options.create_key_file {
        if let Some(path) = &options.key_file {
            plan.note = Some(format!(
                "a random key file will be created at {}",
                path.display()
            ));
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    fn disk_with_mounted_child() -> MockRunner {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|arg| arg == "NAME,SIZE,TYPE,PKNAME") {
                CommandOutput::ok("sda 32G disk\nsda1 32G part sda\n")
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |args, _| {
            if args.iter().any(|arg| arg == "/dev/sda1") {
                CommandOutput::ok("/boot\n")
            } else {
                CommandOutput::ok("")
            }
        });
        runner
    }

    #[test]
    fn parse_container_size_accepts_units_and_plain_bytes() {
        assert_eq!(parse_container_size("1G").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_container_size("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_container_size("32MiB").unwrap(), 32 * 1024 * 1024);
        assert_eq!(
            parse_container_size("2gib").unwrap(),
            2 * 1024 * 1024 * 1024
        );
        assert_eq!(
            parse_container_size("1073741824").unwrap(),
            1024 * 1024 * 1024
        );
        assert_eq!(parse_container_size("1.5G").unwrap(), 1610612736);
        assert_eq!(parse_container_size("32768K").unwrap(), 32 * 1024 * 1024);
    }

    #[test]
    fn parse_container_size_rejects_ambiguous_decimal_units() {
        for input in ["1KB", "1MB", "1GB", "1TB", "1PB", "512mb"] {
            let err = parse_container_size(input).unwrap_err();
            assert!(err.contains("ambiguous"), "{input}: {err}");
            assert!(err.contains("binary"), "{input}: {err}");
        }
    }

    #[test]
    fn parse_container_size_rejects_too_small_and_garbage() {
        for input in ["1M", "31MiB", "1024", "0", "-1G", "abc", "", "1X", "1.2.3G"] {
            assert!(parse_container_size(input).is_err(), "{input}");
        }
        assert!(
            parse_container_size("1M").unwrap_err().contains("32 MiB"),
            "{}",
            parse_container_size("1M").unwrap_err()
        );
    }

    #[test]
    fn create_container_file_is_sparse_0600_and_never_truncates() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.img");
        let size = 64 * 1024 * 1024;
        create_container_file(&path, size).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), size);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        // Sparse: allocated blocks cover far less than the apparent size.
        assert!(meta.blocks() * 512 < size, "blocks={}", meta.blocks());
        // Second creation refuses instead of truncating.
        std::fs::write(&path, b"sentinel").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(create_container_file(&path, size).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // A symlink is not followed either.
        let link = dir.path().join("link.img");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(create_container_file(&link, size).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // Too-small sizes are rejected before touching the filesystem.
        let other = dir.path().join("small.img");
        assert!(create_container_file(&other, 1024).is_err());
        assert!(!other.exists());
        // A parent that is a regular file is rejected before creation.
        let not_a_dir = dir.path().join("file-parent");
        std::fs::write(&not_a_dir, b"").unwrap();
        let under_file = not_a_dir.join("child.img");
        let err = create_container_file(&under_file, size).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
        assert!(!under_file.exists());
        // The exact 0600 mode holds even under a restrictive umask. umask is
        // process-wide, so the check runs in a child process that selects
        // only the helper test below.
        let masked = dir.path().join("masked.img");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "actions::format::tests::create_container_file_keeps_0600_under_restrictive_umask",
                "--exact",
            ])
            .env("VOLCRYPT_UMASK_CHILD", &masked)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::metadata(&masked).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn create_container_file_keeps_0600_under_restrictive_umask() {
        let Some(path) = std::env::var_os("VOLCRYPT_UMASK_CHILD") else {
            return;
        };
        let previous_umask = unsafe { libc::umask(0o777) };
        let created = create_container_file(&PathBuf::from(path), 32 * 1024 * 1024);
        unsafe { libc::umask(previous_umask) };
        created.unwrap();
    }

    #[test]
    fn guard_blocks_file_with_luks_header_and_loop_attachment() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            match args.first().map(String::as_str) {
                Some("luksDump") => CommandOutput::ok("Version:        2\nUUID:           u-1\n"),
                Some("status") => {
                    CommandOutput::ok("  device: /dev/loop0\n  loop: /tmp/guard.img\n")
                }
                Some("config") => CommandOutput::fail(1, ""),
                _ => CommandOutput::fail(1, ""),
            }
        });
        runner.on("dmsetup", |_, _| CommandOutput::ok("vaultmap\n"));
        runner.on("losetup", |args, _| {
            if args.iter().any(|arg| arg == "-j") {
                CommandOutput::ok("/dev/loop0: []: (/tmp/guard.img)\n")
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| CommandOutput::fail(1, ""));
        runner.on("lsblk", |_, _| CommandOutput::ok(""));
        let fs = FakeFs::new().with_file_size("/tmp/guard.img", 1024 * 1024 * 1024);
        let reasons = format_guard_reasons(&runner, &fs, "/tmp/guard.img");
        assert!(
            reasons.iter().any(|r| r.contains("LUKS header")),
            "{reasons:?}"
        );
        let loop_reasons: Vec<_> = reasons
            .iter()
            .filter(|r| r.contains("loop device"))
            .collect();
        assert_eq!(
            loop_reasons.len(),
            1,
            "expected one loop attachment reason, got: {reasons:?}"
        );
        assert!(
            loop_reasons[0].contains("open mapper 'vaultmap'"),
            "{reasons:?}"
        );
        // A plain block device keeps its existing guard behavior.
        let block_fs = FakeFs::new().with_block("/dev/sda1");
        let block_reasons = format_device_guard_reasons(&runner, &block_fs, "/dev/sda1");
        assert!(
            !block_reasons.iter().any(|r| r.contains("LUKS header")),
            "{block_reasons:?}"
        );
    }

    #[test]
    fn guard_fails_closed_when_losetup_j_fails_for_regular_file() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |_, _| CommandOutput::fail(1, ""));
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| {
            CommandOutput::fail(1, "losetup unavailable")
        });
        runner.on("findmnt", |_, _| CommandOutput::fail(1, ""));
        runner.on("lsblk", |_, _| CommandOutput::ok(""));
        let fs = FakeFs::new().with_file_size("/tmp/plain.img", 1024 * 1024);
        let reasons = format_device_guard_reasons(&runner, &fs, "/tmp/plain.img");
        assert_eq!(
            reasons
                .iter()
                .filter(|r| *r == "cannot check loop attachment (losetup failed)")
                .count(),
            1,
            "{reasons:?}"
        );
        // Block devices are unaffected by the losetup check.
        let block_fs = FakeFs::new().with_block("/dev/sda1");
        let block_reasons = format_device_guard_reasons(&runner, &block_fs, "/dev/sda1");
        assert!(
            !block_reasons
                .iter()
                .any(|r| r.contains("cannot check loop attachment")),
            "{block_reasons:?}"
        );
    }

    #[test]
    fn guard_fails_closed_when_mount_state_cannot_be_determined() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |_, _| CommandOutput::fail(1, ""));
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        runner.on("lsblk", |_, _| CommandOutput::fail(1, ""));
        runner.on("findmnt", |_, _| CommandOutput::fail(1, ""));
        let fs = FakeFs::new().with_block("/dev/sdz9");
        let reasons = format_device_guard_reasons(&runner, &fs, "/dev/sdz9");
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("mount state cannot be determined")),
            "{reasons:?}"
        );
    }

    #[test]
    fn guard_does_not_report_mount_unknown_when_findmnt_succeeds() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |_, _| CommandOutput::fail(1, ""));
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        runner.on("lsblk", |_, _| CommandOutput::fail(1, ""));
        runner.on("findmnt", |_, _| CommandOutput::ok(""));
        let fs = FakeFs::new().with_block("/dev/sdz9");
        let reasons = format_device_guard_reasons(&runner, &fs, "/dev/sdz9");
        assert!(
            !reasons
                .iter()
                .any(|r| r.contains("mount state cannot be determined")),
            "{reasons:?}"
        );
    }

    #[test]
    fn disk_guards_aggregate_over_a_mounted_child_partition() {
        let runner = disk_with_mounted_child();
        let fs = FakeFs::new();
        let reasons = format_guard_reasons(&runner, &fs, "/dev/sda");
        assert!(
            reasons
                .iter()
                .any(|reason| reason == "/dev/sda1: mounted at /boot"),
            "{reasons:?}"
        );
        // The partition itself keeps its unprefixed reason.
        let own = format_guard_reasons(&runner, &fs, "/dev/sda1");
        assert!(
            own.iter().any(|reason| reason == "mounted at /boot"),
            "{own:?}"
        );
    }
}
