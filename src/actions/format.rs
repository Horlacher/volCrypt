//! LUKS format planning + keyfile creation.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use super::header::prepare_header_dir;
use super::CommandPlan;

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
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating keyfile {}", path.display()))?;
        created = true;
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

/// Reasons a format target should not be reformatted without an explicit override.
pub fn format_device_guard_reasons(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    device: &str,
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

    // Mounted as a source itself.
    for target in targets.iter().chain(resolved_targets.iter()) {
        let mounts = crate::backend::findmnt_df::mount_targets(runner, target);
        if !mounts.is_empty() {
            reasons.push(format!("mounted at {}", mounts.join(", ")));
        }
        // Also check direct findmnt source match for block devices.
        let out = runner.run("findmnt", &["-n", "-o", "TARGET", "--source", target]);
        if out.success {
            for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let msg = format!("mounted at {line}");
                if !reasons.contains(&msg) {
                    reasons.push(msg);
                }
            }
        }
    }

    // Active mapper backing device.
    let open = crate::backend::dmsetup::open_mappings(runner);
    for name in open {
        if let Some(backing) = crate::backend::cryptsetup::status_device(runner, &name) {
            let backing_candidates = candidates(&backing);
            if backing_candidates
                .iter()
                .any(|b| targets.contains(b) || resolved_targets.contains(b))
            {
                reasons.push(format!("active mapper backing device for '{name}'"));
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
    let mut reasons = format_device_guard_reasons(runner, fs, device);
    for child in child_paths {
        for reason in format_device_guard_reasons(runner, fs, child) {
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
