//! LUKS format planning + keyfile creation.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use super::header::prepare_header_dir;
use super::CommandPlan;

/// Create a random 64-byte keyfile with mode 0600.
pub fn create_random_keyfile(path: &Path) -> Result<PathBuf> {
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
        Ok(())
    })();
    if let Err(err) = result {
        if created {
            let _ = std::fs::remove_file(path);
        }
        return Err(err);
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
