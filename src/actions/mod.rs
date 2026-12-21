//! Action planning: every mutating operation is built as an explicit
//! [`CommandPlan`] first, so it can be previewed (`--dry-run`), tested, and only
//! then executed.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};

use crate::backend::{CommandOutput, CommandRunner};

pub use crate::crypttab::parse_crypttab_mode;

mod close;
pub mod enroll;
mod format;
pub(crate) mod header;
mod keys;
mod label;
mod open;
mod reencrypt;
mod token;

pub use close::*;
pub use format::*;
pub use header::*;
pub use keys::*;
pub use label::*;
pub use open::*;
pub use reencrypt::*;
pub use token::*;

/// One fully-resolved external command.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandPlan {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub note: Option<String>,
    /// Run with inherited stdio (for token handlers that prompt on the terminal).
    pub interactive: bool,
    /// Environment variables added for this command only.
    pub env: Vec<(String, String)>,
}

impl std::fmt::Debug for CommandPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env: Vec<(&str, &str)> = self
            .env
            .iter()
            .map(|(key, _)| (key.as_str(), "<set>"))
            .collect();
        f.debug_struct("CommandPlan")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("stdin", &self.stdin.as_ref().map(|_| "<redacted>"))
            .field("note", &self.note)
            .field("interactive", &self.interactive)
            .field("env", &env)
            .finish()
    }
}

impl Drop for CommandPlan {
    fn drop(&mut self) {
        if let Some(stdin) = &mut self.stdin {
            use zeroize::Zeroize;
            stdin.zeroize();
        }
    }
}

impl CommandPlan {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            stdin: None,
            note: None,
            interactive: false,
            env: Vec::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    pub fn with_stdin(mut self, stdin: Vec<u8>) -> Self {
        self.stdin = Some(stdin);
        self
    }

    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// Human-readable command line (shell-quoted where needed).
    pub fn shell_line(&self) -> String {
        let mut out = self.program.clone();
        for arg in &self.args {
            out.push(' ');
            let display = if self.stdin.is_some() {
                match arg.as_str() {
                    "--key-file=-" => {
                        if self.stdin.as_ref().is_some_and(|stdin| !stdin.is_empty()) {
                            "--key-file=(provided passphrase via stdin)"
                        } else {
                            "--key-file=(would read passphrase from stdin)"
                        }
                    }
                    "-" => "- (new key provided via stdin)",
                    _ => arg.as_str(),
                }
            } else {
                arg.as_str()
            };
            if shell_line_arg_safe(display) {
                out.push_str(display);
            } else {
                out.push_str(&shell_single_quote(display));
            }
        }
        out
    }

    pub fn run(&self, runner: &dyn CommandRunner) -> CommandOutput {
        let args: Vec<&str> = self.args.iter().map(String::as_str).collect();
        let env: Vec<(&str, &str)> = self
            .env
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        if self.interactive {
            return match &self.stdin {
                Some(stdin) => {
                    runner.run_interactive_with_stdin_and_env(&self.program, &args, &env, stdin)
                }
                None => runner.run_interactive_with_env(&self.program, &args, &env),
            };
        }
        match &self.stdin {
            Some(stdin) if env.is_empty() => runner.run_with_stdin(&self.program, &args, stdin),
            Some(stdin) => runner.run_with_env_and_stdin(&self.program, &args, &env, stdin),
            None if env.is_empty() => runner.run(&self.program, &args),
            None => runner.run_with_env(&self.program, &args, &env),
        }
    }

    /// Run while forwarding output lines to `on_line`.
    ///
    /// Plans that need stdin, extra env, or an interactive terminal run
    /// buffered and replay their lines; others stream live through the runner.
    pub fn run_streaming(
        &self,
        runner: &dyn CommandRunner,
        on_line: &mut dyn FnMut(&str),
    ) -> CommandOutput {
        let args: Vec<&str> = self.args.iter().map(String::as_str).collect();
        if self.interactive || self.stdin.is_some() || !self.env.is_empty() {
            let output = self.run(runner);
            for line in output.stdout.lines().chain(output.stderr.lines()) {
                on_line(line);
            }
            return output;
        }
        runner.run_streaming(&self.program, &args, on_line)
    }
}

/// Conservative POSIX-shell-safe unquoted argument set.
fn shell_line_arg_safe(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte))
}

fn shell_single_quote(value: &str) -> String {
    let mut out = String::from("'");
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Where the LUKS header lives for a header-targeting command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderSource {
    /// `None` = header on the data device.
    pub detached: Option<PathBuf>,
}

impl HeaderSource {
    pub fn from_path(path: Option<&str>) -> Self {
        Self {
            detached: path.map(PathBuf::from),
        }
    }

    /// Header location for a crypttab entry: a validated detached `header=`
    /// path, or the data device when the option is absent.
    ///
    /// A present but malformed `header=` is an error - callers must not fall
    /// back to the data device in that case.
    pub fn from_entry(entry: &crate::model::CrypttabEntry) -> anyhow::Result<Self> {
        match entry.header_option() {
            None => Ok(Self::default()),
            Some(raw) if entry.header_path().is_none() => anyhow::bail!(
                "crypttab entry '{}' has an invalid header= path '{raw}'; it must be absolute with no control characters",
                entry.name
            ),
            Some(_) => Ok(Self::from_path(entry.header_path())),
        }
    }

    pub fn is_detached(&self) -> bool {
        self.detached.is_some()
    }

    /// The device/file that carries the LUKS header.
    pub fn probe_target<'a>(&'a self, data_device: &'a str) -> std::borrow::Cow<'a, str> {
        match &self.detached {
            Some(path) => path.to_string_lossy(),
            None => std::borrow::Cow::Borrowed(data_device),
        }
    }

    /// Insert `--header <path>` before the `--` terminator (or at the end).
    pub fn push_args(&self, args: &mut Vec<String>) {
        let Some(path) = &self.detached else {
            return;
        };
        let at = args
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(args.len());
        args.insert(at, path.to_string_lossy().into_owned());
        args.insert(at, "--header".into());
    }

    /// Apply `--header` to an already-built plan.
    pub fn apply(&self, plan: &mut CommandPlan) {
        self.push_args(&mut plan.args);
    }
}

/// Token selection and handler environment for `cryptsetup --token-only` plans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenAuthorize {
    /// LUKS2 token type to restrict to, e.g. "systemd-fido2".
    pub token_type: Option<String>,
    /// Exact token id, used when verifying a token that was just enrolled.
    pub token_id: Option<u32>,
    /// Directory containing the systemd token handler shared objects.
    pub handler_dir: Option<PathBuf>,
}

impl TokenAuthorize {
    /// Add token selection flags and the handler environment to `plan`.
    pub fn apply(&self, mut plan: CommandPlan) -> CommandPlan {
        if let Some(token_type) = &self.token_type {
            insert_before_terminator(&mut plan.args, format!("--token-type={token_type}"));
        }
        if let Some(token_id) = self.token_id {
            insert_before_terminator(&mut plan.args, format!("--token-id={token_id}"));
        }
        if let Some(dir) = &self.handler_dir {
            plan = plan.with_env("LD_LIBRARY_PATH", dir.to_string_lossy().into_owned());
        }
        plan.interactive = true;
        plan
    }
}

fn insert_before_terminator(args: &mut Vec<String>, option: String) {
    let at = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    args.insert(at, option);
}

/// A named step in a workflow (e.g. verify -> add -> verify).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    pub label: String,
    pub plan: CommandPlan,
}

fn secret_base_dir() -> PathBuf {
    let is_root = unsafe { libc::geteuid() == 0 };
    if is_root {
        // Inherited XDG_RUNTIME_DIR / TMPDIR must not redirect root secrets.
        return PathBuf::from("/tmp");
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir)
}

/// Temporary 0600 file holding a passphrase, removed on drop.
#[derive(Debug)]
pub struct SecretFile {
    path: PathBuf,
    dir: Option<PathBuf>,
}

impl SecretFile {
    pub fn create(secret: &[u8]) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let base = secret_base_dir();
        for _ in 0..8 {
            let mut random = [0u8; 16];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut random))
                .with_context(|| "reading /dev/urandom for secret file name")?;
            let suffix = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let dir = base.join(format!("volcrypt-{suffix}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("creating secret directory {}", dir.display()))
                }
            }
            let path = dir.join("secret");
            let result = (|| -> Result<()> {
                // Ensure mode is 0700 even if the directory somehow pre-existed in
                // a race; create_new below still protects the file itself.
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .with_context(|| format!("creating secret file {}", path.display()))?;
                file.write_all(secret)?;
                file.sync_all()?;
                Ok(())
            })();
            match result {
                Ok(()) => {
                    return Ok(Self {
                        path,
                        dir: Some(dir),
                    });
                }
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
                {
                    let _ = std::fs::remove_file(&path);
                    let _ = std::fs::remove_dir(&dir);
                    continue;
                }
                Err(err) => {
                    let _ = Self::wipe_file(&path);
                    let _ = std::fs::remove_dir(&dir);
                    return Err(err);
                }
            }
        }
        bail!("could not create a unique secret file directory");
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn wipe_file(path: &Path) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        if !meta.file_type().is_file() {
            return std::fs::remove_file(path);
        }
        let len = meta.len() as usize;
        if len > 0 {
            if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; len.min(4096)];
                let mut remaining = len;
                let _ = file.seek(SeekFrom::Start(0));
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if file.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = file.sync_all();
            }
        }
        std::fs::remove_file(path)
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = Self::wipe_file(&self.path);
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Temporary 0700 directory holding one named credential file (0600), removed on drop.
#[derive(Debug)]
pub struct SecretCredentialDir {
    dir: PathBuf,
    file: PathBuf,
}

impl SecretCredentialDir {
    /// Create a private credential directory containing one named secret file.
    ///
    /// The file contains the exact secret bytes with no trailing newline.
    pub fn create(file_name: &str, secret: &[u8]) -> Result<Self> {
        if file_name.is_empty()
            || file_name.contains('/')
            || file_name.contains('\0')
            || file_name.chars().any(|ch| ch == '\0' || ch.is_control())
        {
            bail!("invalid credential file name");
        }
        use std::os::unix::fs::DirBuilderExt;
        let base = secret_base_dir();
        for _ in 0..8 {
            let mut random = [0u8; 16];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut random))
                .with_context(|| "reading /dev/urandom for credential directory name")?;
            let suffix = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let dir = base.join(format!("volcrypt-cred-{suffix}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("creating credential directory {}", dir.display())
                    })
                }
            }
            let file_path = dir.join(file_name);
            let result = (|| -> Result<()> {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&file_path)
                    .with_context(|| format!("creating credential file {}", file_path.display()))?;
                file.write_all(secret)?;
                file.sync_all()?;
                Ok(())
            })();
            match result {
                Ok(()) => {
                    return Ok(Self {
                        dir,
                        file: file_path,
                    });
                }
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
                {
                    let _ = SecretFile::wipe_file(&file_path);
                    let _ = std::fs::remove_dir(&dir);
                    continue;
                }
                Err(err) => {
                    let _ = SecretFile::wipe_file(&file_path);
                    let _ = std::fs::remove_dir(&dir);
                    return Err(err);
                }
            }
        }
        bail!("could not create a unique credential directory");
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn file_path(&self) -> &Path {
        &self.file
    }
}

impl Drop for SecretCredentialDir {
    fn drop(&mut self) {
        let _ = SecretFile::wipe_file(&self.file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn append_note(plan: &mut CommandPlan, note: &str) {
    plan.note = Some(match plan.note.take() {
        Some(existing) => format!("{existing}\n{note}"),
        None => note.to_string(),
    });
}

/// Run steps with an injected executor, stopping at the first failure.
pub fn run_steps_with(
    steps: &[PlanStep],
    mut run: impl FnMut(&CommandPlan) -> CommandOutput,
) -> Result<Vec<(String, CommandOutput)>> {
    let mut results = Vec::new();
    for step in steps {
        let output = run(&step.plan);
        let ok = output.success;
        let stderr = output.stderr.trim().to_string();
        let code = output.code;
        let failed_label = step.label.clone();
        results.push((step.label.clone(), output));
        if !ok {
            let completed: Vec<String> = results
                .iter()
                .filter(|(label, output)| output.success && label != &failed_label)
                .map(|(label, _)| label.clone())
                .collect();
            let mut msg = if stderr.is_empty() {
                format!("step '{failed_label}' failed (status {code:?})")
            } else {
                format!("step '{failed_label}' failed (status {code:?}): {stderr}")
            };
            if !completed.is_empty() {
                msg.push_str(&format!(
                    "\ncompleted steps before failure: {}",
                    completed.join(", ")
                ));
                msg.push_str(
                    "\nwarning: earlier steps may have changed the device; inspect before retrying",
                );
            }
            bail!("{msg}");
        }
    }
    Ok(results)
}

pub fn run_steps(
    runner: &dyn CommandRunner,
    steps: &[PlanStep],
) -> Result<Vec<(String, CommandOutput)>> {
    run_steps_with(steps, |plan| plan.run(runner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn secret_credential_dir_is_private_and_wiped_on_drop() {
        let dir = SecretCredentialDir::create("cryptenroll.fido2-pin", b"secret-pin").unwrap();
        let dir_meta = std::fs::metadata(dir.dir()).unwrap();
        let file_meta = std::fs::metadata(dir.file_path()).unwrap();
        assert!(dir_meta.is_dir());
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
        assert!(file_meta.is_file());
        assert_eq!(file_meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(dir.file_path()).unwrap(), b"secret-pin");
        let dir_path = dir.dir().to_path_buf();
        let file_path = dir.file_path().to_path_buf();
        drop(dir);
        assert!(!file_path.exists());
        assert!(!dir_path.exists());
    }

    #[test]
    fn translates_crypttab_options() {
        let options = [
            "luks",
            "discard",
            "key-slot=1",
            "read-only",
            "noauto",
            "tpm2-device=auto",
            "bogus",
        ]
        .map(str::to_string);
        let (args, warnings) = cryptsetup_args_for_options(&options);
        assert_eq!(args, ["--allow-discards", "--key-slot=1", "--readonly"]);
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("tpm2-device=auto")));
        assert!(warnings.iter().any(|w| w.contains("bogus")));
    }

    #[test]
    fn format_plan_luks2_argon2id() {
        let mut options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
        options.pbkdf = FormatPbkdf::Argon2id {
            memory_kib: 1024,
            iter_time_ms: 1000,
            threads: 2,
        };
        let plan = format_plan(&options);
        assert_eq!(
            plan.args,
            [
                "luksFormat",
                "--batch-mode",
                "--type",
                "luks2",
                "--cipher",
                "aes-xts-plain64",
                "--key-size",
                "512",
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "1024",
                "--iter-time",
                "1000",
                "--pbkdf-parallel",
                "2",
                "/dev/sda1",
            ]
        );
    }

    #[test]
    fn format_plan_luks1_pbkdf2() {
        let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks1);
        let plan = format_plan(&options);
        assert!(plan.args.contains(&"luks1".to_string()));
        assert!(plan.args.contains(&"aes-xts-plain64".to_string()));
        assert!(plan.args.contains(&"512".to_string()));
        assert!(plan.args.contains(&"--pbkdf-force-iterations".to_string()));
    }

    #[test]
    fn format_with_passphrase_uses_stdin() {
        let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
        let plan = format_plan_with_passphrase(&options, b"hunter2");
        assert_eq!(plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert_eq!(plan.args.last().map(String::as_str), Some("/dev/sda1"));
        assert!(plan.args.contains(&"--key-file=-".to_string()));
        assert!(plan.args.contains(&"--batch-mode".to_string()));
        assert!(!plan.shell_line().contains("hunter2"));
    }

    #[test]
    fn secret_file_is_0600_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let secret = SecretFile::create(b"hunter2").unwrap();
        let path = secret.path().to_path_buf();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(secret);
        assert!(!path.exists());
    }

    #[test]
    fn add_key_workflow_verifies_then_adds_then_verifies() {
        let options = KeySlotOptions {
            slot: Some(2),
            ..Default::default()
        };
        let steps = add_key_steps(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &options,
        );
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].plan.args[0], "open");
        assert!(steps[0]
            .plan
            .args
            .contains(&"--test-passphrase".to_string()));
        assert_eq!(steps[1].plan.args[0], "luksAddKey");
        assert!(steps[1].plan.args.contains(&"--key-slot".to_string()));
        assert_eq!(steps[2].label, "verify new key");
    }

    #[test]
    fn add_key_with_new_secret_uses_positional_stdin_and_verifies_new_key() {
        let options = KeySlotOptions {
            slot: Some(2),
            ..Default::default()
        };
        let steps =
            add_key_steps_with_new_secret("/dev/sda1", Path::new("/old.key"), b"hunter2", &options);
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].plan.args[3], "/old.key");
        assert_eq!(steps[0].plan.stdin, None);
        assert_eq!(steps[1].plan.args[0], "luksAddKey");
        assert!(steps[1]
            .plan
            .args
            .windows(2)
            .any(|w| w[0] == "--key-file" && w[1] == "/old.key"));
        assert!(steps[1]
            .plan
            .args
            .windows(2)
            .any(|w| w[0] == "--key-slot" && w[1] == "2"));
        assert_eq!(steps[1].plan.args.last().map(String::as_str), Some("-"));
        assert!(steps[1].plan.args.contains(&"--".to_string()));
        assert_eq!(steps[1].plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert_eq!(steps[2].plan.args[2], "--key-file=-");
        assert_eq!(steps[2].plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert!(!steps[1].plan.shell_line().contains("hunter2"));
        assert!(!steps[2].plan.shell_line().contains("hunter2"));
    }

    #[test]
    fn add_key_default_options_leave_argv_unchanged() {
        let plan = add_key_plan(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &KeySlotOptions::default(),
        );
        assert_eq!(
            plan.args,
            [
                "luksAddKey",
                "/dev/sda1",
                "/new.key",
                "--key-file",
                "/old.key",
            ]
        );
    }

    #[test]
    fn add_key_default_pbkdf_with_time_cost_sets_iter_time_only() {
        let options = KeySlotOptions {
            slot: None,
            pbkdf: KeySlotPbkdf::Default {
                iter_time_ms: Some(3000),
            },
        };
        let plan = add_key_plan(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &options,
        );
        assert!(plan
            .args
            .windows(2)
            .any(|pair| pair[0] == "--iter-time" && pair[1] == "3000"));
        assert!(!plan.args.contains(&"--pbkdf".to_string()));
    }

    #[test]
    fn add_key_argon2id_options_are_ordered_before_the_device_terminator() {
        let options = KeySlotOptions {
            slot: Some(3),
            pbkdf: KeySlotPbkdf::Argon2id {
                iter_time_ms: Some(1500),
                memory_kib: Some(65536),
                threads: Some(4),
            },
        };
        let plan = add_key_plan(
            "-disk.img",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &options,
        );
        assert_eq!(
            plan.args,
            [
                "luksAddKey",
                "--key-file",
                "/old.key",
                "--key-slot",
                "3",
                "--pbkdf",
                "argon2id",
                "--iter-time",
                "1500",
                "--pbkdf-memory",
                "65536",
                "--pbkdf-parallel",
                "4",
                "--",
                "-disk.img",
                "/new.key",
            ]
        );
    }

    #[test]
    fn add_key_pbkdf2_iterations_use_the_force_flag() {
        let options = KeySlotOptions {
            slot: None,
            pbkdf: KeySlotPbkdf::Pbkdf2 {
                iterations: Some(250_000),
            },
        };
        let plan = add_key_plan(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &options,
        );
        assert!(plan
            .args
            .windows(2)
            .any(|pair| pair[0] == "--pbkdf" && pair[1] == "pbkdf2"));
        assert!(plan
            .args
            .windows(2)
            .any(|pair| pair[0] == "--pbkdf-force-iterations" && pair[1] == "250000"));
    }

    #[test]
    fn add_key_stdin_options_keep_the_dash_positional_and_existing_key_file() {
        let options = KeySlotOptions {
            slot: Some(1),
            pbkdf: KeySlotPbkdf::Argon2i {
                iter_time_ms: None,
                memory_kib: Some(1024),
                threads: None,
            },
        };
        let plan =
            add_key_plan_with_new_secret("/dev/sda1", Path::new("/old.key"), b"new", &options);
        assert!(plan
            .args
            .windows(2)
            .any(|w| w[0] == "--key-file" && w[1] == "/old.key"));
        assert_eq!(plan.args.last().map(String::as_str), Some("-"));
        assert!(plan.args.contains(&"--".to_string()));
        assert!(plan.args.contains(&"--pbkdf-memory".to_string()));
        assert!(!plan.args.contains(&"--iter-time".to_string()));
        assert_eq!(plan.stdin.as_deref(), Some(b"new".as_slice()));
    }

    #[test]
    fn change_key_with_new_secret_keeps_old_key_as_a_path() {
        let plan = change_key_plan_with_new_secret(
            "/dev/sda1",
            Path::new("/old.key"),
            b"hunter2",
            Some(1),
        );
        assert_eq!(
            plan.args,
            [
                "luksChangeKey",
                "--key-file",
                "/old.key",
                "--key-slot",
                "1",
                "--",
                "/dev/sda1",
                "-",
            ]
        );
        assert_eq!(plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert!(!plan.shell_line().contains("hunter2"));
        assert!(plan.shell_line().contains("new key provided via stdin"));
    }

    #[test]
    fn shell_line_redacts_bare_dash_only_with_stdin() {
        let mut plan = CommandPlan::new("cryptsetup", vec!["-".into()]);
        assert!(plan.shell_line().contains(" -"));
        plan.stdin = Some(b"pw".to_vec());
        assert!(!plan.shell_line().contains(" -"));
    }

    #[test]
    fn confirm_token_requires_exact_text() {
        assert!(confirm_token("cryptroot", "cryptroot\n"));
        assert!(!confirm_token("cryptroot", "crypt"));
    }

    #[test]
    fn wipe_confirm_accepts_device_path_or_original_name() {
        assert!(confirm_token_matches(
            "/dev/sda2",
            &["/dev/sda2", "cryptroot"]
        ));
        assert!(confirm_token_matches(
            "cryptroot",
            &["/dev/sda2", "cryptroot"]
        ));
        assert!(confirm_token_matches(
            "cryptroot\n",
            &["/dev/sda2", "cryptroot"]
        ));
        assert!(!confirm_token_matches("wrong", &["/dev/sda2", "cryptroot"]));
    }

    #[test]
    fn label_plan_sets_only_the_requested_fields() {
        let label_only = label_plan("/dev/sda1", &LabelChange::new(Some("backup"), None)).unwrap();
        assert_eq!(
            label_only.args,
            ["config", "--label", "backup", "/dev/sda1"]
        );

        let subsystem_only =
            label_plan("/dev/sda1", &LabelChange::new(None, Some("cryptsetup"))).unwrap();
        assert_eq!(
            subsystem_only.args,
            ["config", "--subsystem", "cryptsetup", "/dev/sda1"]
        );

        let both = label_plan(
            "/dev/sda1",
            &LabelChange::new(Some("backup"), Some("cryptsetup")),
        )
        .unwrap();
        assert_eq!(
            both.args,
            [
                "config",
                "--label",
                "backup",
                "--subsystem",
                "cryptsetup",
                "/dev/sda1",
            ]
        );
    }

    #[test]
    fn label_plan_clears_with_an_empty_value_and_uses_the_container() {
        let plan = label_plan(
            "/dev/sda1",
            &LabelChange::new(Some(""), Some("")).only_changed(Some("old"), Some("crypt")),
        )
        .unwrap();
        assert_eq!(
            plan.args,
            ["config", "--label", "", "--subsystem", "", "/dev/sda1"]
        );
        assert!(plan.shell_line().contains("--label ''"));
    }

    #[test]
    fn label_change_drops_values_that_already_match() {
        let change = LabelChange::new(Some("same"), Some("other")).only_changed(Some("same"), None);
        assert_eq!(change.label, None);
        assert_eq!(change.subsystem.as_deref(), Some("other"));
        assert!(!change.is_empty());
        assert!(LabelChange::new(Some("same"), None)
            .only_changed(Some("same"), None)
            .is_empty());
        assert!(label_plan("/dev/sda1", &LabelChange::default()).is_err());
    }

    #[test]
    fn label_validation_uses_bytes_and_rejects_control_characters() {
        assert!(validate_label_value("label", "plain ascii").is_ok());
        assert!(validate_label_value("label", "").is_ok());
        assert!(validate_label_value("label", &"a".repeat(48)).is_ok());
        assert!(validate_label_value("label", &"a".repeat(49)).is_err());
        // 24 two-byte characters are 48 bytes, 25 are 50.
        assert!(validate_label_value("label", &"é".repeat(24)).is_ok());
        assert!(validate_label_value("label", &"é".repeat(25)).is_err());
        assert!(validate_label_value("label", "line\nbreak").is_err());
    }

    #[test]
    fn format_plan_writes_luks2_label_and_subsystem_only_when_set() {
        let mut options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
        options.label = Some("backup".into());
        options.subsystem = Some("cryptsetup".into());
        let plan = format_plan(&options);
        let args = &plan.args;
        let label = args.iter().position(|arg| arg == "--label").unwrap();
        assert_eq!(args[label + 1], "backup");
        let subsystem = args.iter().position(|arg| arg == "--subsystem").unwrap();
        assert_eq!(args[subsystem + 1], "cryptsetup");
        assert_eq!(args.last().map(String::as_str), Some("/dev/sda1"));

        options.label = Some(String::new());
        options.subsystem = None;
        let plan = format_plan(&options);
        assert!(!plan.args.iter().any(|arg| arg == "--label"));

        let mut luks1 = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks1);
        luks1.label = Some("ignored".into());
        let plan = format_plan(&luks1);
        assert!(!plan.args.iter().any(|arg| arg == "--label"));
    }

    #[test]
    fn header_source_inserts_before_the_terminator() {
        let source = HeaderSource::from_path(Some("/mnt/usb/hdr.img"));
        let mut plan = CommandPlan::new(
            "cryptsetup",
            vec!["luksAddKey".into(), "--".into(), "-disk".into()],
        );
        source.apply(&mut plan);
        assert_eq!(
            plan.args,
            ["luksAddKey", "--header", "/mnt/usb/hdr.img", "--", "-disk",]
        );

        let mut no_terminator =
            CommandPlan::new("cryptsetup", vec!["luksDump".into(), "/dev/sda1".into()]);
        source.apply(&mut no_terminator);
        assert_eq!(
            no_terminator.args,
            ["luksDump", "/dev/sda1", "--header", "/mnt/usb/hdr.img"]
        );

        let mut unchanged =
            CommandPlan::new("cryptsetup", vec!["luksDump".into(), "/dev/sda1".into()]);
        HeaderSource::default().apply(&mut unchanged);
        assert_eq!(unchanged.args, ["luksDump", "/dev/sda1"]);
    }

    #[test]
    fn every_header_plan_carries_a_detached_header_when_applied() {
        let source = HeaderSource::from_path(Some("/mnt/usb/hdr.img"));
        let device = "/dev/sda1";
        let key = std::path::Path::new("/k");
        let new_key = std::path::Path::new("/nk");
        let mut plans: Vec<CommandPlan> = vec![
            verify_key_plan(device, key),
            remove_key_plan(device, key, 0),
            change_key_plan(device, key, new_key, Some(0)),
            wipe_plan(device),
            header_backup_plan(device, std::path::Path::new("/tmp/out.bak")),
            header_restore_plan(device, std::path::Path::new("/tmp/in.bak")),
            label_plan(device, &LabelChange::new(Some("x"), None)).unwrap(),
            repair_plan(device),
            convert_to_luks2_plan(device),
        ];
        for step in add_key_steps(device, key, new_key, &KeySlotOptions::default()) {
            plans.push(step.plan);
        }
        for mut plan in plans {
            source.apply(&mut plan);
            let pos = plan
                .args
                .iter()
                .position(|arg| arg == "--header")
                .unwrap_or_else(|| panic!("no --header in {:?}", plan.args));
            assert_eq!(plan.args[pos + 1], "/mnt/usb/hdr.img", "{:?}", plan.args);
            assert!(
                plan.args.iter().any(|arg| arg == device),
                "data device lost in {:?}",
                plan.args
            );
        }

        // convert-key steps apply the header inside the builder.
        for step in convert_key_steps(device, key, 0, &KeySlotPbkdf::default(), &source) {
            assert!(
                step.plan
                    .args
                    .windows(2)
                    .any(|pair| pair == ["--header", "/mnt/usb/hdr.img"]),
                "{:?}",
                step.plan.args
            );
        }

        // A leading-dash device keeps --header before the terminator.
        let mut dashed = remove_key_plan("-disk.img", key, 0);
        source.apply(&mut dashed);
        let header_pos = dashed
            .args
            .iter()
            .position(|arg| arg == "--header")
            .unwrap();
        let terminator_pos = dashed.args.iter().position(|arg| arg == "--").unwrap();
        assert!(header_pos < terminator_pos, "{:?}", dashed.args);
    }

    #[test]
    fn command_plan_streaming_forwards_scripted_lines() {
        let runner = crate::testkit::MockRunner::new();
        runner.on_ok("cryptsetup", "done\n");
        runner.on_streaming(
            "cryptsetup",
            vec!["10%".into(), "50%".into(), "done".into()],
        );
        let plan = CommandPlan::new("cryptsetup", vec!["reencrypt".into(), "/dev/sda2".into()]);
        let mut lines = Vec::new();
        let output = plan.run_streaming(&runner, &mut |line| lines.push(line.to_string()));
        assert!(output.success);
        assert_eq!(lines, ["10%", "50%", "done"]);
        assert_eq!(runner.calls_for("cryptsetup").len(), 1);
    }

    #[test]
    fn command_plan_streaming_replays_output_when_stdin_is_needed() {
        let runner = crate::testkit::MockRunner::new();
        runner.on_ok("cryptsetup", "one\ntwo\n");
        let plan = CommandPlan::new("cryptsetup", vec!["reencrypt".into(), "/dev/sda2".into()])
            .with_stdin(b"secret".to_vec());
        let mut lines = Vec::new();
        let output = plan.run_streaming(&runner, &mut |line| lines.push(line.to_string()));
        assert!(output.success);
        assert_eq!(lines, ["one", "two"]);
        let calls = runner.calls_for("cryptsetup");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].stdin.as_deref(), Some(b"secret".as_slice()));
    }
}
