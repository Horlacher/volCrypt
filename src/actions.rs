//! Action planning: every mutating operation is built as an explicit
//! [`CommandPlan`] first, so it can be previewed (`--dry-run`), tested, and only
//! then executed.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};

use crate::backend::{cryptsetup, findmnt_df, CommandOutput, CommandRunner};
use crate::crypttab::{self, CrypttabMode, OpenKind};
use crate::gather::Context;
use crate::model::{CrypttabEntry, HeaderProbe, VolumeFormat};

pub use crate::crypttab::parse_crypttab_mode;

/// One fully-resolved external command.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandPlan {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub note: Option<String>,
}

impl std::fmt::Debug for CommandPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandPlan")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("stdin", &self.stdin.as_ref().map(|_| "<redacted>"))
            .field("note", &self.note)
            .finish()
    }
}

impl CommandPlan {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            stdin: None,
            note: None,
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
        match &self.stdin {
            Some(stdin) => runner.run_with_stdin(&self.program, &args, stdin),
            None => runner.run(&self.program, &args),
        }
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("volcrypt-secret-{}-{nanos}-{counter}", std::process::id());
        let base = secret_base_dir();
        let dir = base.join(format!("volcrypt-{}-{nanos}-{counter}", std::process::id()));
        std::fs::create_dir(&dir)
            .with_context(|| format!("creating secret directory {}", dir.display()))?;
        let path = dir.join(name);
        let result = (|| -> Result<()> {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("creating secret file {}", path.display()))?;
            file.write_all(secret)?;
            file.flush()?;
            Ok(())
        })();
        if let Err(err) = result {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&dir);
            return Err(err);
        }
        Ok(Self {
            path,
            dir: Some(dir),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Translate crypttab options into cryptsetup arguments.
pub fn cryptsetup_args_for_options(options: &[String]) -> (Vec<String>, Vec<String>) {
    let mode = parse_crypttab_mode(options);
    cryptsetup_args_for_mode(&mode)
}

/// Translate the non-mode crypttab options into cryptsetup arguments.
pub fn cryptsetup_args_for_mode(mode: &CrypttabMode) -> (Vec<String>, Vec<String>) {
    let mut args = Vec::new();
    let mut warnings = Vec::new();
    let plain = mode.kind == OpenKind::Plain;
    for option in &mode.extra_args {
        let opt = option.as_str();
        match opt {
            "" | "-" => {}
            _ if opt.starts_with('-') => args.push(opt.to_string()),
            "discard" => args.push("--allow-discards".into()),
            "read-only" | "readonly" => args.push("--readonly".into()),
            "same-cpu-crypt"
            | "submit-from-crypt-cpus"
            | "no-read-workqueue"
            | "no-write-workqueue" => args.push(format!("--{opt}")),
            _ if plain && opt.starts_with("cipher=") => {
                args.push(format!("--cipher={}", &opt["cipher=".len()..]));
            }
            _ if plain && opt.starts_with("size=") => {
                args.push(format!("--key-size={}", &opt["size=".len()..]));
            }
            _ if plain
                && (opt.starts_with("offset=")
                    || opt.starts_with("skip=")
                    || opt.starts_with("hash=")) =>
            {
                args.push(format!("--{opt}"));
            }
            _ if opt.starts_with("key-slot=")
                || opt.starts_with("timeout=")
                || opt.starts_with("tries=")
                || opt.starts_with("header=")
                || opt.starts_with("keyfile-size=")
                || opt.starts_with("keyfile-offset=")
                || opt.starts_with("sector-size=") =>
            {
                args.push(format!("--{opt}"));
            }
            "luks" | "noauto" | "nofail" | "noearly" | "late" | "_netdev" | "verify"
            | "keyfile-erase" => {}
            _ if opt.starts_with("x-")
                || opt.starts_with("password-cache=")
                || opt.starts_with("password-cache-ttl=")
                || opt.starts_with("password-echo=")
                || opt.starts_with("headless=")
                || opt.starts_with("token-timeout=")
                || opt.starts_with("keyfile-timeout=")
                || opt.starts_with("tpm2-")
                || opt.starts_with("fido2-")
                || opt.starts_with("pkcs11-")
                || opt.starts_with("link-volume-key=")
                || opt.starts_with("fixate-volume-key=") => {}
            _ => warnings.push(format!("ignoring unsupported crypttab option: {opt}")),
        }
    }
    (args, warnings)
}

/// Choose how to activate a volume from crypttab mode plus header detection.
pub fn resolve_open_kind(mode: &CrypttabMode, probe: &HeaderProbe) -> OpenKind {
    if mode.explicit {
        return mode.kind;
    }
    match probe.format() {
        VolumeFormat::Bitlk => OpenKind::Bitlk,
        VolumeFormat::Tcrypt => OpenKind::Tcrypt,
        VolumeFormat::Plain => OpenKind::Plain,
        _ => OpenKind::Luks,
    }
}

/// Build the `cryptsetup` open argv for one volume.
///
/// LUKS keeps the historical `luksOpen <device> <mapping>` form; every other
/// format uses `open --type <kind>`.
pub fn open_args(
    entry: Option<&CrypttabEntry>,
    device: &str,
    mapping: &str,
    key_file: Option<&Path>,
    extra_options: &[String],
    kind: OpenKind,
) -> (Vec<String>, Vec<String>) {
    let mut args = match kind {
        OpenKind::Luks => vec![
            "luksOpen".to_string(),
            device.to_string(),
            mapping.to_string(),
        ],
        kind => vec![
            "open".to_string(),
            "--type".to_string(),
            kind.label().to_string(),
            device.to_string(),
            mapping.to_string(),
        ],
    };
    let mode = parse_crypttab_mode(extra_options);
    if kind == OpenKind::Tcrypt {
        if mode.tcrypt_hidden {
            args.push("--tcrypt-hidden".into());
        }
        if mode.tcrypt_system {
            args.push("--tcrypt-system".into());
        }
        if mode.veracrypt {
            args.push("--tcrypt-veracrypt".into());
        }
    }
    let keyfile = key_file
        .map(|path| path.to_string_lossy().into_owned())
        .or_else(|| {
            entry
                .filter(|entry| entry.has_keyfile())
                .map(|entry| entry.keyfile.clone())
        });
    if let Some(keyfile) = keyfile {
        args.push(format!("--key-file={keyfile}"));
    }
    let (mut option_args, mut warnings) = cryptsetup_args_for_mode(&mode);
    args.append(&mut option_args);
    if mode.random_key {
        warnings.push(
            "crypttab swap/tmp mode normally uses an ephemeral random key; volcrypt requires a supplied key"
                .into(),
        );
    }
    (args, warnings)
}

/// Mapping name cryptsetup would create for a device path.
pub fn mapping_name(device: &str) -> String {
    device
        .rsplit('/')
        .next()
        .unwrap_or(device)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn validated_mapping_name(device: &str) -> Result<String> {
    let name = mapping_name(device);
    if name.is_empty() || !name.chars().any(|c| c.is_ascii_alphanumeric()) {
        bail!("cannot derive a valid mapping name from '{device}'");
    }
    Ok(name)
}

/// Refuse to open an already-active mapping or a missing device, before any
/// passphrase is requested. Returns the resolved device path.
pub fn ensure_open_target(ctx: &Context<'_>, mapping: &str, device_spec: &str) -> Result<String> {
    let open = crate::backend::dmsetup::open_mappings(ctx.runner);
    if ctx.fs.is_mapper_present(mapping) || open.iter().any(|name| name == mapping) {
        bail!("volume '{mapping}' is already open");
    }
    let device = crypttab::resolve_device_spec(ctx.runner, ctx.fs, device_spec);
    if !ctx.fs.path_exists(&device) {
        bail!("backing device '{device}' for '{mapping}' does not exist");
    }
    for name in &open {
        if crate::backend::cryptsetup::status_device(ctx.runner, name).as_deref() == Some(&device) {
            bail!("device '{device}' is already open as '{name}'");
        }
    }
    Ok(device)
}

/// Validate a manual (non-crypttab) open target before prompting for a key.
pub fn ensure_manual_open_target(ctx: &Context<'_>, device_spec: &str) -> Result<String> {
    let device = crypttab::resolve_device_spec(ctx.runner, ctx.fs, device_spec);
    let mapping = validated_mapping_name(&device)?;
    ensure_open_target(ctx, &mapping, &device)
}

fn append_note(plan: &mut CommandPlan, note: &str) {
    plan.note = Some(match plan.note.take() {
        Some(existing) => format!("{existing}\n{note}"),
        None => note.to_string(),
    });
}

/// Plan opening a crypttab-managed volume.
pub fn plan_open(ctx: &Context<'_>, name: &str, key_file: Option<&Path>) -> Result<CommandPlan> {
    plan_open_typed(ctx, name, key_file, None)
}

/// [`plan_open`] with an optional format override (CLI `--type`).
pub fn plan_open_typed(
    ctx: &Context<'_>,
    name: &str,
    key_file: Option<&Path>,
    kind_override: Option<OpenKind>,
) -> Result<CommandPlan> {
    let entries = ctx.entries()?;
    let entry = crypttab::find_by_name(&entries, name).with_context(|| {
        format!(
            "mapping '{name}' not found in {}",
            ctx.crypttab_path.display()
        )
    })?;
    let device = ensure_open_target(ctx, &entry.name, &entry.device)?;
    let mode = parse_crypttab_mode(&entry.options);
    let probe = cryptsetup::detect_format(ctx.runner, ctx.fs, &device, Some(mode.format_hint()));
    let kind = kind_override.unwrap_or_else(|| resolve_open_kind(&mode, &probe));
    let (args, warnings) = open_args(
        Some(entry),
        &device,
        &entry.name,
        key_file,
        &entry.options,
        kind,
    );
    let mut plan = CommandPlan::new("cryptsetup", args);
    if !warnings.is_empty() {
        plan.note = Some(warnings.join("\n"));
    }
    Ok(plan)
}

fn plan_is_plain(plan: &CommandPlan) -> bool {
    plan.args
        .windows(2)
        .any(|pair| pair[0] == "--type" && pair[1] == "plain")
}

/// Plan opening a crypttab-managed volume, optionally feeding a passphrase on
/// stdin (`--key-file=-`) when crypttab has no key file.
pub fn plan_open_with_secret(
    ctx: &Context<'_>,
    name: &str,
    key_file: Option<&Path>,
    passphrase: Option<&[u8]>,
) -> Result<CommandPlan> {
    plan_open_with_secret_typed(ctx, name, key_file, passphrase, None)
}

/// [`plan_open_with_secret`] with an optional format override (CLI `--type`).
pub fn plan_open_with_secret_typed(
    ctx: &Context<'_>,
    name: &str,
    key_file: Option<&Path>,
    passphrase: Option<&[u8]>,
    kind_override: Option<OpenKind>,
) -> Result<CommandPlan> {
    let mut plan = plan_open_typed(ctx, name, key_file, kind_override)?;
    let has_key = plan.args.iter().any(|arg| arg.starts_with("--key-file"));
    if plan_is_plain(&plan) && !has_key && passphrase.is_none() {
        bail!("plain volume '{name}' requires a key (passphrase or key file)");
    }
    if key_file.is_none() && passphrase.is_some() {
        let secret = passphrase.unwrap_or_default();
        // An explicitly selected passphrase source overrides a crypttab keyfile.
        plan.args.retain(|arg| !arg.starts_with("--key-file"));
        plan.args.push("--key-file=-".into());
        plan.stdin = Some(secret.to_vec());
        let note = if secret.is_empty() {
            "would read passphrase from stdin at execution time (--key-file=-)"
        } else {
            "opening with the provided passphrase (sent via stdin, not visible in the process list)"
        };
        append_note(&mut plan, note);
    }
    Ok(plan)
}

/// Plan opening a device that has no crypttab entry (manual unlock).
pub fn plan_manual_open(
    ctx: &Context<'_>,
    device_spec: &str,
    key_file: Option<&Path>,
    passphrase: Option<&[u8]>,
) -> Result<CommandPlan> {
    plan_manual_open_typed(ctx, device_spec, key_file, passphrase, None)
}

/// [`plan_manual_open`] with an optional format override (CLI `--type`).
pub fn plan_manual_open_typed(
    ctx: &Context<'_>,
    device_spec: &str,
    key_file: Option<&Path>,
    passphrase: Option<&[u8]>,
    kind_override: Option<OpenKind>,
) -> Result<CommandPlan> {
    let device = crypttab::resolve_device_spec(ctx.runner, ctx.fs, device_spec);
    if device.starts_with("/dev/mapper/") {
        let name = device
            .strip_prefix("/dev/mapper/")
            .unwrap_or(&device)
            .to_string();
        bail!("'{device}' is already a mapped device; use the mapping name '{name}'");
    }
    if (device_spec.starts_with("UUID=")
        || device_spec.starts_with("LABEL=")
        || device_spec.starts_with("PARTUUID=")
        || device_spec.starts_with("PARTLABEL="))
        && device == device_spec
    {
        bail!("device specifier '{device_spec}' did not resolve to a block device");
    }
    let mapping = validated_mapping_name(&device)?;
    ensure_open_target(ctx, &mapping, &device)?;
    let probe = cryptsetup::detect_format(
        ctx.runner,
        ctx.fs,
        &device,
        kind_override.map(|kind| kind.format_hint()),
    );
    let kind = kind_override.unwrap_or_else(|| resolve_open_kind(&CrypttabMode::default(), &probe));
    let (args, _warnings) = open_args(None, &device, &mapping, key_file, &[], kind);
    let mut plan = CommandPlan::new("cryptsetup", args);
    let has_key = plan.args.iter().any(|arg| arg.starts_with("--key-file"));
    if kind == OpenKind::Plain && !has_key && passphrase.is_none() {
        bail!("plain volume {device} requires a key (passphrase or key file)");
    }
    let Some(passphrase) = passphrase else {
        if has_key {
            return Ok(plan);
        }
        bail!("no keyfile configured and no passphrase provided for {device}");
    };
    if !has_key {
        plan.args.push("--key-file=-".into());
    }
    plan.stdin = Some(passphrase.to_vec());
    let note = if passphrase.is_empty() {
        "would read passphrase from stdin at execution time (--key-file=-)"
    } else {
        "opening with the provided passphrase (sent via stdin, not visible in the process list)"
    };
    append_note(&mut plan, note);
    Ok(plan)
}

/// Resolve a close target (mapping name, mapper path, device path, UUID=/LABEL=
/// or crypttab name) to the name of the currently open mapping.
fn resolve_open_mapping(ctx: &Context<'_>, target: &str, open: &[String]) -> Result<String> {
    if let Some(name) = target.strip_prefix("/dev/mapper/") {
        if open.iter().any(|open| open == name) {
            return Ok(name.to_string());
        }
        bail!("'{target}' is not open");
    }
    let is_device_spec = target.contains('/')
        || target.starts_with("UUID=")
        || target.starts_with("LABEL=")
        || target.starts_with("PARTUUID=")
        || target.starts_with("PARTLABEL=");
    if !is_device_spec && open.iter().any(|name| name == target) {
        return Ok(target.to_string());
    }
    let entries = ctx.entries()?;
    let device = if let Some(entry) = crypttab::find_by_name(&entries, target) {
        crypttab::resolve_device_spec(ctx.runner, ctx.fs, &entry.device)
    } else if is_device_spec {
        crypttab::resolve_device_spec(ctx.runner, ctx.fs, target)
    } else {
        bail!("'{target}' is not open");
    };
    let device = ctx.fs.resolve_link(&device).unwrap_or(device);
    for name in open {
        if let Some(backing) = crate::backend::cryptsetup::status_device(ctx.runner, name) {
            let backing = ctx.fs.resolve_link(&backing).unwrap_or(backing);
            if backing == device {
                return Ok(name.clone());
            }
        }
    }
    bail!("'{target}' is not open")
}

/// Plan closing an open mapping; refuses while mounts are active unless forced.
pub fn plan_close(
    ctx: &Context<'_>,
    target: &str,
    force: bool,
    lazy_unmount: bool,
) -> Result<(Vec<PlanStep>, Vec<String>)> {
    let open = crate::backend::dmsetup::open_mappings(ctx.runner);
    let mapping = resolve_open_mapping(ctx, target, &open)?;
    let mounts = findmnt_df::mount_targets(ctx.runner, &format!("/dev/mapper/{mapping}"));
    if !mounts.is_empty() && !force && !lazy_unmount {
        bail!(
            "'{mapping}' still has active mounts: {}\nUse --lazy-unmount or --force.",
            mounts.join(", ")
        );
    }
    let mut steps = Vec::new();
    if lazy_unmount && !mounts.is_empty() {
        for mount in &mounts {
            steps.push(PlanStep {
                label: format!("lazy-unmount {mount}"),
                plan: CommandPlan::new("umount", vec!["-l".into(), mount.clone()]),
            });
        }
    }
    steps.push(PlanStep {
        label: format!("close {mapping}"),
        plan: CommandPlan::new("cryptsetup", vec!["luksClose".into(), mapping.to_string()]),
    });
    Ok((steps, mounts))
}

/// Resolve a CLI target (mapping name, device path, UUID=/LABEL=) to a device.
pub fn resolve_target_device(ctx: &Context<'_>, target: &str) -> Result<String> {
    let entries = ctx.entries()?;
    if let Some(entry) = crypttab::find_by_name(&entries, target) {
        return Ok(crypttab::resolve_device_spec(
            ctx.runner,
            ctx.fs,
            &entry.device,
        ));
    }
    if target.contains('/')
        || target.starts_with("UUID=")
        || target.starts_with("LABEL=")
        || target.starts_with("PARTUUID=")
        || target.starts_with("PARTLABEL=")
    {
        return Ok(crypttab::resolve_device_spec(ctx.runner, ctx.fs, target));
    }
    if ctx.fs.is_mapper_present(target) {
        if let Some(device) = crate::backend::cryptsetup::status_device(ctx.runner, target) {
            return Ok(device);
        }
        return Ok(format!("/dev/mapper/{target}"));
    }
    bail!(
        "'{target}' is neither in {} nor a device path",
        ctx.crypttab_path.display()
    )
}

/// Maximum bytes cryptsetup accepts for a LUKS2 label or subsystem.
pub const LABEL_MAX_BYTES: usize = 48;

/// Validate a LUKS2 label/subsystem value; an empty value clears the field.
pub fn validate_label_value(kind: &str, value: &str) -> Result<(), String> {
    if value.len() > LABEL_MAX_BYTES {
        return Err(format!("{kind} must be at most {LABEL_MAX_BYTES} bytes"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{kind} must not contain control characters"));
    }
    Ok(())
}

/// Requested label/subsystem edit: `None` leaves a field unchanged, `Some("")`
/// clears it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelChange {
    pub label: Option<String>,
    pub subsystem: Option<String>,
}

impl LabelChange {
    pub fn new(label: Option<&str>, subsystem: Option<&str>) -> Self {
        Self {
            label: label.map(str::to_string),
            subsystem: subsystem.map(str::to_string),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.label.is_none() && self.subsystem.is_none()
    }

    /// Keep only fields whose requested value differs from the current one;
    /// an unset current value is compared as the empty string.
    pub fn only_changed(
        mut self,
        current_label: Option<&str>,
        current_subsystem: Option<&str>,
    ) -> Self {
        if self.label.as_deref() == Some(current_label.unwrap_or("")) {
            self.label = None;
        }
        if self.subsystem.as_deref() == Some(current_subsystem.unwrap_or("")) {
            self.subsystem = None;
        }
        self
    }
}

/// Plan one `cryptsetup config` call containing only the requested fields.
pub fn label_plan(device: &str, change: &LabelChange) -> Result<CommandPlan> {
    if change.is_empty() {
        bail!("no label or subsystem change requested");
    }
    let mut args = vec!["config".to_string()];
    if let Some(label) = &change.label {
        validate_label_value("label", label).map_err(|err| anyhow::anyhow!(err))?;
        args.push("--label".into());
        args.push(label.clone());
    }
    if let Some(subsystem) = &change.subsystem {
        validate_label_value("subsystem", subsystem).map_err(|err| anyhow::anyhow!(err))?;
        args.push("--subsystem".into());
        args.push(subsystem.clone());
    }
    args.push(device.to_string());
    Ok(CommandPlan::new("cryptsetup", args))
}

/// Existing crypttab/fstab references to a LUKS2 label.
pub fn label_references(ctx: &Context<'_>, label: &str) -> Vec<String> {
    let spec = format!("LABEL={label}");
    let mut references = Vec::new();
    if let Ok(entries) = ctx.entries() {
        for entry in entries {
            if entry.device == spec {
                references.push(format!("crypttab entry '{}' uses {spec}", entry.name));
            }
        }
    }
    for entry in findmnt_df::read_fstab(&ctx.fstab_path.to_string_lossy()) {
        if entry.spec == spec {
            references.push(format!("fstab mount '{}' uses {spec}", entry.target));
        }
    }
    references
}

pub fn verify_key_plan(device: &str, key_file: &Path) -> CommandPlan {
    CommandPlan::new(
        "cryptsetup",
        vec![
            "open".into(),
            "--test-passphrase".into(),
            "--key-file".into(),
            key_file.to_string_lossy().into_owned(),
            device.to_string(),
        ],
    )
    .with_note("verify the key unlocks the device")
}

pub fn verify_key_plan_with_secret(device: &str, key: &[u8]) -> CommandPlan {
    CommandPlan::new(
        "cryptsetup",
        vec![
            "open".into(),
            "--test-passphrase".into(),
            "--key-file=-".into(),
            device.to_string(),
        ],
    )
    .with_stdin(key.to_vec())
    .with_note("verify the key unlocks the device")
}

pub fn add_key_plan(
    device: &str,
    existing_key: &Path,
    new_key: &Path,
    slot: Option<u32>,
) -> CommandPlan {
    let mut args = vec![
        "luksAddKey".into(),
        device.to_string(),
        new_key.to_string_lossy().into_owned(),
        "--key-file".into(),
        existing_key.to_string_lossy().into_owned(),
    ];
    if let Some(slot) = slot {
        args.push("--key-slot".into());
        args.push(slot.to_string());
    }
    CommandPlan::new("cryptsetup", args)
}

pub fn add_key_plan_with_new_secret(
    device: &str,
    existing_key: &Path,
    new_key: &[u8],
    slot: Option<u32>,
) -> CommandPlan {
    let mut args = vec![
        "luksAddKey".into(),
        device.to_string(),
        "-".into(),
        "--key-file".into(),
        existing_key.to_string_lossy().into_owned(),
    ];
    if let Some(slot) = slot {
        args.push("--key-slot".into());
        args.push(slot.to_string());
    }
    CommandPlan::new("cryptsetup", args)
        .with_stdin(new_key.to_vec())
        .with_note("new key supplied on stdin; existing key read from a path")
}

/// Verify-then-add workflow: verify existing key, add, verify new key.
pub fn add_key_steps(
    device: &str,
    existing_key: &Path,
    new_key: &Path,
    slot: Option<u32>,
) -> Vec<PlanStep> {
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_key_plan(device, existing_key),
        },
        PlanStep {
            label: "add new key".into(),
            plan: add_key_plan(device, existing_key, new_key, slot),
        },
        PlanStep {
            label: "verify new key".into(),
            plan: verify_key_plan(device, new_key),
        },
    ]
}

/// Verify-then-add workflow with the new key supplied on stdin.
pub fn add_key_steps_with_new_secret(
    device: &str,
    existing_key: &Path,
    new_key: &[u8],
    slot: Option<u32>,
) -> Vec<PlanStep> {
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_key_plan(device, existing_key),
        },
        PlanStep {
            label: "add new key".into(),
            plan: add_key_plan_with_new_secret(device, existing_key, new_key, slot),
        },
        PlanStep {
            label: "verify new key".into(),
            plan: verify_key_plan_with_secret(device, new_key),
        },
    ]
}

/// Best-effort count of enabled key slots (None when the header is unreadable).
pub fn enabled_slot_count(runner: &dyn CommandRunner, device: &str) -> Option<usize> {
    let out = crate::backend::cryptsetup::luks_dump(runner, device);
    if !out.success {
        return None;
    }
    crate::backend::cryptsetup::parse_luks_dump(&out.stdout)
        .map(|header| header.enabled_slots().len())
}

pub fn remove_key_plan(device: &str, key_file: &Path, slot: u32) -> CommandPlan {
    CommandPlan::new(
        "cryptsetup",
        vec![
            "luksKillSlot".into(),
            device.to_string(),
            slot.to_string(),
            "--key-file".into(),
            key_file.to_string_lossy().into_owned(),
        ],
    )
}

pub fn wipe_plan(device: &str) -> CommandPlan {
    CommandPlan::new(
        "cryptsetup",
        vec![
            "luksErase".into(),
            "--batch-mode".into(),
            device.to_string(),
        ],
    )
    .with_note("DESTRUCTIVE: erases all key slots")
}

pub fn confirm_token(expected: &str, typed: &str) -> bool {
    typed.trim() == expected
}

pub fn confirm_token_matches(typed: &str, accepted: &[&str]) -> bool {
    let typed = typed.trim();
    accepted.contains(&typed)
}

pub fn change_key_plan(
    device: &str,
    old_key: &Path,
    new_key: &Path,
    slot: Option<u32>,
) -> CommandPlan {
    let mut args = vec![
        "luksChangeKey".into(),
        device.to_string(),
        new_key.to_string_lossy().into_owned(),
        "--key-file".into(),
        old_key.to_string_lossy().into_owned(),
    ];
    if let Some(slot) = slot {
        args.push("--key-slot".into());
        args.push(slot.to_string());
    }
    CommandPlan::new("cryptsetup", args)
}

pub fn change_key_plan_with_new_secret(
    device: &str,
    old_key: &Path,
    new_key: &[u8],
    slot: Option<u32>,
) -> CommandPlan {
    let mut args = vec![
        "luksChangeKey".into(),
        device.to_string(),
        "-".into(),
        "--key-file".into(),
        old_key.to_string_lossy().into_owned(),
    ];
    if let Some(slot) = slot {
        args.push("--key-slot".into());
        args.push(slot.to_string());
    }
    CommandPlan::new("cryptsetup", args)
        .with_stdin(new_key.to_vec())
        .with_note("new key supplied on stdin; existing key read from a path")
}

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

fn reject_symlinked_ancestors(dir: &Path) -> Result<()> {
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
        }
    }
    Ok(())
}

fn directory_owner_allows(owner_uid: u32, euid: u32) -> bool {
    owner_uid == euid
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
    let temp = temporary_header_backup_path(output);
    create_private_empty_file(&temp)?;
    let plan = header_backup_plan(device, &temp);
    let command_output = plan.run(runner);
    if !command_output.success {
        let _ = std::fs::remove_file(&temp);
        return Ok(command_output);
    }
    if let Err(err) = restrict_header_backup(&temp).and_then(|_| {
        std::fs::rename(&temp, output)
            .with_context(|| format!("moving header backup into {}", output.display()))
    }) {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    Ok(command_output)
}

fn create_private_empty_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating temporary header backup {}", path.display()))?;
    drop(file);
    restrict_header_backup(path)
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
    CommandPlan::new(
        "cryptsetup",
        vec![
            "luksHeaderBackup".into(),
            device.to_string(),
            "--header-backup-file".into(),
            output.to_string_lossy().into_owned(),
        ],
    )
}

/// Mount an fstab target (uses the existing fstab entry, if any).
pub fn mount_plan(target: &str) -> CommandPlan {
    CommandPlan::new("mount", vec![target.to_string()])
}

pub fn header_restore_plan(device: &str, input: &Path) -> CommandPlan {
    CommandPlan::new(
        "cryptsetup",
        vec![
            "luksHeaderRestore".into(),
            "--batch-mode".into(),
            device.to_string(),
            "--header-backup-file".into(),
            input.to_string_lossy().into_owned(),
        ],
    )
    .with_note("DESTRUCTIVE: replaces the on-disk LUKS header")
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
    let device = plan.args.pop().expect("format plan ends with the device");
    plan.args.push("--key-file=-".into());
    plan.args.push(device);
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

/// Run a list of steps, stopping at the first failure.
pub fn run_steps(
    runner: &dyn CommandRunner,
    steps: &[PlanStep],
) -> Result<Vec<(String, CommandOutput)>> {
    let mut results = Vec::new();
    for step in steps {
        let output = step.plan.run(runner);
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

#[cfg(test)]
mod tests {
    #[test]
    fn directory_owner_check_allows_current_uid_and_rejects_other_uid() {
        assert!(directory_owner_allows(0, 0));
        assert!(directory_owner_allows(1000, 1000));
        assert!(!directory_owner_allows(1000, 0));
        assert!(!directory_owner_allows(0, 1000));
    }

    use super::*;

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
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("bogus"));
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
        let steps = add_key_steps(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            Some(2),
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
        let steps =
            add_key_steps_with_new_secret("/dev/sda1", Path::new("/old.key"), b"hunter2", Some(2));
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].plan.args[3], "/old.key");
        assert_eq!(steps[0].plan.stdin, None);
        assert_eq!(steps[1].plan.args[2], "-");
        assert_eq!(steps[1].plan.args[4], "/old.key");
        assert_eq!(steps[1].plan.args[6], "2");
        assert_eq!(steps[1].plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert_eq!(steps[2].plan.args[2], "--key-file=-");
        assert_eq!(steps[2].plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert!(!steps[1].plan.shell_line().contains("hunter2"));
        assert!(!steps[2].plan.shell_line().contains("hunter2"));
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
                "/dev/sda1",
                "-",
                "--key-file",
                "/old.key",
                "--key-slot",
                "1",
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
}
