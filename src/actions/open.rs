//! Opening crypttab and standalone volumes.

use std::path::Path;

use anyhow::{bail, Context as _, Result};

use crate::backend::cryptsetup;
use crate::crypttab::{self, parse_crypttab_mode, CrypttabMode, OpenKind};
use crate::gather::Context;
use crate::model::{CrypttabEntry, HeaderProbe, VolumeFormat};

use super::{append_note, CommandPlan};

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
            _ if opt.starts_with('-') => warnings.push(format!(
                "ignoring unsupported crypttab option '{opt}': dash-prefixed options are not forwarded to cryptsetup"
            )),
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
            | "loud" | "initramfs" => {}
            _ if opt.starts_with("x-")
                || opt.starts_with("password-cache=")
                || opt.starts_with("password-cache-ttl=")
                || opt.starts_with("password-echo=")
                || opt.starts_with("headless=")
                || opt.starts_with("token-timeout=")
                || opt.starts_with("keyfile-timeout=")
                || opt.starts_with("link-volume-key=")
                || opt.starts_with("fixate-volume-key=") => {}
            _ if opt.starts_with("tpm2-")
                || opt.starts_with("fido2-")
                || opt.starts_with("pkcs11-")
                || opt == "token-timeout"
                || opt.starts_with("token-timeout=") =>
            {
                warnings.push(format!(
                    "ignoring token option '{opt}': unlocking with a token is not available here; use 'volcrypt open'"
                ));
            }
            _ if opt.starts_with("keyscript=") => warnings.push(format!(
                "ignoring Debian boot keyscript option '{opt}': volCrypt cannot run keyscripts; use a keyfile or passphrase"
            )),
            _ if is_boot_time_check_option(opt) => warnings.push(boot_time_check_warning(opt)),
            "precheck" => warnings.push(boot_time_check_warning(opt)),
            "keyfile-erase" => warnings.push(
                "ignoring crypttab option 'keyfile-erase': volCrypt does not erase keyfiles after use"
                    .into(),
            ),
            _ => warnings.push(format!("ignoring unsupported crypttab option: {opt}")),
        }
    }
    (args, warnings)
}

fn is_boot_time_check_option(option: &str) -> bool {
    option.starts_with("check=") || option.starts_with("checkargs=") || option.starts_with("try=")
}

fn boot_time_check_warning(option: &str) -> String {
    format!("ignoring boot-time crypttab option '{option}': volCrypt does not run boot-time checks")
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
    let needs_positional_terminator = device.starts_with('-') || mapping.starts_with('-');
    let mut args = match kind {
        OpenKind::Luks => vec!["luksOpen".to_string()],
        kind => vec![
            "open".to_string(),
            "--type".to_string(),
            kind.label().to_string(),
        ],
    };
    if !needs_positional_terminator {
        args.push(device.to_string());
        args.push(mapping.to_string());
    }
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
            "crypttab swap/tmp mode normally uses an ephemeral random key; volCrypt requires a supplied key"
                .into(),
        );
    }
    if needs_positional_terminator {
        args.push("--".into());
        args.push(device.to_string());
        args.push(mapping.to_string());
    }
    (args, warnings)
}

fn insert_option_before_terminator(args: &mut Vec<String>, option: String) {
    if let Some(index) = args.iter().position(|arg| arg == "--") {
        args.insert(index, option);
    } else {
        args.push(option);
    }
}

/// Mapping name cryptsetup would create for a device path.
pub fn mapping_name(device: &str) -> String {
    let mut name: String = device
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
        .collect();
    if name.starts_with('-') {
        name.replace_range(0..1, "_");
    }
    name
}

const MAX_MAPPING_NAME_LEN: usize = 127;

/// Resolve the systemd-cryptsetup binary (PATH/libdir candidates).
pub fn resolve_systemd_cryptsetup(fs: &dyn crate::backend::FsProbe) -> Option<String> {
    for path in [
        "/usr/lib/systemd/systemd-cryptsetup",
        "/lib/systemd/systemd-cryptsetup",
        "/run/current-system/systemd/lib/systemd/systemd-cryptsetup",
        "/run/current-system/sw/bin/systemd-cryptsetup",
        "/usr/bin/systemd-cryptsetup",
    ] {
        if fs.path_exists(path) {
            return Some(path.to_string());
        }
    }
    None
}

fn validate_mapping_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("mapping name must not be empty");
    }
    if name == "control" {
        bail!("mapping name '{name}' is reserved by device mapper");
    }
    if name.len() > MAX_MAPPING_NAME_LEN {
        bail!("mapping name '{name}' exceeds {MAX_MAPPING_NAME_LEN} bytes");
    }
    Ok(())
}

fn validated_mapping_name(device: &str) -> Result<String> {
    let name = mapping_name(device);
    if name.is_empty() || !name.chars().any(|c| c.is_ascii_alphanumeric()) {
        bail!("cannot derive a valid mapping name from '{device}'");
    }
    validate_mapping_name(&name)?;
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
    let device_key = ctx
        .fs
        .resolve_link(&device)
        .unwrap_or_else(|| device.clone());
    let loop_files = crate::backend::lsblk::loop_backing_files(ctx.runner);
    for name in &open {
        let status = crate::backend::cryptsetup::status(ctx.runner, name);
        let mut candidates: Vec<String> = Vec::new();
        if let Some(backing) = &status.device {
            candidates.push(backing.clone());
            if let Some(file) = loop_files.get(backing) {
                candidates.push(file.clone());
            }
        }
        if let Some(file) = &status.loop_backing {
            candidates.push(file.clone());
        }
        let already_open = candidates.iter().any(|candidate| {
            candidate == &device
                || ctx.fs.resolve_link(candidate).as_deref() == Some(device_key.as_str())
                || ctx.fs.resolve_link(candidate).as_deref() == Some(device.as_str())
        });
        if already_open {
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
    // Explicit --key-file means do not auto-select token unlock.
    plan_open_typed_inner(ctx, name, key_file, kind_override, key_file.is_none())
}

fn plan_open_typed_inner(
    ctx: &Context<'_>,
    name: &str,
    key_file: Option<&Path>,
    kind_override: Option<OpenKind>,
    allow_token_unlock: bool,
) -> Result<CommandPlan> {
    let entries = ctx.entries()?;
    let entry = crypttab::find_by_name(&entries, name).with_context(|| {
        format!(
            "mapping '{name}' not found in {}",
            ctx.crypttab_path.display()
        )
    })?;
    validate_mapping_name(&entry.name)?;
    let device = ensure_open_target(ctx, &entry.name, &entry.device)?;
    let mode = parse_crypttab_mode(&entry.options);
    let probe = cryptsetup::detect_format(ctx.runner, ctx.fs, &device, Some(mode.format_hint()));
    let kind = kind_override.unwrap_or_else(|| resolve_open_kind(&mode, &probe));

    let token_opts = crypttab::parse_token_options(&entry.options);
    let wants_token = allow_token_unlock && token_opts.has_any() && kind_override.is_none();
    if wants_token {
        let is_luks2 = matches!(kind, OpenKind::Luks)
            && !matches!(probe, HeaderProbe::Valid(ref h) if h.version != 2);
        if is_luks2 {
            if let Some(path) = resolve_systemd_cryptsetup(ctx.fs) {
                let mut args = vec![
                    "attach".to_string(),
                    entry.name.clone(),
                    device.clone(),
                    if entry.has_keyfile() {
                        entry.keyfile.clone()
                    } else {
                        "none".to_string()
                    },
                ];
                let options = if entry.options.is_empty() {
                    "none".to_string()
                } else {
                    entry.options.join(",")
                };
                args.push(options);
                let mut plan = CommandPlan::new(path, args);
                plan.interactive = true;
                plan.note = Some(
                    "opening via systemd-cryptsetup token handler (PIN/touch prompt may follow)"
                        .into(),
                );
                return Ok(plan);
            }
            bail!(
                "crypttab entry '{name}' requests a systemd token but systemd-cryptsetup was not found; install systemd-cryptsetup or unlock with --passphrase-stdin / --key-file"
            );
        }
        // Non-LUKS2 / explicit non-luks: fall through to cryptsetup path with warning.
    }

    let (args, mut warnings) = open_args(
        Some(entry),
        &device,
        &entry.name,
        key_file,
        &entry.options,
        kind,
    );
    if wants_token && !matches!(kind, OpenKind::Luks) {
        warnings.push(
            "token options are ignored for non-LUKS volumes; using cryptsetup".into(),
        );
    }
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
    // Explicit passphrase/key source path: never auto-select token unlock.
    let mut plan = plan_open_typed_inner(ctx, name, key_file, kind_override, false)?;
    let has_key = plan.args.iter().any(|arg| arg.starts_with("--key-file"));
    if plan_is_plain(&plan) && !has_key && passphrase.is_none() {
        bail!("plain volume '{name}' requires a key (passphrase or key file)");
    }
    if key_file.is_none() && passphrase.is_some() {
        let secret = passphrase.unwrap_or_default();
        // An explicitly selected passphrase source overrides a crypttab keyfile.
        plan.args.retain(|arg| !arg.starts_with("--key-file"));
        insert_option_before_terminator(&mut plan.args, "--key-file=-".into());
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
    plan_manual_open_inner(ctx, device_spec, None, key_file, passphrase, kind_override)
}

/// [`plan_manual_open`] with an explicit mapping name instead of the one
/// derived from the device basename. The name is validated and must not
/// already be open.
pub fn plan_manual_open_with_mapping_name(
    ctx: &Context<'_>,
    device_spec: &str,
    mapping_name: &str,
    key_file: Option<&Path>,
    passphrase: Option<&[u8]>,
) -> Result<CommandPlan> {
    plan_manual_open_inner(
        ctx,
        device_spec,
        Some(mapping_name),
        key_file,
        passphrase,
        None,
    )
}

fn plan_manual_open_inner(
    ctx: &Context<'_>,
    device_spec: &str,
    explicit_mapping: Option<&str>,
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
    let mapping = match explicit_mapping {
        Some(name) => {
            validate_mapping_name(name)?;
            name.to_string()
        }
        None => validated_mapping_name(&device)?,
    };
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
        insert_option_before_terminator(&mut plan.args, "--key-file=-".into());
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
