//! `format` subcommand.

use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::actions::{self, FormatOptions, FormatPbkdf, LuksVersion};
use crate::gather::Context;

use super::benchmark::{
    recommend_from_benchmark, resolve_target_seconds, run_benchmark_raw, validate_target_seconds,
};
use super::crypttab::write_format_crypttab;
use super::execute::{execute_or_preview, plan_value};
use super::open::read_passphrase;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_format(
    ctx: &Context<'_>,
    cli: &super::Cli,
    device: &str,
    luks1: &bool,
    cipher: &Option<String>,
    key_size: &Option<u32>,
    label: &Option<String>,
    subsystem: &Option<String>,
    header: &Option<PathBuf>,
    run_benchmark: &bool,
    target_seconds: &Option<f64>,
    memory_kib: &Option<u64>,
    iter_time: &Option<u64>,
    threads: &Option<u32>,
    iterations: &Option<u64>,
    key_file: &Option<PathBuf>,
    passphrase_stdin: &bool,
    create_keyfile: &Option<PathBuf>,
    write_crypttab: &Option<String>,
    size: &Option<String>,
    force: &bool,
    yes: &bool,
) -> Result<()> {
    if let Some(value) = *target_seconds {
        validate_target_seconds(value)?;
    }
    let create_size = match size {
        Some(raw) => Some(actions::parse_container_size(raw).map_err(|err| anyhow::anyhow!(err))?),
        None => None,
    };
    let device_exists = ctx.fs.path_exists(device)
        || ctx.fs.is_block_device(device)
        || ctx.fs.is_regular_file(device)
        || std::fs::symlink_metadata(device).is_ok();
    if create_size.is_some() && device_exists {
        bail!(
            "--size creates a new file container, but '{device}' already exists; \
             refusing to resize or truncate it (format without --size to reformat in place)"
        );
    }
    let execute = *yes && !cli.dry_run;
    if iterations.is_some() && (memory_kib.is_some() || iter_time.is_some() || threads.is_some()) {
        bail!(
            "--iterations (PBKDF2) cannot be combined with --memory-kib, --iter-time, or --threads (Argon2id); choose one PBKDF selector"
        );
    }
    if *run_benchmark && iterations.is_some() {
        bail!("--benchmark cannot be combined with --iterations; choose one PBKDF selector");
    }
    if execute && write_crypttab.is_some() {
        crate::crypttab::CrypttabDocument::check_writable(&ctx.crypttab_path, &ctx.backup_dir)?;
    }
    if let Some(name) = write_crypttab {
        super::crypttab::validate_crypttab_field("name", name)?;
    }
    if write_crypttab.is_some() {
        super::crypttab::validate_crypttab_field("device", device)?;
    }
    if let Some(header_path) = header {
        let header_str = header_path.to_string_lossy();
        if !header_path.is_absolute() {
            bail!("--header must be an absolute path");
        }
        if header_str.chars().any(char::is_control) {
            bail!("--header path must not contain control characters");
        }
        if std::fs::symlink_metadata(header_path).is_ok() {
            bail!(
                "--header {} already exists (or is a symlink); refusing to overwrite a detached header",
                crate::render::table::sanitize_controls(&header_str)
            );
        }
    }
    let probe = header
        .as_deref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| device.to_string());
    actions::ensure_no_reencryption(ctx, &probe, device)?;
    let version = if *luks1 {
        LuksVersion::Luks1
    } else {
        LuksVersion::Luks2
    };
    if *luks1 && (memory_kib.is_some() || iter_time.is_some() || threads.is_some()) {
        bail!("LUKS1 only supports PBKDF2; use --iterations instead");
    }
    if *luks1 && (label.is_some() || subsystem.is_some()) {
        bail!("--label/--subsystem are only supported on LUKS2");
    }
    for (kind, value) in [
        ("label", label.as_deref()),
        ("subsystem", subsystem.as_deref()),
    ] {
        if let Some(value) = value {
            actions::validate_label_value(kind, value).map_err(|err| anyhow::anyhow!(err))?;
        }
    }
    let mut options = FormatOptions::defaults(device.to_string(), version);
    options.label = label.clone();
    options.subsystem = subsystem.clone();
    options.header_path = header.clone();
    if let Some(cipher) = cipher {
        options.cipher = cipher.clone();
    }
    if let Some(key_size) = key_size {
        options.key_size = *key_size;
    }
    if *passphrase_stdin && (key_file.is_some() || create_keyfile.is_some()) {
        bail!("--passphrase-stdin cannot be combined with --key-file or --create-keyfile");
    }
    if key_file.is_some() && create_keyfile.is_some() {
        bail!("--key-file cannot be combined with --create-keyfile");
    }
    if key_file
        .as_deref()
        .is_some_and(|path| path.as_os_str() == "-")
    {
        bail!("--key-file - is not supported; use --passphrase-stdin");
    }
    if create_keyfile
        .as_deref()
        .is_some_and(|path| path.as_os_str() == "-")
    {
        bail!("--create-keyfile - is not supported; pass a real file path");
    }
    if write_crypttab.is_some() {
        let keyfile = if let Some(path) = key_file {
            path.to_string_lossy().into_owned()
        } else if let Some(path) = create_keyfile {
            path.to_string_lossy().into_owned()
        } else {
            "-".into()
        };
        super::crypttab::validate_crypttab_field("keyfile", &keyfile)?;
    }
    if execute && unsafe { libc::geteuid() } != 0 {
        bail!("format requires root privileges");
    }
    if create_size.is_none() && !device_exists {
        bail!("'{device}' does not exist; pass --size to create a file container");
    }
    let guard_reasons = actions::format_guard_reasons(ctx.runner, ctx.fs, device);
    if !guard_reasons.is_empty() {
        let msg = format!(
            "refusing to format {}: {}",
            crate::render::table::sanitize_controls(device),
            guard_reasons.join("; ")
        );
        if execute && !*force {
            bail!("{msg}; pass --force to override");
        }
        if !cli.json {
            eprintln!("warning: {msg}");
            if execute {
                eprintln!("proceeding because --force was set");
            }
        }
    }
    options.key_file = key_file.clone();
    if let Some(path) = create_keyfile {
        options.key_file = Some(path.clone());
    }
    if !*passphrase_stdin && options.key_file.is_none() {
        bail!("format requires a key source: pass --key-file, --create-keyfile, or --passphrase-stdin");
    }
    if *run_benchmark {
        let target_seconds = resolve_target_seconds(*target_seconds)?;
        let bench = run_benchmark_raw(ctx.runner)?;
        options.pbkdf = recommend_from_benchmark(
            &bench,
            version,
            target_seconds,
            *memory_kib,
            *iter_time,
            *threads,
        );
    } else if let Some(iterations) = iterations {
        options.pbkdf = FormatPbkdf::Pbkdf2 {
            iterations: *iterations,
        };
    } else if memory_kib.is_some() || iter_time.is_some() || threads.is_some() {
        options.pbkdf = FormatPbkdf::Argon2id {
            memory_kib: memory_kib.unwrap_or(1_048_576),
            iter_time_ms: iter_time.unwrap_or(2000),
            threads: threads.unwrap_or(4),
        };
    }
    let plan = if *passphrase_stdin {
        let mut passphrase = if cli.dry_run {
            Vec::new()
        } else {
            read_passphrase(true, "Volume passphrase: ")?
        };
        let plan = actions::format_plan_with_passphrase(&options, &passphrase);
        use zeroize::Zeroize;
        passphrase.zeroize();
        plan
    } else {
        actions::format_plan(&options)
    };
    let mut created_container = false;
    let mut created_keyfile = false;
    let orphan_note = |container: bool, keyfile: bool, header_file: bool| -> String {
        let mut parts = Vec::new();
        if container {
            parts.push(format!(
                "container file {}",
                crate::render::table::sanitize_controls(device)
            ));
        }
        if header_file {
            if let Some(path) = header {
                parts.push(format!(
                    "detached header file {}",
                    crate::render::table::sanitize_controls(&path.display().to_string())
                ));
            }
        }
        if keyfile {
            if let Some(path) = create_keyfile {
                parts.push(format!(
                    "key file {}",
                    crate::render::table::sanitize_controls(&path.display().to_string())
                ));
            }
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(
                "\nthe new {} {} created and left in place; remove {} yourself before retrying",
                parts.join(" and "),
                if parts.len() == 1 { "was" } else { "were" },
                if parts.len() == 1 { "it" } else { "them" }
            )
        }
    };
    if let Some(header_path) = header {
        // Never pre-create the header file: `cryptsetup luksFormat --header`
        // creates and sizes it (and uses 0600). The parent directory is
        // prepared as private only when the format actually runs.
        if execute {
            actions::prepare_header_dir(header_path)?;
        } else if !cli.json {
            eprintln!(
                "would set detached header at {}",
                crate::render::table::sanitize_controls(&header_path.display().to_string())
            );
        }
    }
    if let Some(bytes) = create_size {
        let device_path = std::path::Path::new(device);
        for warning in actions::container_parent_warnings(device_path) {
            if !cli.json {
                eprintln!(
                    "warning: {}",
                    crate::render::table::sanitize_controls(&warning)
                );
            }
        }
        if execute {
            actions::create_container_file(device_path, bytes)?;
            created_container = true;
        } else if !cli.json {
            eprintln!(
                "would create a new file container at {} ({})",
                crate::render::table::sanitize_controls(device),
                actions::format_container_size(bytes)
            );
        }
    }
    if let Some(path) = create_keyfile {
        if execute {
            if let Err(err) = actions::create_random_keyfile(path) {
                bail!("{err}{}", orphan_note(created_container, false, false));
            }
            created_keyfile = true;
        } else if cli.dry_run && !cli.json {
            eprintln!(
                "would create a random key file at {}",
                crate::render::table::sanitize_controls(&path.display().to_string())
            );
        }
    }
    if !cli.json {
        println!("# format plan");
    }
    if cli.json {
        let output = execute.then(|| plan.run(ctx.runner));
        let plan_json = plan_value(&plan, !execute, output.as_ref());
        let crypttab_json = match (&output, write_crypttab) {
            (Some(output), Some(name)) if output.success => {
                Some(write_format_crypttab(ctx, name, &options)?.1)
            }
            (None, Some(name)) if !execute => {
                let entry = crate::model::CrypttabEntry {
                    name: name.to_string(),
                    device: options.device.clone(),
                    keyfile: options
                        .key_file
                        .as_ref()
                        .map(|path| path.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "-".into()),
                    options: {
                        let mut entry_options = vec!["luks".to_string()];
                        if let Some(header_path) = &options.header_path {
                            entry_options.push(format!("header={}", header_path.display()));
                        }
                        entry_options
                    },
                };
                Some(serde_json::json!({
                    "dry_run": true,
                    "path": ctx.crypttab_path.display().to_string(),
                    "would_backup": ctx.crypttab_path.exists(),
                    "entry": entry,
                }))
            }
            _ => None,
        };
        let mut value = match crypttab_json {
            Some(crypttab) => serde_json::json!({
                "plan": plan_json,
                "crypttab": crypttab,
            }),
            None => plan_json,
        };
        if let Some(bytes) = create_size {
            let device_path = std::path::Path::new(device);
            let warnings: Vec<String> = actions::container_parent_warnings(device_path)
                .into_iter()
                .map(|w| crate::render::table::sanitize_controls(&w))
                .collect();
            let create_file = serde_json::json!({
                "path": crate::render::table::sanitize_controls(device),
                "bytes": bytes,
                "size": actions::format_container_size(bytes),
                "parent_warnings": warnings,
                "created": created_container,
            });
            if let Some(obj) = value.as_object_mut() {
                obj.insert("create_file".into(), create_file);
            } else {
                value = serde_json::json!({ "plan": value, "create_file": create_file });
            }
        }
        if create_keyfile.is_some() {
            let create_keyfile_json = serde_json::json!({
                "path": create_keyfile
                    .as_ref()
                    .map(|path| crate::render::table::sanitize_controls(&path.display().to_string()))
                    .unwrap_or_default(),
                "created": created_keyfile,
            });
            if let Some(obj) = value.as_object_mut() {
                obj.insert("create_keyfile".into(), create_keyfile_json);
            } else {
                value = serde_json::json!({ "plan": value, "create_keyfile": create_keyfile_json });
            }
        }
        // Print a single JSON document on both success and failure so
        // scripts can see any container/keyfile creation (`created: true`)
        // and the error without parsing concatenated objects.
        if let Some(output) = &output {
            if !output.success {
                let err = format!(
                    "command failed with status {:?}{}",
                    output.code,
                    orphan_note(
                        created_container,
                        created_keyfile,
                        header.as_ref().is_some_and(|path| path.exists())
                    )
                );
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("error".into(), serde_json::Value::String(err));
                } else {
                    value = serde_json::json!({ "result": value, "error": err });
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
                std::process::exit(1);
            }
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        if let Err(err) = execute_or_preview(ctx.runner, &plan, !execute, false) {
            bail!(
                "{err}{}",
                orphan_note(
                    created_container,
                    created_keyfile,
                    header.as_ref().is_some_and(|path| path.exists())
                )
            );
        }
        if execute {
            if let Some(name) = write_crypttab {
                let (backup, _) = write_format_crypttab(ctx, name, &options)?;
                if let Some(backup) = backup {
                    eprintln!(
                        "backed up {} -> {}",
                        crate::render::table::sanitize_controls(
                            &ctx.crypttab_path.display().to_string()
                        ),
                        crate::render::table::sanitize_controls(&backup.display().to_string())
                    );
                }
                println!(
                    "wrote crypttab entry '{}'",
                    crate::render::table::sanitize_controls(name)
                );
            }
        } else {
            if let Some(name) = write_crypttab {
                let entry = crate::model::CrypttabEntry {
                    name: name.to_string(),
                    device: options.device.clone(),
                    keyfile: options
                        .key_file
                        .as_ref()
                        .map(|path| path.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "-".into()),
                    options: {
                        let mut entry_options = vec!["luks".to_string()];
                        if let Some(header_path) = &options.header_path {
                            entry_options.push(format!("header={}", header_path.display()));
                        }
                        entry_options
                    },
                };
                let mut preview_doc = crate::crypttab::CrypttabDocument::default();
                preview_doc.upsert(entry);
                println!("# crypttab (dry-run, not written)");
                print!(
                    "{}",
                    crate::render::table::sanitize_text_block(&preview_doc.serialize())
                );
                if ctx.crypttab_path.exists() {
                    println!(
                        "# would back up {} before writing",
                        crate::render::table::sanitize_controls(
                            &ctx.crypttab_path.display().to_string()
                        )
                    );
                }
            }
            if cli.dry_run {
                if *yes {
                    println!(
                        "(not executed; --dry-run is set; rerun without it (with --yes) to execute)"
                    );
                } else {
                    println!(
                        "(not executed; preview only; rerun with --yes and without --dry-run to execute)"
                    );
                }
            } else {
                println!("(not executed; pass --yes to run)");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn format_preview_scans_for_disk_child_guards() {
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
        let fs = FakeFs::new().with_block("/dev/sda");
        let ctx = Context::new(&runner, &fs);
        let cli = super::super::Cli {
            crypttab: None,
            json: false,
            no_color: true,
            dry_run: true,
            command: None,
        };
        let key_file = Some(PathBuf::from("/tmp/format.key"));
        let result = run_format(
            &ctx, &cli, "/dev/sda", &false, &None, &None, &None, &None, &None, // header
            &false, &None, &None, &None, &None, &None, &key_file, &false, &None, &None, &None,
            &false, &false,
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(
            runner
                .calls_for("lsblk")
                .iter()
                .any(|call| call.args.iter().any(|arg| arg == "NAME,SIZE,TYPE,PKNAME")),
            "CLI format did not scan lsblk for disk children"
        );
        // Refusal without --force rides on the shared aggregation: the
        // mounted child must surface with its path prefixed.
        let reasons = actions::format_guard_reasons(&runner, &fs, "/dev/sda");
        assert!(
            reasons.iter().any(|r| r == "/dev/sda1: mounted at /boot"),
            "{reasons:?}"
        );
    }
}
