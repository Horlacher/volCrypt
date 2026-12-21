//! `convert` subcommand: LUKS1 -> LUKS2 header upgrade.

use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::actions;
use crate::gather::Context;

use super::execute::plan_value;
use super::open::read_passphrase;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_convert(
    ctx: &Context<'_>,
    cli: &super::Cli,
    device: &str,
    key_file: &Option<PathBuf>,
    passphrase_stdin: bool,
    header_backup: &Option<PathBuf>,
    no_verify: bool,
    yes: bool,
) -> Result<()> {
    if key_file
        .as_deref()
        .is_some_and(|path| path.as_os_str() == "-")
    {
        bail!("--key-file - is not supported; use --passphrase-stdin");
    }
    if passphrase_stdin && key_file.is_some() {
        bail!("--passphrase-stdin cannot be combined with --key-file");
    }
    if !no_verify && key_file.is_none() && !passphrase_stdin {
        bail!(
            "convert needs a key source for the post-conversion verification: pass --key-file or --passphrase-stdin, or --no-verify"
        );
    }

    let original = device.to_string();
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    actions::ensure_no_reencryption(ctx, &header.probe_target(&resolved), &original)?;
    let entry = crypttab_entry_for(ctx, &original);
    let name = backup_name(&original, &resolved);
    let backup_base =
        crate::paths::header_backup_path_tagged(&ctx.backup_dir, &name, "pre-convert");
    let backup = header_backup
        .clone()
        .unwrap_or_else(|| actions::available_header_backup_path(&backup_base));
    let mut convert_plan = actions::convert_to_luks2_plan(&resolved);
    header.apply(&mut convert_plan);

    if cli.dry_run {
        let mut backup_plan = actions::header_backup_plan(&resolved, &backup);
        header.apply(&mut backup_plan);
        let mut verify_plan = if no_verify {
            None
        } else if let Some(path) = key_file {
            Some(actions::verify_key_plan(&resolved, path))
        } else {
            Some(actions::verify_key_plan_with_secret(&resolved, &[]))
        };
        if let Some(plan) = &mut verify_plan {
            header.apply(plan);
        }
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "device": resolved,
                    "header_backup": backup,
                    "backup": plan_value(&backup_plan, true, None),
                    "convert": plan_value(&convert_plan, true, None),
                    "verify": verify_plan.as_ref().map(|plan| plan_value(plan, true, None)),
                }))?
            );
        } else {
            println!("# convert plan (dry-run)");
            println!("backup : {}", backup.display());
            println!("{}", backup_plan.shell_line());
            println!("{}", convert_plan.shell_line());
            if let Some(plan) = verify_plan {
                println!("{}", plan.shell_line());
            }
        }
        return Ok(());
    }

    if !yes {
        bail!("convert is destructive; pass --yes to execute");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("convert requires root privileges");
    }
    if !cli.json {
        eprintln!("warning: update initramfs and test boot before rebooting");
        eprintln!("warning: the backup is the only rollback; LUKS2 does not downgrade cleanly");
    }

    let secret_file = if passphrase_stdin {
        let mut passphrase = read_passphrase(true, "Volume passphrase: ")?;
        let file = actions::SecretFile::create(&passphrase)?;
        use zeroize::Zeroize;
        passphrase.zeroize();
        Some(file)
    } else {
        None
    };
    let key_path = key_file
        .clone()
        .or_else(|| secret_file.as_ref().map(|file| file.path().to_path_buf()))
        .ok_or_else(|| anyhow::anyhow!("a key file or passphrase is required for conversion"))?;

    let outcome = match actions::run_luks2_conversion(
        ctx.runner,
        ctx.fs,
        &resolved,
        entry.as_ref(),
        &header,
        &backup,
        &key_path,
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "device": resolved,
                        "header_backup": backup,
                        "convert": plan_value(&convert_plan, false, None),
                        "error": err.to_string(),
                    }))?
                );
            }
            return Err(err);
        }
    };

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "device": resolved,
                "before": outcome.preflight,
                "header_backup": outcome.backup,
                "convert": plan_value(&convert_plan, false, outcome.convert_output.as_ref()),
                "after": outcome.verification,
                "verification": outcome.verification,
            }))?
        );
    } else {
        println!(
            "before : LUKS1, UUID {}, slots {}",
            outcome.preflight.uuid,
            slot_list(&outcome.preflight.keyslots)
        );
        println!("backup : {}", outcome.backup.display());
        println!("{}", convert_plan.shell_line());
        println!(
            "after  : LUKS{}, UUID {}, slots {}",
            outcome.verification.version.unwrap_or(0),
            outcome.verification.uuid.as_deref().unwrap_or("-"),
            slot_list(&outcome.verification.keyslots_after)
        );
        match outcome.verification.key_test {
            Some(true) => println!("key    : unlocks the converted volume"),
            Some(false) => println!("key    : FAILED to unlock the converted volume"),
            None => println!("key    : not tested (--no-verify)"),
        }
    }

    if !outcome.problems.is_empty() {
        bail!(
            "conversion finished but verification found problems: {}. Backup: {}. Restore it with restore-header if the volume no longer opens.",
            outcome.problems.join("; "),
            outcome.backup.display()
        );
    }
    Ok(())
}

fn crypttab_entry_for(ctx: &Context<'_>, target: &str) -> Option<crate::model::CrypttabEntry> {
    ctx.entries()
        .ok()?
        .into_iter()
        .find(|entry| entry.name == target || entry.device == target)
}

fn backup_name(original: &str, resolved: &str) -> String {
    if original.contains('/') || original.starts_with("UUID=") || original.starts_with("LABEL=") {
        resolved.rsplit('/').next().unwrap_or(resolved).to_string()
    } else {
        original.to_string()
    }
}

fn slot_list(slots: &[u32]) -> String {
    if slots.is_empty() {
        "-".into()
    } else {
        slots
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}
