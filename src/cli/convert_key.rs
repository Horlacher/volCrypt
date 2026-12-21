//! `convert-key` subcommand: re-derive one keyslot's PBKDF parameters.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::actions::{self, ConvertKeyPreflight, KeySlotPbkdf};
use crate::gather::Context;

use super::benchmark::{resolve_target_seconds, run_benchmark_raw, validate_target_seconds};
use super::execute::steps_value;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_convert_key(
    ctx: &Context<'_>,
    cli: &super::Cli,
    device: &str,
    key_slot: u32,
    key_file: &Path,
    run_benchmark: bool,
    target_seconds: Option<f64>,
    memory_kib: Option<u64>,
    iter_time: Option<u64>,
    threads: Option<u32>,
    iterations: Option<u64>,
    header_backup: &Option<PathBuf>,
    force: bool,
    yes: bool,
) -> Result<()> {
    if key_file.as_os_str() == "-" {
        bail!("--key-file - is not supported; pass a real key file path");
    }
    if let Some(value) = target_seconds {
        validate_target_seconds(value)?;
    }
    if iterations.is_some() && (memory_kib.is_some() || iter_time.is_some() || threads.is_some()) {
        bail!(
            "--iterations (PBKDF2) cannot be combined with --memory-kib, --iter-time, or --threads (Argon2id); choose one PBKDF selector"
        );
    }
    if run_benchmark && iterations.is_some() {
        bail!("--benchmark cannot be combined with --iterations; choose one PBKDF selector");
    }

    let original = device.to_string();
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    actions::ensure_no_reencryption(ctx, &header.probe_target(&resolved), &original)?;
    let requested = if run_benchmark {
        let target_seconds = resolve_target_seconds(target_seconds)?;
        let bench = run_benchmark_raw(ctx.runner)?;
        let overrides = KeySlotPbkdf::Argon2id {
            memory_kib,
            iter_time_ms: iter_time,
            threads,
        };
        actions::recommend_convert_key_pbkdf(&bench, target_seconds, &overrides)
    } else if let Some(iterations) = iterations {
        KeySlotPbkdf::Pbkdf2 {
            iterations: Some(iterations),
        }
    } else if memory_kib.is_some() || iter_time.is_some() || threads.is_some() {
        KeySlotPbkdf::Argon2id {
            memory_kib: Some(memory_kib.unwrap_or(1_048_576)),
            iter_time_ms: Some(iter_time.unwrap_or(2000)),
            threads: Some(threads.unwrap_or(4)),
        }
    } else {
        KeySlotPbkdf::default()
    };

    let name = if original.contains('/')
        || original.starts_with("UUID=")
        || original.starts_with("LABEL=")
    {
        resolved.rsplit('/').next().unwrap_or(&resolved).to_string()
    } else {
        original
    };
    let backup_base = crate::paths::header_backup_path_tagged(&ctx.backup_dir, &name, "pre-pbkdf");
    let backup = header_backup
        .clone()
        .unwrap_or_else(|| actions::available_header_backup_path(&backup_base));
    let steps = actions::convert_key_steps(&resolved, key_file, key_slot, &requested, &header);

    if cli.dry_run {
        let (preflight, current) =
            guarded_preflight(ctx, &resolved, &header, key_slot, &requested, force)?;
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "device": resolved,
                    "slot": key_slot,
                    "before": preflight.slot,
                    "target": requested,
                    "header_backup": backup,
                    "steps": steps_value(&steps, true, None)["steps"],
                }))?
            );
        } else {
            println!("before : slot {key_slot}: {current}");
            println!("target : {}", actions::describe_pbkdf(&requested));
            println!("backup : {}", backup.display());
            let mut backup_plan = actions::header_backup_plan(&resolved, &backup);
            header.apply(&mut backup_plan);
            println!("{}", backup_plan.shell_line());
            for step in &steps {
                println!("# {}", step.label);
                println!("{}", step.plan.shell_line());
            }
        }
        return Ok(());
    }

    if !yes {
        bail!("convert-key is destructive; pass --yes to execute");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("convert-key requires root privileges");
    }

    let (_, current) = guarded_preflight(ctx, &resolved, &header, key_slot, &requested, force)?;
    let outcome = actions::run_key_conversion(
        ctx.runner, &resolved, &header, key_slot, &requested, key_file, &backup, force,
    )?;
    let after = outcome
        .after
        .as_ref()
        .map(actions::describe_slot)
        .unwrap_or_else(|| "-".into());
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "device": resolved,
                "slot": key_slot,
                "before": outcome.before,
                "target": requested,
                "header_backup": outcome.backup,
                "steps": steps_value(&steps, false, Some(&outcome.step_results))["steps"],
                "after": outcome.after,
                "problems": outcome.problems,
            }))?
        );
    } else {
        println!("before : slot {key_slot}: {current}");
        println!("target : {}", actions::describe_pbkdf(&requested));
        println!("backup : {}", outcome.backup.display());
        println!("after  : slot {key_slot}: {after}");
    }
    if !outcome.problems.is_empty() {
        bail!(
            "keyslot conversion finished but verification found problems: {}. Backup: {}. Restore it with restore-header if the slot no longer opens.",
            outcome.problems.join("; "),
            outcome.backup.display()
        );
    }
    Ok(())
}

fn guarded_preflight(
    ctx: &Context<'_>,
    device: &str,
    header: &crate::actions::HeaderSource,
    slot: u32,
    requested: &KeySlotPbkdf,
    force: bool,
) -> Result<(ConvertKeyPreflight, String)> {
    let preflight = actions::preflight_key_conversion(ctx.runner, device, header, slot, requested)?;
    let current = preflight
        .slot
        .as_ref()
        .map(actions::describe_slot)
        .unwrap_or_default();
    if preflight.already_modern && !force {
        bail!(
            "keyslot {slot} already uses argon2id ({current}); pass explicit stronger parameters or --force"
        );
    }
    if preflight.is_last_enabled_slot && !force {
        bail!(
            "keyslot {slot} is the last enabled keyslot; a failed conversion could lock you out. Pass --force after taking the backup"
        );
    }
    Ok((preflight, current))
}
