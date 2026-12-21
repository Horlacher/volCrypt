//! `reencrypt` subcommand: resume or start a LUKS2 reencryption.

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::actions;
use crate::gather::Context;

use super::execute::{self, plan_value};

#[allow(clippy::too_many_arguments)]
pub(super) fn run_reencrypt(
    ctx: &Context<'_>,
    cli: &super::Cli,
    device: &str,
    resume: bool,
    active_name: &Option<String>,
    cipher: &Option<String>,
    key_size: Option<u32>,
    sector_size: Option<u64>,
    header_backup: &Option<PathBuf>,
    yes: bool,
) -> Result<()> {
    if resume {
        return run_resume(ctx, cli, device, active_name, yes);
    }
    #[allow(clippy::too_many_arguments)]
    run_start(
        ctx,
        cli,
        device,
        cipher,
        key_size,
        sector_size,
        header_backup,
        yes,
    )
}

fn run_resume(
    ctx: &Context<'_>,
    cli: &super::Cli,
    device: &str,
    active_name: &Option<String>,
    yes: bool,
) -> Result<()> {
    let original = device.to_string();
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    let plan = actions::resume_reencrypt_plan(&resolved, active_name.as_deref(), &header);
    if cli.dry_run {
        execute::execute_or_preview(ctx.runner, &plan, true, cli.json)?;
        return Ok(());
    }
    if !yes {
        bail!("reencrypt --resume requires --yes after confirmation");
    }
    super::require_root_for_mutation("reencrypt --resume", cli.dry_run)?;
    if !cli.json {
        eprintln!(
            "target : {}",
            crate::render::table::sanitize_controls(&resolved)
        );
        if original != resolved {
            eprintln!(
                "source : {}",
                crate::render::table::sanitize_controls(&original)
            );
        }
        eprintln!(
            "plan   : {}",
            crate::render::table::sanitize_controls(&plan.shell_line())
        );
        eprintln!(
            "warning: reencryption will continue on the volume; do not interrupt it and do not restore an old header over it"
        );
    }
    let device_typed = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(format!(
            "Type the device path to confirm resume on {}: ",
            crate::render::table::sanitize_controls(&resolved)
        ))?
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line
    };
    if device_typed.trim() != resolved {
        bail!("device path read-back did not match");
    }
    let token_typed = if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Type RESUME to continue: ")?
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line
    };
    if token_typed.trim() != "RESUME" {
        bail!("confirmation token did not match (expected RESUME)");
    }
    execute::execute_streaming_or_preview(ctx.runner, &plan, false, cli.json)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_start(
    ctx: &Context<'_>,
    cli: &super::Cli,
    device: &str,
    cipher: &Option<String>,
    key_size: Option<u32>,
    sector_size: Option<u64>,
    header_backup: &Option<PathBuf>,
    yes: bool,
) -> Result<()> {
    let request = actions::ReencryptRequest {
        cipher: cipher.clone(),
        key_size,
        sector_size,
    };
    let original = device.to_string();
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    let preflight = actions::preflight_reencryption(ctx, &resolved, &header, &request)?;

    let name = backup_name(&original, &resolved);
    let backup_base =
        crate::paths::header_backup_path_tagged(&ctx.backup_dir, &name, "pre-reencrypt");
    let backup = header_backup
        .clone()
        .unwrap_or_else(|| actions::available_header_backup_path(&backup_base));
    let mut backup_plan = actions::header_backup_plan(&resolved, &backup);
    header.apply(&mut backup_plan);
    let mut plan = actions::reencrypt_plan(&actions::ReencryptOptions {
        device: resolved.clone(),
        cipher: request.cipher.clone(),
        key_size: request.key_size,
        sector_size: request.sector_size,
        ..Default::default()
    });
    header.apply(&mut plan);

    if cli.dry_run {
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "device": resolved,
                    "preflight": preflight,
                    "header_backup": backup,
                    "backup": plan_value(&backup_plan, true, None),
                    "reencrypt": plan_value(&plan, true, None),
                }))?
            );
        } else {
            println!("# reencrypt plan (dry-run)");
            print_preflight(&preflight);
            if original != resolved {
                println!("source  : {original}");
            }
            println!("backup  : {}", backup.display());
            println!("# {}", backup_plan.shell_line());
            println!("# {}", plan.shell_line());
            println!(
                "# warning: reencryption rewrites the whole data area and can take minutes to hours; keep the header backup until the volume is verified."
            );
        }
        return Ok(());
    }

    let _ = yes;
    bail!(
        "starting a reencryption is not enabled yet: the cryptsetup argv and key handling still need Phase 0 verification on a real host (see the reencryption task); use --dry-run to review the plan"
    )
}

fn print_preflight(preflight: &actions::ReencryptPreflight) {
    println!("device  : {}", preflight.device);
    println!("uuid    : {}", preflight.uuid);
    println!(
        "current : cipher {}, key {}, sector {}",
        preflight.cipher.as_deref().unwrap_or("-"),
        preflight.key_size.as_deref().unwrap_or("-"),
        preflight
            .sector_size
            .map(|size| size.to_string())
            .unwrap_or_else(|| "-".into()),
    );
    if let Some(size) = &preflight.device_size {
        println!("size    : {size}");
    }
    if let Some(offset) = preflight.data_offset {
        println!("data    : offset {offset} sectors");
    }
}

fn backup_name(original: &str, resolved: &str) -> String {
    if original.contains('/') || original.starts_with("UUID=") || original.starts_with("LABEL=") {
        resolved.rsplit('/').next().unwrap_or(resolved).to_string()
    } else {
        original.to_string()
    }
}
