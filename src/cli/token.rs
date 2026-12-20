//! `token` subcommands: list / export / import / remove.

use std::io::Write;
use std::path::Path;

use anyhow::{bail, Result};

use crate::actions;
use crate::backend::cryptsetup;
use crate::gather::Context;
use crate::model::LuksToken;

use super::execute::{execute_or_preview, plan_value};
use super::TokenCommand;

pub(super) fn run_token(ctx: &Context<'_>, command: &TokenCommand, cli: &super::Cli) -> Result<()> {
    match command {
        TokenCommand::List { device } => token_list(ctx, device, cli),
        TokenCommand::Export {
            device,
            token_id,
            output,
            stdout,
        } => token_export(ctx, device, *token_id, output.as_deref(), *stdout, cli),
        TokenCommand::Import { device, json_file } => token_import(ctx, device, json_file, cli),
        TokenCommand::Remove {
            device,
            token_id,
            header_backup,
            yes,
            force,
        } => token_remove(
            ctx,
            device,
            *token_id,
            header_backup.as_deref(),
            *yes,
            *force,
            cli,
        ),
    }
}

fn require_luks2_header(ctx: &Context<'_>, device: &str) -> Result<()> {
    let output = cryptsetup::luks_dump(ctx.runner, device);
    if !output.success {
        bail!(
            "cannot read a LUKS header on {}: {}",
            device,
            output.stderr.trim()
        );
    }
    match cryptsetup::parse_luks_dump(&output.stdout) {
        Some(header) if header.version == 2 => Ok(()),
        Some(header) => bail!(
            "tokens are LUKS2-only ({} is LUKS{})",
            device,
            header.version
        ),
        None => bail!("{device} is not a readable LUKS header"),
    }
}

fn token_slots(token: &LuksToken) -> String {
    match token.keyslots.as_slice() {
        [] => String::new(),
        [slot] => format!(" -> keyslot {slot}"),
        slots => format!(
            " -> keyslots {}",
            slots
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn token_option_warnings(
    ctx: &Context<'_>,
    target: &str,
    device: &str,
    tokens: &[LuksToken],
) -> Vec<String> {
    let Ok(entries) = ctx.entries() else {
        return Vec::new();
    };
    let Some(entry) = entries
        .iter()
        .find(|entry| entry.name == target || entry.device == device)
    else {
        return Vec::new();
    };
    let options = crate::crypttab::parse_token_options(&entry.options);
    let has = |prefix: &str| tokens.iter().any(|token| token.kind.starts_with(prefix));
    let mut warnings = Vec::new();
    if options.tpm2.is_some() && !has("systemd-tpm2") {
        warnings.push("crypttab requests TPM2 but no systemd-tpm2 token is enrolled".into());
    }
    if options.fido2.is_some() && !has("systemd-fido2") {
        warnings.push("crypttab requests FIDO2 but no systemd-fido2 token is enrolled".into());
    }
    if options.pkcs11.is_some() && !has("systemd-pkcs11") {
        warnings.push("crypttab requests PKCS#11 but no systemd-pkcs11 token is enrolled".into());
    }
    if !options.raw.is_empty() && tokens.is_empty() {
        warnings.push("crypttab references systemd tokens but none are enrolled".into());
    }
    if options.raw.is_empty() && !tokens.is_empty() {
        warnings
            .push("tokens are enrolled but the crypttab entry references no token option".into());
    }
    warnings
}

fn token_list(ctx: &Context<'_>, device: &str, cli: &super::Cli) -> Result<()> {
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    let probe = header.probe_target(&resolved).into_owned();
    require_luks2_header(ctx, &probe)?;
    let tokens = cryptsetup::luks_tokens(ctx.runner, &probe);
    let warnings = token_option_warnings(ctx, device, &resolved, &tokens);
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "device": resolved,
                "tokens": tokens,
                "warnings": warnings,
            }))?
        );
        return Ok(());
    }
    if tokens.is_empty() {
        println!("no tokens on {resolved}");
    }
    for token in &tokens {
        println!(
            "token {}: {}{}",
            token.id,
            crate::render::table::sanitize_controls(&token.kind),
            token_slots(token)
        );
    }
    for warning in warnings {
        eprintln!(
            "warning: {}",
            crate::render::table::sanitize_controls(&warning)
        );
    }
    Ok(())
}

fn token_export(
    ctx: &Context<'_>,
    device: &str,
    token_id: u32,
    output: Option<&Path>,
    stdout: bool,
    cli: &super::Cli,
) -> Result<()> {
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    let probe = header.probe_target(&resolved).into_owned();
    require_luks2_header(ctx, &probe)?;
    let tokens = cryptsetup::luks_tokens(ctx.runner, &probe);
    if !tokens.iter().any(|token| token.id == token_id) {
        bail!(
            "token {token_id} does not exist on {resolved}; tokens: {}",
            if tokens.is_empty() {
                "-".to_string()
            } else {
                tokens
                    .iter()
                    .map(|token| token.id.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        );
    }
    if !stdout && output.is_none() {
        bail!("pass --output PATH or --stdout; the token payload is never written to the current directory silently");
    }
    let plan = actions::token_export_plan_with_header(&resolved, token_id, &header);
    if cli.dry_run {
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&plan_value(&plan, true, None))?
            );
        } else {
            println!("{}", plan.shell_line());
        }
        return Ok(());
    }
    let result = plan.run(ctx.runner);
    if !result.success {
        bail!("token export failed: {}", result.stderr.trim());
    }
    let payload = result.stdout.trim();
    if payload.is_empty() {
        bail!("cryptsetup returned an empty token payload");
    }
    if stdout {
        eprintln!("warning: the token payload may contain sensitive metadata");
        println!("{payload}");
        return Ok(());
    }
    let output = output.expect("checked above");
    actions::write_token_export(output, payload)?;
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "device": resolved,
                "token_id": token_id,
                "output": output,
                "written": true,
            }))?
        );
    } else {
        println!("wrote token {token_id} to {}", output.display());
    }
    Ok(())
}

fn token_import(ctx: &Context<'_>, device: &str, json_file: &Path, cli: &super::Cli) -> Result<()> {
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    let probe = header.probe_target(&resolved).into_owned();
    require_luks2_header(ctx, &probe)?;
    actions::ensure_no_reencryption(ctx, &probe, device)?;
    actions::validate_token_json_file(json_file)?;
    if !cli.dry_run {
        super::require_root_for_mutation("token import", cli.dry_run)?;
    }
    let plan = actions::token_import_plan_with_header(&resolved, json_file, &header);
    if !cli.json && !cli.dry_run {
        eprintln!("warning: an imported token may not unlock anything until its keyslot exists");
    }
    execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)
}

#[allow(clippy::too_many_arguments)]
fn token_remove(
    ctx: &Context<'_>,
    device: &str,
    token_id: u32,
    header_backup: Option<&Path>,
    yes: bool,
    force: bool,
    cli: &super::Cli,
) -> Result<()> {
    if !cli.dry_run {
        super::require_root_for_mutation("token remove", cli.dry_run)?;
    }
    let original = device.to_string();
    let (resolved, header) = actions::resolve_header_target(ctx, device)?;
    let probe = header.probe_target(&resolved).into_owned();
    require_luks2_header(ctx, &probe)?;
    actions::ensure_no_reencryption(ctx, &probe, device)?;
    let tokens = cryptsetup::luks_tokens(ctx.runner, &probe);
    let Some(token) = tokens.iter().find(|token| token.id == token_id).cloned() else {
        bail!("token {token_id} does not exist on {resolved}");
    };
    let dump = cryptsetup::luks_dump(ctx.runner, &probe);
    let enabled: std::collections::BTreeSet<u32> = if dump.success {
        cryptsetup::parse_luks_dump(&dump.stdout)
            .map(|header| header.enabled_slots().iter().map(|s| s.id).collect())
            .unwrap_or_default()
    } else {
        std::collections::BTreeSet::new()
    };
    let linked: std::collections::BTreeSet<u32> = token
        .keyslots
        .iter()
        .copied()
        .filter(|s| enabled.contains(s))
        .collect();
    let still_unlockable = enabled.is_empty()
        || enabled.iter().any(|s| {
            !linked.contains(s)
                || tokens
                    .iter()
                    .any(|o| o.id != token_id && o.keyslots.iter().any(|ks| *ks == *s && enabled.contains(s)))
        });
    if !force && !still_unlockable {
        bail!(
            "removing token {token_id} would leave no usable key slot; use --force to remove it anyway"
        );
    }
    let linked_keyslots: Vec<u32> = token.keyslots.clone();

    let name = if original.contains('/')
        || original.starts_with("UUID=")
        || original.starts_with("LABEL=")
    {
        resolved.rsplit('/').next().unwrap_or(&resolved).to_string()
    } else {
        original
    };
    let backup_base = actions::default_header_backup_path(&name).with_extension("pre-token.bak");
    let backup = header_backup
        .map(Path::to_path_buf)
        .unwrap_or_else(|| actions::available_header_backup_path(&backup_base));
    let export_base =
        actions::default_header_backup_path(&name).with_extension(format!("token-{token_id}.json"));
    let export = actions::available_header_backup_path(&export_base);
    let export_plan = actions::token_export_plan_with_header(&resolved, token_id, &header);
    let mut backup_plan = actions::header_backup_plan(&resolved, &backup);
    header.apply(&mut backup_plan);
    let remove_plan = actions::token_remove_plan_with_header(&resolved, token_id, &header);

    if cli.dry_run {
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "device": resolved,
                    "token_id": token_id,
                    "header_backup": backup,
                    "token_export": export,
                    "backup": plan_value(&backup_plan, true, None),
                    "export": plan_value(&export_plan, true, None),
                    "remove": plan_value(&remove_plan, true, None),
                }))?
            );
        } else {
            println!("backup : {}", backup.display());
            println!("export : {}", export.display());
            println!("{}", backup_plan.shell_line());
            println!("{}", export_plan.shell_line());
            println!("{}", remove_plan.shell_line());
        }
        return Ok(());
    }

    if !yes {
        confirm_token_removal(token_id)?;
    }

    let backup_output =
        actions::run_header_backup_with_header(ctx.runner, &resolved, &backup, &header)?;
    if !backup_output.success {
        bail!("header backup failed; token was not removed");
    }
    let check = actions::verify_header_backup(ctx.runner, &probe, &backup);
    if check.verdict != crate::model::HeaderBackupVerdict::Match {
        bail!(
            "backup verification failed ({}); token was not removed. Backup: {}",
            actions::summarize_backup_check(&check),
            backup.display()
        );
    }

    let export_output = export_plan.run(ctx.runner);
    if !export_output.success {
        bail!(
            "token export failed ({}); token was not removed. Header backup: {}",
            export_output.stderr.trim(),
            backup.display()
        );
    }
    actions::write_token_export(&export, export_output.stdout.trim())?;

    let remove_output = remove_plan.run(ctx.runner);
    let warning = if remove_output.success && !linked_keyslots.is_empty() {
        Some(format!(
            "token {token_id} was linked to keyslot(s) {}; those keyslots can no longer be unlocked by this token. Remove them with `volcrypt remove-key` if they are no longer needed.",
            linked_keyslots
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    } else {
        None
    };
    if cli.json {
        let mut obj = serde_json::json!({
            "device": resolved,
            "token_id": token_id,
            "header_backup": backup,
            "token_export": export,
            "linked_keyslots": linked_keyslots,
            "remove": plan_value(&remove_plan, false, Some(&remove_output)),
        });
        if let Some(warning) = &warning {
            obj["warning"] = serde_json::Value::String(warning.clone());
        }
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("backup : {}", backup.display());
        println!("export : {}", export.display());
        println!("{}", remove_plan.shell_line());
        if !remove_output.stdout.trim().is_empty() {
            print!(
                "{}",
                crate::render::table::sanitize_text_block(&remove_output.stdout)
            );
        }
        if !remove_output.stderr.trim().is_empty() {
            eprint!(
                "{}",
                crate::render::table::sanitize_text_block(&remove_output.stderr)
            );
        }
        if let Some(warning) = &warning {
            eprintln!("warning: {warning}");
        }
    }
    if !remove_output.success {
        bail!("token removal failed; header backup: {}", backup.display());
    }
    Ok(())
}

fn confirm_token_removal(token_id: u32) -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        bail!("refusing to remove a token without --yes on a non-interactive stdin");
    }
    let expected = format!("REMOVE TOKEN {token_id}");
    print!("Type '{expected}' to confirm: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if line.trim() != expected {
        bail!("confirmation text did not match");
    }
    Ok(())
}
