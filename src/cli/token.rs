//! `token` subcommands: list / export / import / remove.

use std::io::Write;
use std::path::{Path, PathBuf};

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

/// Whether removing `token_id` would leave every enabled keyslot without an
/// unlock path. A token with no enabled links never strands a slot.
fn removal_would_strand_all_slots(
    tokens: &[LuksToken],
    token_id: u32,
    enabled: &std::collections::BTreeSet<u32>,
) -> bool {
    if enabled.is_empty() {
        return false;
    }
    let linked: std::collections::BTreeSet<u32> = tokens
        .iter()
        .find(|token| token.id == token_id)
        .map(|token| {
            token
                .keyslots
                .iter()
                .copied()
                .filter(|slot| enabled.contains(slot))
                .collect()
        })
        .unwrap_or_default();
    !enabled.iter().any(|slot| {
        !linked.contains(slot)
            || tokens.iter().any(|other| {
                other.id != token_id
                    && other
                        .keyslots
                        .iter()
                        .any(|linked_slot| linked_slot == slot && enabled.contains(slot))
            })
    })
}

/// Keyslots a removed token used to unlock, limited to existing slots when the
/// header could be read (stale token links are not unlock paths).
fn linked_keyslots_for_warning(
    token: &LuksToken,
    enabled: &std::collections::BTreeSet<u32>,
    header_known: bool,
) -> Vec<u32> {
    if header_known {
        token
            .keyslots
            .iter()
            .copied()
            .filter(|slot| enabled.contains(slot))
            .collect()
    } else {
        token.keyslots.clone()
    }
}

/// Post-removal warning naming the keyslots the removed token used to unlock.
fn token_remove_warning(token_id: u32, linked_keyslots: &[u32]) -> Option<String> {
    if linked_keyslots.is_empty() {
        return None;
    }
    Some(format!(
        "token {token_id} was linked to keyslot(s) {}; those keyslots can no longer be unlocked by this token. Remove them with `volcrypt remove-key` if they are no longer needed.",
        linked_keyslots
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// The warning belongs to a successful removal only.
fn token_remove_warning_after(
    token_id: u32,
    linked_keyslots: &[u32],
    removed: bool,
) -> Option<String> {
    if removed {
        token_remove_warning(token_id, linked_keyslots)
    } else {
        None
    }
}

/// Result object for `token remove --json`; links and the warning are only
/// part of a successful removal.
#[allow(clippy::too_many_arguments)]
fn token_remove_result_json(
    removed: bool,
    device: &str,
    token_id: u32,
    backup: &Path,
    export: &Path,
    linked_keyslots: &[u32],
    warning: Option<&str>,
    remove: serde_json::Value,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "device": device,
        "token_id": token_id,
        "header_backup": backup,
        "token_export": export,
        "remove": remove,
    });
    if removed {
        obj["linked_keyslots"] = serde_json::json!(linked_keyslots);
        if let Some(warning) = warning {
            obj["warning"] = serde_json::Value::String(warning.to_string());
        }
    }
    obj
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
    if !force && removal_would_strand_all_slots(&tokens, token_id, &enabled) {
        bail!(
            "removing token {token_id} would leave no usable key slot; use --force to remove it anyway"
        );
    }
    let linked_keyslots = linked_keyslots_for_warning(&token, &enabled, dump.success);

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

    let outcome = remove_token_with_backup(
        ctx.runner,
        &resolved,
        &probe,
        token_id,
        &backup,
        &export,
        &header,
        &linked_keyslots,
    )?;
    if cli.json {
        let obj = token_remove_result_json(
            outcome.remove.success,
            &resolved,
            token_id,
            &outcome.backup,
            &outcome.export,
            &outcome.linked_keyslots,
            outcome.warning.as_deref(),
            plan_value(&remove_plan, false, Some(&outcome.remove)),
        );
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("backup : {}", outcome.backup.display());
        println!("export : {}", outcome.export.display());
        println!("{}", remove_plan.shell_line());
        if !outcome.remove.stdout.trim().is_empty() {
            print!(
                "{}",
                crate::render::table::sanitize_text_block(&outcome.remove.stdout)
            );
        }
        if !outcome.remove.stderr.trim().is_empty() {
            eprint!(
                "{}",
                crate::render::table::sanitize_text_block(&outcome.remove.stderr)
            );
        }
        if let Some(warning) = &outcome.warning {
            eprintln!("warning: {warning}");
        }
    }
    if !outcome.remove.success {
        bail!(
            "token removal failed; header backup: {}",
            outcome.backup.display()
        );
    }
    Ok(())
}

/// Effects of the mutating part of a token removal, for reporting.
struct TokenRemoveOutcome {
    backup: PathBuf,
    export: PathBuf,
    linked_keyslots: Vec<u32>,
    warning: Option<String>,
    remove: crate::backend::CommandOutput,
}

/// Back up, verify, export and remove a token.
///
/// Split from [`token_remove`] so the warning/reporting wiring is testable
/// without root privileges or a real device.
#[allow(clippy::too_many_arguments)]
fn remove_token_with_backup(
    runner: &dyn crate::backend::CommandRunner,
    resolved: &str,
    probe: &str,
    token_id: u32,
    backup: &Path,
    export: &Path,
    header: &crate::actions::HeaderSource,
    linked_keyslots: &[u32],
) -> Result<TokenRemoveOutcome> {
    let backup_output = actions::run_header_backup_with_header(runner, resolved, backup, header)?;
    if !backup_output.success {
        bail!("header backup failed; token was not removed");
    }
    let check = actions::verify_header_backup(runner, probe, backup);
    if check.verdict != crate::model::HeaderBackupVerdict::Match {
        bail!(
            "backup verification failed ({}); token was not removed. Backup: {}",
            actions::summarize_backup_check(&check),
            backup.display()
        );
    }

    let export_output =
        actions::token_export_plan_with_header(resolved, token_id, header).run(runner);
    if !export_output.success {
        bail!(
            "token export failed ({}); token was not removed. Header backup: {}",
            export_output.stderr.trim(),
            backup.display()
        );
    }
    actions::write_token_export(export, export_output.stdout.trim())?;

    let remove = actions::token_remove_plan_with_header(resolved, token_id, header).run(runner);
    let warning = token_remove_warning_after(token_id, linked_keyslots, remove.success);
    Ok(TokenRemoveOutcome {
        backup: backup.to_path_buf(),
        export: export.to_path_buf(),
        linked_keyslots: linked_keyslots.to_vec(),
        warning,
        remove,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};
    use std::collections::BTreeSet;

    fn token(id: u32, keyslots: &[u32]) -> LuksToken {
        LuksToken {
            id,
            kind: "systemd-fido2".into(),
            keyslots: keyslots.to_vec(),
            metadata: Default::default(),
        }
    }

    fn enabled(ids: &[u32]) -> BTreeSet<u32> {
        ids.iter().copied().collect()
    }

    #[test]
    fn removal_set_guard_permits_useless_tokens_and_refuses_stranding_removals() {
        assert!(!removal_would_strand_all_slots(
            &[token(0, &[])],
            0,
            &enabled(&[1])
        ));
        // A stale link is not an unlock path, so removing the token strands nothing.
        assert!(!removal_would_strand_all_slots(
            &[token(0, &[9])],
            0,
            &enabled(&[1])
        ));
        assert!(removal_would_strand_all_slots(
            &[token(0, &[1])],
            0,
            &enabled(&[1])
        ));
        // The old raw-count guard missed a token exclusively linking several slots.
        assert!(removal_would_strand_all_slots(
            &[token(0, &[1, 2])],
            0,
            &enabled(&[1, 2])
        ));
        assert!(!removal_would_strand_all_slots(
            &[token(0, &[1])],
            0,
            &enabled(&[1, 2])
        ));
        assert!(!removal_would_strand_all_slots(
            &[token(0, &[1]), token(1, &[1])],
            0,
            &enabled(&[1])
        ));
        assert!(!removal_would_strand_all_slots(
            &[token(0, &[1])],
            0,
            &enabled(&[])
        ));
    }

    #[test]
    fn removal_warning_names_linked_keyslots_and_the_remove_key_command() {
        assert_eq!(token_remove_warning(0, &[]), None);
        let warning = token_remove_warning(3, &[1, 2]).unwrap();
        assert!(warning.contains("token 3"), "{warning}");
        assert!(warning.contains("keyslot(s) 1, 2"), "{warning}");
        assert!(warning.contains("volcrypt remove-key"), "{warning}");
    }

    fn dry_run_token_remove(token_keyslots: &[u32], force: bool) -> Result<()> {
        let dir = tempfile::TempDir::new().unwrap();
        let crypttab = dir.path().join("crypttab");
        std::fs::write(&crypttab, "data /dev/sda1 - luks\n").unwrap();
        let json = serde_json::json!({
            "tokens": {"0": {
                "type": "systemd-fido2",
                "keyslots": token_keyslots
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>(),
            }},
            "keyslots": {"1": {"type": "luks2"}},
            "segments": {},
            "config": {},
            "digests": {},
        })
        .to_string();
        let runner = MockRunner::new();
        runner.on("cryptsetup", move |args, _| {
            if args.iter().any(|arg| arg == "--dump-json-metadata") {
                return CommandOutput::ok(json.clone());
            }
            match args.first().map(String::as_str) {
                Some("luksDump") => CommandOutput::ok(
                    "LUKS2 header:\n  Version:        2\n  UUID:           LUKS-UUID\n  Keyslots:\n    1: luks2\n\tPBKDF:      pbkdf2\n\tIterations: 1000\n  Tokens:\n    0: systemd-fido2\n\tKeyslot:    1\n",
                ),
                _ => CommandOutput::ok(""),
            }
        });
        let fs = FakeFs::new().with_block("/dev/sda1");
        let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
        let cli = super::super::Cli {
            crypttab: None,
            json: false,
            no_color: true,
            dry_run: true,
            command: None,
        };
        token_remove(&ctx, "/dev/sda1", 0, None, true, force, &cli)
    }

    #[test]
    fn token_remove_json_adds_linked_keyslots_and_the_warning_only_when_present() {
        let with_warning = token_remove_result_json(
            true,
            "/dev/sda1",
            3,
            Path::new("/backup.bak"),
            Path::new("/token.json"),
            &[1, 2],
            Some("warning text"),
            serde_json::json!({"ok": true}),
        );
        assert_eq!(with_warning["linked_keyslots"], serde_json::json!([1, 2]));
        assert_eq!(with_warning["warning"], serde_json::json!("warning text"));

        let without = token_remove_result_json(
            true,
            "/dev/sda1",
            3,
            Path::new("/backup.bak"),
            Path::new("/token.json"),
            &[],
            None,
            serde_json::json!({"ok": true}),
        );
        assert_eq!(without["linked_keyslots"], serde_json::json!([]));
        assert!(without.get("warning").is_none());
    }

    #[test]
    fn token_remove_json_keeps_the_failure_shape() {
        let failed = token_remove_result_json(
            false,
            "/dev/sda1",
            3,
            Path::new("/backup.bak"),
            Path::new("/token.json"),
            &[1],
            None,
            serde_json::json!({"ok": false}),
        );
        assert!(failed.get("linked_keyslots").is_none(), "{failed}");
        assert!(failed.get("warning").is_none(), "{failed}");
        assert_eq!(failed["remove"], serde_json::json!({"ok": false}));
    }

    #[test]
    fn warning_links_ignore_stale_keyslots_when_the_header_is_known() {
        let tok = token(0, &[1, 9]);
        assert_eq!(
            linked_keyslots_for_warning(&tok, &enabled(&[1]), true),
            vec![1]
        );
        // Without a readable header every recorded link is reported.
        assert_eq!(
            linked_keyslots_for_warning(&tok, &enabled(&[1]), false),
            vec![1, 9]
        );
    }

    #[test]
    fn token_remove_warning_is_suppressed_when_the_removal_failed() {
        assert!(token_remove_warning_after(3, &[1], true).is_some());
        assert!(token_remove_warning_after(3, &[1], false).is_none());
    }
    #[test]
    fn token_remove_dry_run_applies_the_removal_set_guard() {
        let err = dry_run_token_remove(&[1], false).unwrap_err();
        assert!(err.to_string().contains("no usable key slot"), "{err}");
        // --force overrides the guard.
        dry_run_token_remove(&[1], true).unwrap();
        // The token has no enabled links, so nothing is stranded.
        dry_run_token_remove(&[9], false).unwrap();
    }

    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    const REMOVAL_HEADER: &str = "LUKS2 header:\n  Version:        2\n  UUID:           LUKS-UUID\n  Keyslots:\n    0: luks2\n\tPBKDF:      argon2id\n    1: luks2\n\tPBKDF:      pbkdf2\n\tIterations: 1000\n  Tokens:\n    0: systemd-fido2\n\tKeyslot:    1\n";

    fn removal_runner(remove_fails: bool) -> MockRunner {
        let runner = MockRunner::new();
        runner.on("cryptsetup", move |args, _| {
            let first = args.first().map(String::as_str).unwrap_or("");
            if first == "luksHeaderBackup" {
                if let Some(pos) = args.iter().position(|arg| arg == "--header-backup-file") {
                    std::fs::write(&args[pos + 1], REMOVAL_HEADER).unwrap();
                }
                return CommandOutput::ok("");
            }
            if args.iter().any(|arg| arg == "--dump-json-metadata") {
                return CommandOutput::fail(1, "no json");
            }
            match first {
                "luksDump" => CommandOutput::ok(REMOVAL_HEADER),
                "token" => match args.get(1).map(String::as_str) {
                    Some("export") => {
                        CommandOutput::ok(r#"{"type":"systemd-fido2","keyslots":["1"]}"#)
                    }
                    Some("remove") if remove_fails => CommandOutput::fail(1, "remove broke"),
                    _ => CommandOutput::ok(""),
                },
                _ => CommandOutput::ok(""),
            }
        });
        runner
    }

    #[test]
    fn successful_removal_reports_the_linked_keyslots_warning() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_tempdir();
        let backup = dir.path().join("data.pre-token.bak");
        let export = dir.path().join("data.token-0.json");
        let runner = removal_runner(false);
        let outcome = remove_token_with_backup(
            &runner,
            "/dev/sda1",
            "/dev/sda1",
            0,
            &backup,
            &export,
            &crate::actions::HeaderSource::default(),
            &[1],
        )
        .unwrap();

        assert!(outcome.remove.success);
        assert_eq!(outcome.linked_keyslots, vec![1]);
        let warning = outcome
            .warning
            .as_deref()
            .expect("warning after a successful removal");
        assert!(warning.contains("keyslot(s) 1"), "{warning}");
        assert!(backup.exists(), "header backup missing");
        let mode = std::fs::metadata(&export).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token export is not private");

        let calls: Vec<String> = runner
            .calls_for("cryptsetup")
            .iter()
            .map(|call| {
                let first = call.args.first().map(String::as_str).unwrap_or("");
                if first == "token" {
                    format!(
                        "token {}",
                        call.args.get(1).map(String::as_str).unwrap_or("")
                    )
                } else {
                    first.to_string()
                }
            })
            .collect();
        let position = |needle: &str| {
            calls
                .iter()
                .position(|call| call == needle)
                .unwrap_or_else(|| panic!("missing {needle} in {calls:?}"))
        };
        let backup_at = position("luksHeaderBackup");
        let export_at = position("token export");
        assert!(backup_at < export_at, "{calls:?}");
        assert!(export_at < position("token remove"), "{calls:?}");
        assert!(
            calls[backup_at + 1..export_at]
                .iter()
                .any(|call| call == "luksDump"),
            "the backup was not verified before exporting: {calls:?}"
        );
    }

    #[test]
    fn failed_removal_has_no_warning() {
        let dir = private_tempdir();
        let backup = dir.path().join("data.pre-token.bak");
        let runner = removal_runner(true);
        let outcome = remove_token_with_backup(
            &runner,
            "/dev/sda1",
            "/dev/sda1",
            0,
            &backup,
            &dir.path().join("data.token-0.json"),
            &crate::actions::HeaderSource::default(),
            &[1],
        )
        .unwrap();

        assert!(!outcome.remove.success);
        assert!(outcome.warning.is_none());
        assert!(backup.exists(), "the backup must survive a failed removal");
    }
}
