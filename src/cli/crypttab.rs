//! `crypttab` subcommand and crypttab saving helpers.

use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::actions::FormatOptions;
use crate::app::parse_options_strict;
use crate::crypttab::CrypttabDocument;
use crate::gather::Context;
use crate::render::table::{sanitize_controls, sanitize_text_block};

use super::{Cli, CrypttabCommand};

pub(super) fn run_crypttab(ctx: &Context<'_>, command: &CrypttabCommand, cli: &Cli) -> Result<()> {
    match command {
        CrypttabCommand::Add { .. } | CrypttabCommand::Remove { .. } => {
            if !cli.dry_run && unsafe { libc::geteuid() } != 0 {
                anyhow::bail!("crypttab modification requires root privileges");
            }
        }
        CrypttabCommand::List => {}
    }
    let mut doc = if ctx.crypttab_path.exists() {
        CrypttabDocument::read(&ctx.crypttab_path)?
    } else {
        CrypttabDocument::default()
    };
    match command {
        CrypttabCommand::List => {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&doc.entries())?);
            } else {
                for entry in doc.entries() {
                    let options = if entry.options.is_empty() {
                        String::new()
                    } else {
                        format!("\t{}", sanitize_controls(&entry.options.join(",")))
                    };
                    println!(
                        "{}\t{}\t{}{}",
                        sanitize_controls(&entry.name),
                        sanitize_controls(&entry.device),
                        sanitize_controls(&entry.keyfile),
                        options
                    );
                }
            }
        }
        CrypttabCommand::Add {
            name,
            device,
            keyfile,
            options,
        } => {
            validate_crypttab_field("name", name)?;
            validate_crypttab_field("device", device)?;
            validate_crypttab_field("keyfile", keyfile)?;
            let options = parse_options_strict(options).map_err(|err| anyhow::anyhow!(err))?;
            doc.upsert(crate::model::CrypttabEntry {
                name: name.clone(),
                device: device.clone(),
                keyfile: keyfile.clone(),
                options,
            });
            save_crypttab(ctx, &doc, cli)?;
        }
        CrypttabCommand::Remove { name } => {
            if !doc.remove(name) {
                bail!("no entry named '{name}'");
            }
            save_crypttab(ctx, &doc, cli)?;
        }
    }
    Ok(())
}

pub(super) fn write_format_crypttab(
    ctx: &Context<'_>,
    name: &str,
    options: &FormatOptions,
) -> Result<(Option<PathBuf>, serde_json::Value)> {
    let mut doc = if ctx.crypttab_path.exists() {
        CrypttabDocument::read(&ctx.crypttab_path)?
    } else {
        CrypttabDocument::default()
    };
    let keyfile = options
        .key_file
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|| "-".into());
    validate_crypttab_field("name", name)?;
    validate_crypttab_field("device", &options.device)?;
    validate_crypttab_field("keyfile", &keyfile)?;
    let mut entry_options = vec!["luks".into()];
    if let Some(header) = &options.header_path {
        let header_str = header.to_string_lossy().into_owned();
        validate_crypttab_field("header", &header_str)?;
        entry_options.push(format!("header={header_str}"));
    }
    doc.upsert(crate::model::CrypttabEntry {
        name: name.to_string(),
        device: options.device.clone(),
        keyfile,
        options: entry_options,
    });
    let backup = doc.save_with_backup(&ctx.crypttab_path, &ctx.backup_dir)?;
    let value = serde_json::json!({
        "crypttab_entry": name,
        "crypttab_path": ctx.crypttab_path,
        "backup": backup,
    });
    Ok((backup, value))
}

pub(super) fn validate_crypttab_field(label: &str, value: &str) -> Result<()> {
    crate::app::validate_crypttab_field(label, value, false).map_err(|err| anyhow::anyhow!(err))?;
    Ok(())
}

fn save_crypttab(ctx: &Context<'_>, doc: &CrypttabDocument, cli: &Cli) -> Result<()> {
    if cli.dry_run {
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&doc.entries())?);
        } else {
            print!("{}", sanitize_text_block(&doc.serialize()));
        }
        return Ok(());
    }
    let backup = doc.save_with_backup(&ctx.crypttab_path, &ctx.backup_dir)?;
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "crypttab_path": ctx.crypttab_path,
                "backup": backup,
                "entries": doc.entries(),
            }))?
        );
    } else {
        if let Some(backup) = backup {
            eprintln!(
                "backed up {} -> {}",
                sanitize_controls(&ctx.crypttab_path.display().to_string()),
                sanitize_controls(&backup.display().to_string())
            );
        }
        println!(
            "updated {}",
            sanitize_controls(&ctx.crypttab_path.display().to_string())
        );
    }
    Ok(())
}
