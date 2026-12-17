//! `label` subcommand.

use anyhow::{bail, Result};

use crate::actions;
use crate::backend::cryptsetup;
use crate::gather::Context;
use crate::model::HeaderProbe;

use super::execute::execute_or_preview;
use super::render::metadata_text;

pub(super) fn run_label(
    ctx: &Context<'_>,
    target: &str,
    label: &Option<String>,
    subsystem: &Option<String>,
    clear: &bool,
    cli: &super::Cli,
) -> Result<()> {
    if *clear && label.is_some() {
        bail!("--clear cannot be combined with a label argument");
    }
    let (device, header_source) = actions::resolve_header_target(ctx, target)?;
    actions::ensure_no_reencryption(ctx, &header_source.probe_target(&device), target)?;
    let header_target = header_source
        .detached
        .as_deref()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|| device.clone());
    let header = match cryptsetup::probe_header(ctx.runner, ctx.fs, &header_target) {
        HeaderProbe::Valid(header) if header.version == 2 => header,
        _ => bail!(
            "'{header_target}' is not a LUKS2 volume; label/subsystem are only supported on LUKS2"
        ),
    };
    let current_label = header.label.clone();
    let current_subsystem = header.subsystem.clone();
    let requested_label = if *clear {
        Some(String::new())
    } else {
        label.clone()
    };
    let requested_subsystem = subsystem.clone();
    if requested_label.is_none() && requested_subsystem.is_none() {
        bail!("nothing to change: pass a label, --subsystem, or --clear");
    }
    for (kind, value) in [
        ("label", requested_label.as_deref()),
        ("subsystem", requested_subsystem.as_deref()),
    ] {
        if let Some(value) = value {
            actions::validate_label_value(kind, value).map_err(|err| anyhow::anyhow!(err))?;
        }
    }
    let change =
        actions::LabelChange::new(requested_label.as_deref(), requested_subsystem.as_deref())
            .only_changed(current_label.as_deref(), current_subsystem.as_deref());
    if change.is_empty() {
        bail!("nothing to change: the requested values already match");
    }
    let mut plan = actions::label_plan(&device, &change)?;
    header_source.apply(&mut plan);
    if !cli.json {
        if let Some(label) = &change.label {
            println!(
                "label: {} -> {}",
                metadata_text(current_label.as_deref()),
                metadata_text(Some(label))
            );
        }
        if let Some(subsystem) = &change.subsystem {
            println!(
                "subsystem: {} -> {}",
                metadata_text(current_subsystem.as_deref()),
                metadata_text(Some(subsystem))
            );
        }
        if change.label.is_some() {
            if let Some(old_label) = current_label.as_deref().filter(|label| !label.is_empty()) {
                for reference in actions::label_references(ctx, old_label) {
                    eprintln!(
                        "warning: {}",
                        crate::render::table::sanitize_controls(&reference)
                    );
                }
            }
            eprintln!("warning: /dev/disk/by-label consumers may stop resolving after this change");
        }
    }
    execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;

    Ok(())
}
