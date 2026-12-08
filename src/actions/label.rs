//! LUKS2 label/subsystem edits.

use anyhow::{bail, Result};

use crate::backend::findmnt_df;
use crate::gather::Context;

use super::CommandPlan;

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
    if device.starts_with('-') {
        args.push("--".into());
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
