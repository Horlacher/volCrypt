//! Target resolution + binding.

use super::*;

/// Facts about an inspect target obtained from the outside world.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetFacts {
    pub has_slash: bool,
    pub is_block_device: bool,
    pub is_mapper: bool,
    pub in_crypttab: bool,
}

/// How an inspect target is interpreted before binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Spec,
    UuidPrefix,
    Path,
    Name,
}

/// The mapping name and backing hint derived from an inspect target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub kind: TargetKind,
    pub is_path: bool,
    pub mapping: String,
    pub device_hint: Option<String>,
    pub uuid_prefix_check: Option<String>,
}

/// Binding of a resolved mapping to a crypttab entry (or a standalone device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryBinding {
    pub mapping: String,
    pub device: Option<String>,
    pub keyfile: Option<String>,
    pub in_crypttab: bool,
}

/// One crypttab entry with its device specifier resolved, for identity binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntry<'a> {
    pub name: &'a str,
    pub keyfile: &'a str,
    pub spec: &'a str,
    pub resolved_device: String,
}

impl ResolvedEntry<'_> {
    /// Mapper-backed specs cannot claim a device by their specifier.
    pub fn matches(&self, hint: &str, hint_real: &str) -> bool {
        !self.spec.starts_with("/dev/mapper/")
            && (self.resolved_device == hint_real || self.spec == hint)
    }

    pub fn binding(&self) -> EntryBinding {
        EntryBinding {
            mapping: self.name.to_string(),
            device: Some(self.resolved_device.clone()),
            keyfile: Some(self.keyfile.to_string()),
            in_crypttab: true,
        }
    }
}

/// Fully resolved target: mapping, backing device, container and open state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedState {
    pub mapping: String,
    pub device: Option<String>,
    pub container: Option<String>,
    pub keyfile: Option<String>,
    pub in_crypttab: bool,
    pub open: OpenState,
    pub device_hint: Option<String>,
}

/// Classify a target from previously probed facts.
pub fn classify_target(target: &str, facts: TargetFacts) -> TargetKind {
    if ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="]
        .iter()
        .any(|prefix| target.starts_with(prefix))
    {
        return TargetKind::Spec;
    }
    if facts.has_slash || facts.is_block_device {
        return TargetKind::Path;
    }
    if !facts.in_crypttab && !facts.is_mapper {
        return TargetKind::UuidPrefix;
    }
    TargetKind::Name
}

/// Choose the mapping name and backing hint for a classified target.
pub fn resolve_target(
    target: &str,
    kind: TargetKind,
    resolved_path: Option<String>,
) -> ResolvedTarget {
    let (is_path, resolved_target) = match kind {
        TargetKind::Spec | TargetKind::Path => {
            (true, resolved_path.unwrap_or_else(|| target.to_string()))
        }
        TargetKind::UuidPrefix => match resolved_path {
            Some(path) => (true, path),
            None => (false, target.to_string()),
        },
        TargetKind::Name => (false, target.to_string()),
    };
    let mapping = if is_path {
        resolved_target
            .rsplit('/')
            .next()
            .unwrap_or(&resolved_target)
            .to_string()
    } else {
        target.to_string()
    };
    ResolvedTarget {
        kind,
        is_path,
        device_hint: is_path.then(|| resolved_target.clone()),
        mapping,
        uuid_prefix_check: if kind == TargetKind::Spec {
            target.strip_prefix("UUID=").map(str::to_string)
        } else {
            None
        },
    }
}

/// A bare mapping name must exist in crypttab or be currently open.
pub fn validate_named_target(
    mapping: &str,
    in_crypttab: bool,
    mapper_present: bool,
    crypttab_path: &Path,
) -> Result<()> {
    if !in_crypttab && !mapper_present {
        bail!(
            "mapping '{mapping}' is neither in {} nor currently open",
            crypttab_path.display()
        );
    }
    Ok(())
}

/// Bind an exact crypttab mapping name.
pub fn bind_by_name(entry: &CrypttabEntry, mapping: &str, device: String) -> EntryBinding {
    EntryBinding {
        mapping: mapping.to_string(),
        device: Some(device),
        keyfile: Some(entry.keyfile.clone()),
        in_crypttab: true,
    }
}

/// Bind a device path to the first matching crypttab entry by device identity.
pub fn bind_by_device<'a>(
    entries: impl IntoIterator<Item = &'a CrypttabEntry>,
    hint: &str,
    hint_real: &str,
    resolve: impl Fn(&str) -> String,
) -> Option<EntryBinding> {
    entries
        .into_iter()
        .map(|entry| ResolvedEntry {
            name: &entry.name,
            keyfile: &entry.keyfile,
            spec: &entry.device,
            resolved_device: resolve(&entry.device),
        })
        .find(|candidate| candidate.matches(hint, hint_real))
        .map(|candidate| candidate.binding())
}

/// Apply container and open-state precedence to a binding.
pub fn resolve_state<F, E>(
    binding: EntryBinding,
    hint: Option<&str>,
    hint_real: Option<&str>,
    index: &DeviceIndex,
    mapper_present: F,
    device_exists: E,
) -> ResolvedState
where
    F: Fn(&str) -> bool,
    E: Fn(Option<&str>) -> bool,
{
    let EntryBinding {
        mut mapping,
        mut device,
        keyfile,
        in_crypttab,
    } = binding;
    let mut container = None;
    let mut open = OpenState::Closed;
    // A loop-backed mapping's container is its backing file, which wins
    // over the transient `/dev/loopN` reported as the backing device.
    let container_for = |mapping: &str| {
        index
            .mapper_to_file
            .get(mapping)
            .cloned()
            .or_else(|| index.mapper_to_dev.get(mapping).cloned())
    };

    if !in_crypttab {
        if let Some(hint) = hint {
            device = Some(hint.to_string());
            if hint.starts_with("/dev/mapper/") {
                // The hint may be the mapper itself or a backing device that lives
                // under /dev/mapper/ (e.g. an LVM LV backing a LUKS mapper).
                let mapper_by_hint = hint_real
                    .and_then(|hint_real| index.dev_to_mapper.get(hint_real))
                    .or_else(|| index.dev_to_mapper.get(hint));
                if let Some(mapper) = mapper_by_hint {
                    mapping = mapper.clone();
                    open = OpenState::Opened;
                    if let Some(file) = index.mapper_to_file.get(&mapping) {
                        container = Some(file.clone());
                        device = Some(file.clone());
                    } else if let Some(dev) = index.mapper_to_dev.get(&mapping) {
                        container = Some(dev.clone());
                    } else {
                        container = Some(hint.to_string());
                    }
                } else {
                    mapping = hint.rsplit('/').next().unwrap_or(hint).to_string();
                    container = container_for(&mapping);
                }
            } else {
                container = Some(hint.to_string());
                let mapper_by_hint = hint_real
                    .and_then(|hint_real| index.dev_to_mapper.get(hint_real))
                    .or_else(|| index.dev_to_mapper.get(hint));
                if let Some(mapper) = mapper_by_hint {
                    mapping = mapper.clone();
                    open = OpenState::Opened;
                    if let Some(file) = index.mapper_to_file.get(&mapping) {
                        container = Some(file.clone());
                        device = Some(file.clone());
                    } else if let Some(dev) = index.mapper_to_dev.get(&mapping) {
                        container = Some(dev.clone());
                    }
                }
            }
        }
    }

    if open != OpenState::Opened && mapper_present(&mapping) {
        open = OpenState::Opened;
    }
    if open == OpenState::Opened && container.is_none() {
        container = container_for(&mapping);
    }
    if open == OpenState::Opened {
        if let Some(file) = index.mapper_to_file.get(&mapping) {
            container = Some(file.clone());
            if in_crypttab {
                device = Some(file.clone());
            }
        }
    }
    if in_crypttab && container.is_none() {
        if let Some(device) = &device {
            if !device.starts_with("/dev/mapper/") {
                container = Some(device.clone());
            }
        }
    }
    if open != OpenState::Opened {
        open = if device_exists(device.as_deref()) {
            OpenState::Closed
        } else {
            OpenState::Offline
        };
    }
    if !in_crypttab
        && open == OpenState::Opened
        && device
            .as_deref()
            .map_or(true, |device| device.starts_with("/dev/mapper/"))
    {
        device = Some(
            container
                .clone()
                .unwrap_or_else(|| format!("/dev/mapper/{mapping}")),
        );
    }

    ResolvedState {
        mapping,
        device,
        container,
        keyfile,
        in_crypttab,
        open,
        device_hint: hint.map(str::to_string),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAlias {
    pub target: String,
    pub display: Option<String>,
}

fn unchanged(target: &str) -> ResolvedAlias {
    ResolvedAlias {
        target: target.to_string(),
        display: None,
    }
}

fn is_spec(target: &str) -> bool {
    ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="]
        .iter()
        .any(|prefix| target.starts_with(prefix))
}

fn looks_like_uuid_prefix(target: &str) -> bool {
    target.len() >= 4 && target.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// Lazy alias resolution for actions: no gather when the target is already
/// a spec, crypttab name, mapper, path or UUID prefix.
pub fn resolve_target_alias(ctx: &Context<'_>, target: &str) -> Result<ResolvedAlias> {
    // Cheap identities first; never read crypttab for a path-like target.
    if target.is_empty()
        || is_spec(target)
        || target.contains('/')
        || looks_like_uuid_prefix(target)
    {
        return Ok(unchanged(target));
    }
    if ctx.fs.is_mapper_present(target) {
        return Ok(unchanged(target));
    }
    if ctx.entries()?.iter().any(|entry| entry.name == target) {
        return Ok(unchanged(target));
    }
    let devices = gather_devices(ctx)?;
    match crate::naming::match_display_name(&devices, target) {
        crate::naming::NameMatch::Unique(index) => Ok(ResolvedAlias {
            target: devices[index].key.clone(),
            display: Some(devices[index].display_name().to_string()),
        }),
        crate::naming::NameMatch::Ambiguous(indices) => bail!(
            "volume name '{target}' is ambiguous; use a device path or UUID. Candidates: {}",
            indices
                .iter()
                .map(|i| format!("{} ({})", devices[*i].display_name(), devices[*i].key))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        crate::naming::NameMatch::NotFound => Ok(unchanged(target)),
    }
}

/// Exhaustive resolution for CLI inspect: always gathers, so the title can
/// show the exact list name (including any @container suffix).
pub fn resolve_inspect_target(ctx: &Context<'_>, target: &str) -> Result<ResolvedAlias> {
    let devices = gather_devices(ctx)?;
    // Identity first: a display name must never shadow a key/mapper/path.
    if let Some(device) = devices.iter().find(|device| {
        device.key == target
            || device.mapper.as_deref() == Some(target)
            || device.container.as_deref() == Some(target)
            || device.device_path.as_deref() == Some(target)
    }) {
        return Ok(ResolvedAlias {
            target: device.key.clone(),
            display: Some(device.display_name().to_string()),
        });
    }
    match crate::naming::match_display_name(&devices, target) {
        crate::naming::NameMatch::Unique(index) => Ok(ResolvedAlias {
            target: devices[index].key.clone(),
            display: Some(devices[index].display_name().to_string()),
        }),
        crate::naming::NameMatch::Ambiguous(indices) => bail!(
            "volume name '{target}' is ambiguous; use a device path or UUID. Candidates: {}",
            indices
                .iter()
                .map(|i| format!("{} ({})", devices[*i].display_name(), devices[*i].key))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        crate::naming::NameMatch::NotFound => Ok(unchanged(target)),
    }
}
