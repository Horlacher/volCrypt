use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::model::{Device, DeviceSource, HeaderProbe, StackKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameMatch {
    Unique(usize),
    Ambiguous(Vec<usize>),
    NotFound,
}

pub fn header_id(device: &Device) -> Option<&str> {
    match &device.header {
        HeaderProbe::Valid(header) if !header.uuid.is_empty() => Some(&header.uuid),
        HeaderProbe::Bitlk(header) => header.guid.as_deref().filter(|g| !g.is_empty()),
        _ => None,
    }
}

pub fn base_name(device: &Device) -> String {
    if let DeviceSource::Crypttab(name) = &device.source {
        let name = name.trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    if let Some(label) = device.luks_label().and_then(clean_candidate) {
        return label;
    }
    if let Some(container) = device.container.as_deref() {
        if container.starts_with("/dev/") {
            let name = basename(container);
            if let Some(name) = clean_candidate(&name) {
                return name;
            }
        } else {
            let path = Path::new(container);
            let name = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .or_else(|| path.file_name().map(|s| s.to_string_lossy().into_owned()));
            if let Some(name) = name.and_then(|n| clean_candidate(&n)) {
                return name;
            }
        }
    }
    if let Some(path) = device.device_path.as_deref() {
        let name = basename(path);
        if let Some(name) = clean_candidate(&name) {
            return name;
        }
    }
    let key = basename(&device.key);
    if let Some(name) = clean_candidate(&key) {
        return name;
    }
    "volume".to_string()
}

fn clean_candidate(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() || cleaned == "-" {
        return None;
    }
    if is_uuid_like(&cleaned) {
        return None;
    }
    if let Some(rest) = cleaned.strip_prefix("luks-") {
        if is_uuid_like(rest) {
            return None;
        }
    }
    Some(cleaned)
}

fn is_uuid_like(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    let lengths = [8, 4, 4, 4, 12];
    groups.len() == lengths.len()
        && groups
            .iter()
            .zip(lengths)
            .all(|(group, len)| group.len() == len && group.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn assign_display_names(devices: &mut [Device]) {
    for device in devices.iter_mut() {
        device.display = None;
    }
    let bases: Vec<String> = devices.iter().map(base_name).collect();
    let reserved: BTreeSet<String> = devices
        .iter()
        .filter_map(|device| match &device.source {
            DeviceSource::Crypttab(name) => {
                let name = name.trim();
                (!name.is_empty()).then(|| name.to_string())
            }
            _ => None,
        })
        .collect();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for base in &bases {
        *counts.entry(base.clone()).or_default() += 1;
    }
    let needs_suffix: Vec<bool> = (0..devices.len())
        .map(|i| {
            !matches!(devices[i].source, DeviceSource::Crypttab(_))
                && (counts[&bases[i]] > 1 || reserved.contains(&bases[i]))
        })
        .collect();

    let mut used = BTreeSet::new();
    // Bare names first: crypttab names and genuinely unique bases.
    for i in 0..devices.len() {
        if !needs_suffix[i] {
            used.insert(bases[i].clone());
            devices[i].display = Some(bases[i].clone());
        }
    }
    // Deterministic order: HashMap iteration must never decide a name.
    let mut pending: Vec<usize> = (0..devices.len()).filter(|i| needs_suffix[*i]).collect();
    pending.sort_by_key(|i| {
        (
            bases[*i].clone(),
            location(&devices[*i]),
            header_id(&devices[*i]).unwrap_or("").to_string(),
        )
    });
    let suffix_lists: Vec<Vec<String>> = devices.iter().map(container_suffixes).collect();
    for &i in &pending {
        let base = &bases[i];
        let others: Vec<&Vec<String>> = pending
            .iter()
            .copied()
            .filter(|j| *j != i && bases[*j] == *base)
            .map(|j| &suffix_lists[j])
            .collect();
        let name =
            unique_suffixed_name_disambiguated(base, &devices[i], &suffix_lists[i], &others, &used);
        used.insert(name.clone());
        devices[i].display = Some(name);
    }
}

fn location(device: &Device) -> String {
    device
        .container
        .clone()
        .or_else(|| device.device_path.clone())
        .unwrap_or_else(|| device.key.clone())
}

fn unique_suffixed_name_disambiguated(
    base: &str,
    device: &Device,
    suffixes: &[String],
    other_suffixes: &[&Vec<String>],
    used: &BTreeSet<String>,
) -> String {
    // Prefer a suffix that is not shared with another same-base pending device.
    for suffix in suffixes {
        if suffix == base {
            continue;
        }
        let shared = other_suffixes.iter().any(|s| s.iter().any(|x| x == suffix));
        if shared {
            continue;
        }
        let candidate = format!("{base}@{suffix}");
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    // Then header id.
    if let Some(id) = header_id(device) {
        let hex: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        for len in [4usize, 8, 12, usize::MAX] {
            let take = len.min(hex.chars().count());
            if take == 0 {
                continue;
            }
            let short: String = hex.chars().take(take).collect();
            let candidate = format!("{base}#{short}");
            if !used.contains(&candidate) {
                return candidate;
            }
        }
    }
    let mut n = 1;
    loop {
        let candidate = format!("{base}#{n}");
        if !used.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn container_suffixes(device: &Device) -> Vec<String> {
    let mut out = Vec::new();
    match device.container.as_deref() {
        Some(container) if container.starts_with("/dev/") => {
            let first = basename(container);
            let mut parts = if first.is_empty() {
                Vec::new()
            } else {
                vec![first]
            };
            // The stack is physical -> container, so nearest ancestor is last.
            for node in device.stack.iter().rev() {
                if node.kind == StackKind::Loop {
                    continue; // /dev/loopN is transient
                }
                let name = basename(&node.name);
                if !name.is_empty() && parts.last() != Some(&name) {
                    parts.push(name);
                }
            }
            // Shortest first, ancestor before container:
            // vg0-lv1, nvme0n1p8/vg0-lv1, nvme0n1/nvme0n1p8/vg0-lv1
            for end in 1..=parts.len() {
                out.push(
                    parts[..end]
                        .iter()
                        .rev()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
            out.push(container.to_string());
        }
        Some(container) => {
            let path = Path::new(container);
            if let Some(stem) = path.file_stem() {
                out.push(stem.to_string_lossy().into_owned());
            }
            let mut parents = Vec::new();
            let mut current = path.parent();
            while let Some(parent) = current {
                if let Some(name) = parent.file_name() {
                    parents.insert(0, name.to_string_lossy().into_owned());
                    out.push(parents.join("/"));
                }
                current = parent.parent();
            }
            out.push(container.to_string());
        }
        None => {
            let fallback = device.device_path.as_deref().unwrap_or(&device.key);
            let name = basename(fallback);
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    let mut seen = BTreeSet::new();
    out.retain(|name| !name.is_empty() && name != "-" && seen.insert(name.clone()));
    out
}

fn basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn match_display_name(devices: &[Device], target: &str) -> NameMatch {
    let matches: Vec<usize> = devices
        .iter()
        .enumerate()
        .filter(|(_, device)| device.display_name() == target)
        .map(|(i, _)| i)
        .collect();
    match matches.as_slice() {
        [] => NameMatch::NotFound,
        [index] => NameMatch::Unique(*index),
        _ => NameMatch::Ambiguous(matches),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DeviceSource, HeaderProbe, LuksHeader, LvmInfo, OpenState, StackKind, StackNode,
        VolumeFormat,
    };

    fn device(key: &str, source: DeviceSource) -> Device {
        Device {
            stack: Vec::new(),
            key: key.into(),
            name: key.into(),
            display: None,
            source,
            container: None,
            device_path: None,
            crypttab: None,
            mapper: None,
            open: OpenState::Closed,
            header: HeaderProbe::Na,
            format: VolumeFormat::Unknown,
            uid: None,
            backing: None,
            fs: None,
            mounts: Vec::new(),
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        }
    }

    fn header(label: Option<&str>, uuid: &str) -> HeaderProbe {
        HeaderProbe::Valid(LuksHeader {
            version: 2,
            uuid: uuid.into(),
            label: label.map(str::to_string),
            subsystem: None,
            cipher: None,
            key_size: None,
            pbkdf: None,
            keyslots: Vec::new(),
            tokens: Vec::new(),
            requirements: Vec::new(),
        })
    }

    fn with_label(mut d: Device, label: &str) -> Device {
        d.header = header(Some(label), "uuid-1");
        d
    }

    fn with_uuid(mut d: Device, uuid: &str) -> Device {
        let label = d.luks_label().map(|s| s.to_string());
        d.header = header(label.as_deref(), uuid);
        d
    }

    fn with_container(mut d: Device, path: &str) -> Device {
        d.container = Some(path.into());
        d
    }

    fn with_stack(mut d: Device, nodes: Vec<StackNode>) -> Device {
        d.stack = nodes;
        d
    }

    fn stack_node(kind: StackKind, name: &str) -> StackNode {
        StackNode {
            kind,
            name: name.into(),
            size: None,
        }
    }

    #[test]
    fn crypttab_name_wins_over_label() {
        let mut d = device("cryptroot", DeviceSource::Crypttab("cryptroot".into()));
        d = with_label(d, "cachy");
        d.container = Some("/dev/nvme0n1p8".into());
        assert_eq!(base_name(&d), "cryptroot");
    }

    #[test]
    fn crypttab_row_never_gets_a_suffix() {
        let mut a = device("cachy", DeviceSource::Crypttab("cachy".into()));
        a = with_container(a, "/dev/nvme0n1p8");
        let mut b = device("/dev/sda1", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sda1");
        b.device_path = Some("/dev/sda1".into());
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        assert_eq!(devices[0].display.as_deref(), Some("cachy"));
        assert_eq!(devices[1].display.as_deref(), Some("cachy@sda1"));
    }

    #[test]
    fn trimmed_crypttab_reservation_still_reserves_the_name() {
        let mut a = device("cachy", DeviceSource::Crypttab(" cachy ".into()));
        a = with_container(a, "/dev/nvme0n1p8");
        let mut b = device("/dev/sda1", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sda1");
        b.device_path = Some("/dev/sda1".into());
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        assert_eq!(devices[0].display.as_deref(), Some("cachy"));
        assert_eq!(devices[1].display.as_deref(), Some("cachy@sda1"));
    }

    #[test]
    fn luks_label_wins_over_container() {
        let mut d = device("/dev/sda1", DeviceSource::Standalone);
        d = with_label(d, "cachy");
        d = with_container(d, "/dev/nvme0n1p8");
        assert_eq!(base_name(&d), "cachy");
    }

    #[test]
    fn container_is_used_without_label() {
        let mut d = device("/dev/sda1", DeviceSource::Standalone);
        d = with_container(d, "/dev/nvme0n1p8");
        assert_eq!(base_name(&d), "nvme0n1p8");
    }

    #[test]
    fn file_container_uses_file_stem() {
        let mut d = device("/srv/vault.img", DeviceSource::Standalone);
        d = with_container(d, "/srv/vault.img");
        d.device_path = Some("/srv/vault.img".into());
        assert_eq!(base_name(&d), "vault");
    }

    #[test]
    fn closed_standalone_uses_device_basename() {
        let mut d = device("/dev/sda1", DeviceSource::Standalone);
        d.device_path = Some("/dev/sda1".into());
        assert_eq!(base_name(&d), "sda1");
    }

    #[test]
    fn duplicate_labels_get_container_suffix() {
        let mut a = device("/dev/sda1", DeviceSource::Standalone);
        a = with_label(a, "cachy");
        a = with_container(a, "/dev/sda1");
        let mut b = device("/dev/sdb1", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sdb1");
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let mut names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["cachy@sda1", "cachy@sdb1"]);
    }

    #[test]
    fn no_bare_name_when_duplicated() {
        let mut a = device("/dev/sda1", DeviceSource::Standalone);
        a = with_label(a, "cachy");
        a = with_container(a, "/dev/sda1");
        let mut b = device("/dev/sdb1", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sdb1");
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        assert!(names.iter().all(|n| n != "cachy"));
        assert!(names.contains(&"cachy@sda1".to_string()));
        assert!(names.contains(&"cachy@sdb1".to_string()));
    }

    #[test]
    fn duplicate_file_stems_use_parent_directory() {
        let mut a = device("/srv/vault.img", DeviceSource::Standalone);
        a = with_container(a, "/srv/vault.img");
        a.device_path = Some("/srv/vault.img".into());
        let mut b = device("/backup/vault.img", DeviceSource::Standalone);
        b = with_container(b, "/backup/vault.img");
        b.device_path = Some("/backup/vault.img".into());
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let mut names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["vault@backup", "vault@srv"]);
    }

    #[test]
    fn stack_ancestors_extend_the_suffix() {
        let mut a = device("/dev/mapper/vg0-lv1-a", DeviceSource::Standalone);
        a = with_label(a, "data");
        a = with_container(a, "/dev/mapper/vg0-lv1");
        a = with_stack(
            a,
            vec![
                stack_node(StackKind::Disk, "nvme0n1"),
                stack_node(StackKind::Partition, "nvme0n1p8"),
                stack_node(StackKind::Lvm, "vg0-lv1"),
            ],
        );
        let mut b = device("/dev/mapper/vg0-lv1-b", DeviceSource::Standalone);
        b = with_label(b, "data");
        b = with_container(b, "/dev/mapper/vg0-lv1");
        b = with_stack(
            b,
            vec![
                stack_node(StackKind::Disk, "sda"),
                stack_node(StackKind::Partition, "sda1"),
                stack_node(StackKind::Lvm, "vg0-lv1"),
            ],
        );
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let mut names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["data@nvme0n1p8/vg0-lv1", "data@sda1/vg0-lv1"]);
    }

    #[test]
    fn same_container_uses_header_suffix() {
        let mut a = device("/dev/sda1-a", DeviceSource::Standalone);
        a = with_label(a, "cachy");
        a = with_container(a, "/dev/sda1");
        a = with_uuid(a, "39a2a7bf-903b-4db9-bbdb-d9c9b5450f3e");
        let mut b = device("/dev/sda1-b", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sda1");
        b = with_uuid(b, "8fc9a7bf-903b-4db9-bbdb-d9c9b5450f3e");
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let mut names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["cachy#39a2", "cachy#8fc9"]);
    }

    #[test]
    fn header_suffix_expands_until_unique() {
        let mut a = device("/dev/sda1-a", DeviceSource::Standalone);
        a = with_label(a, "cachy");
        a = with_container(a, "/dev/sda1");
        a = with_uuid(a, "39a2a7bf-903b-4db9-bbdb-d9c9b5450f3e");
        let mut b = device("/dev/sda1-b", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sda1");
        b = with_uuid(b, "39a2ffff-903b-4db9-bbdb-d9c9b5450f3e");
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let mut names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        names.sort();
        // The two UUIDs share the first 4 hex chars; the colliding one must expand.
        assert!(names.contains(&"cachy#39a2ffff".to_string()));
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("cachy#39a2") && n != "cachy#39a2ffff"),
            "{names:?}"
        );
        assert_ne!(names[0], names[1]);
    }

    #[test]
    fn short_header_id_does_not_panic() {
        let mut a = device("/dev/sda1-a", DeviceSource::Standalone);
        a = with_label(a, "cachy");
        a = with_container(a, "/dev/sda1");
        a.header = HeaderProbe::Bitlk(crate::model::BitlkHeader {
            version: None,
            guid: Some("ab".into()),
            description: None,
            cipher: None,
            key_size: None,
            created: None,
            keyslots: Vec::new(),
        });
        let mut b = device("/dev/sda1-b", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sda1");
        b.header = HeaderProbe::Bitlk(crate::model::BitlkHeader {
            version: None,
            guid: Some("ac".into()),
            description: None,
            cipher: None,
            key_size: None,
            created: None,
            keyslots: Vec::new(),
        });
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let mut names: Vec<String> = devices.iter().map(|d| d.display.clone().unwrap()).collect();
        names.sort();
        // Bitlk header carries no LUKS label, so base falls back to container.
        assert_eq!(names, vec!["sda1#ab", "sda1#ac"]);
    }

    #[test]
    fn uuid_like_label_is_ignored() {
        let mut d = device("/dev/sda1", DeviceSource::Standalone);
        d = with_label(d, "39a2a7bf-903b-4db9-bbdb-d9c9b5450f3e");
        d = with_container(d, "/dev/sda1");
        assert_eq!(base_name(&d), "sda1");
    }

    #[test]
    fn assign_is_idempotent() {
        let mut a = device("/dev/sda1", DeviceSource::Standalone);
        a = with_label(a, "cachy");
        a = with_container(a, "/dev/sda1");
        let mut b = device("/dev/sdb1", DeviceSource::Standalone);
        b = with_label(b, "cachy");
        b = with_container(b, "/dev/sdb1");
        let mut devices = vec![a, b];
        assign_display_names(&mut devices);
        let once: Vec<Option<String>> = devices.iter().map(|d| d.display.clone()).collect();
        assign_display_names(&mut devices);
        let twice: Vec<Option<String>> = devices.iter().map(|d| d.display.clone()).collect();
        assert_eq!(once, twice);
    }

    #[test]
    fn empty_list_is_a_no_op() {
        let mut devices: Vec<Device> = Vec::new();
        assign_display_names(&mut devices);
        assert!(devices.is_empty());
    }

    #[test]
    fn unassigned_display_name_keeps_legacy_fallback() {
        let mut d = device("/dev/sda1", DeviceSource::Standalone);
        d.name = "luks-abc".into();
        d.display = None;
        assert_eq!(d.display_name(), "luks-abc");
    }

    #[test]
    fn match_display_name_unique_ambiguous_not_found() {
        let mut a = device("/dev/sda1", DeviceSource::Standalone);
        a.display = Some("cachy".into());
        let mut b = device("/dev/sdb1", DeviceSource::Standalone);
        b.display = Some("cachy".into());
        let devices = vec![a.clone(), b.clone()];
        assert_eq!(
            match_display_name(&devices, "cachy"),
            NameMatch::Ambiguous(vec![0, 1])
        );
        let devices = vec![a.clone()];
        assert_eq!(match_display_name(&devices, "cachy"), NameMatch::Unique(0));
        assert_eq!(match_display_name(&devices, "other"), NameMatch::NotFound);
    }
}
