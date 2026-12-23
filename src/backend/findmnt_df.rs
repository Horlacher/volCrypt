//! `findmnt`, `df`, btrfs usage, and `/etc/fstab` helpers.

use std::collections::BTreeMap;

use crate::backend::lsblk::BlockGraph;
use crate::backend::{CommandRunner, FsProbe};
use crate::model::{DfUsage, MountPoint};

/// Whether `MountInventory::under` should run `df`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DfRequest {
    None,
    Human,
}

/// One raw mount record from `findmnt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMount {
    pub target: String,
    pub source: String,
    pub fstype: Option<String>,
    pub options: Option<String>,
    pub fsroot: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    /// Filesystem devno reported by findmnt (MAJ:MIN of `st_dev`); used as the
    /// runtime filesystem identity for capacity/df grouping. May be an anonymous
    /// btrfs devno (e.g. `0:33`) that is not a block-graph node.
    pub fs_devno: String,
    /// Block-graph devno of the mount source device; used for ancestry/stack.
    pub block_devno: String,
}

/// Block graph + all block-backed mounts, built once per gather pass.
#[derive(Debug, Clone)]
pub struct MountInventory {
    pub graph: BlockGraph,
    pub mounts: Vec<RawMount>,
    /// Whether the global findmnt scan completed successfully. When false, the
    /// mount list is incomplete and callers must not treat it as authoritative.
    pub mount_scan_ok: bool,
}

impl MountInventory {
    /// Scan the block graph and all block-backed mounts.
    pub fn scan(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> Self {
        let graph = BlockGraph::scan(runner, fs);
        Self::from_graph(runner, fs, graph)
    }

    /// Build a mount inventory reusing an already-scanned block graph.
    pub fn from_graph(runner: &dyn CommandRunner, fs: &dyn FsProbe, mut graph: BlockGraph) -> Self {
        let (mounts, mount_scan_ok) = scan_mounts(runner, &graph, fs);
        // Connect multi-parent devices (md/multipath/thin-pool) whose PKNAME was
        // empty: for mount sources that are not connected to any known parent,
        // resolve parents via `lsblk -s`.
        let mut to_connect: Vec<String> = mounts.iter().map(|m| m.block_devno.clone()).collect();
        to_connect.sort();
        to_connect.dedup();
        for devno in to_connect {
            graph.connect_unparented_ancestors_fallback(runner, &devno);
        }
        Self {
            graph,
            mounts,
            mount_scan_ok,
        }
    }

    /// Mounts whose source is `roots` or a descendant of a root.
    /// `roots` are graph devnos. `df` is run once per capacity key.
    ///
    /// Note: takes `runner` for on-demand `df` calls (the spec's pinned
    /// signature omits it; we keep it to avoid storing a runner in the inventory).
    pub fn under(
        &self,
        runner: &dyn CommandRunner,
        roots: &[String],
        df: DfRequest,
    ) -> Vec<MountPoint> {
        if roots.is_empty() {
            return Vec::new();
        }
        let mut root_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for root in roots {
            for d in self.graph.descendants_inclusive(root) {
                root_set.insert(d);
            }
        }
        let mut selected: Vec<(RawMount, String)> = Vec::new(); // (mount, root_devno)
        for mount in &self.mounts {
            if !root_set.contains(&mount.block_devno) {
                continue;
            }
            // Pick the root that actually contains this mount.
            let root = roots
                .iter()
                .find(|r| {
                    self.graph
                        .descendants_inclusive(r)
                        .contains(&mount.block_devno)
                })
                .cloned()
                .unwrap_or_else(|| roots[0].clone());
            selected.push((mount.clone(), root));
        }
        // Group by capacity key (filesystem identity) for space usage.
        let mut df_by_key: BTreeMap<String, Option<DfUsage>> = BTreeMap::new();
        if df != DfRequest::None {
            let mut groups: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
            for (mount, _) in &selected {
                let key = capacity_key(&mount.fs_devno);
                let is_btrfs = mount
                    .fstype
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("btrfs"));
                let entry = groups.entry(key).or_insert_with(|| (is_btrfs, Vec::new()));
                entry.0 = entry.0 || is_btrfs;
                entry.1.push(mount.target.clone());
            }
            for (key, (is_btrfs, targets)) in groups {
                let mut usage = None;
                for target in &targets {
                    if is_btrfs {
                        usage = btrfs_usage(runner, target).map(df_usage_from_btrfs);
                        if usage.is_none() {
                            usage = df_usage(runner, target).map(|mut d| {
                                d.estimated = true;
                                d
                            });
                        }
                    } else {
                        usage = df_usage(runner, target);
                    }
                    if usage.is_some() {
                        break;
                    }
                }
                df_by_key.insert(key, usage);
            }
        }

        let mut out = Vec::new();
        for (mount, root) in selected {
            let key = capacity_key(&mount.fs_devno);
            let df_value = if df == DfRequest::None {
                None
            } else {
                df_by_key.get(&key).cloned().unwrap_or(None)
            };
            let stack = self.graph.stack_display_names(&root, &mount.block_devno);
            let stack_nodes = self.graph.stack_nodes(&root, &mount.block_devno);
            out.push(MountPoint {
                target: mount.target,
                source: mount.source,
                fstype: mount.fstype,
                options: mount.options,
                label: mount.label,
                uuid: mount.uuid,
                df: df_value,
                capacity_key: Some(key),
                fsroot: mount.fsroot,
                stack,
                stack_nodes,
            });
        }
        out
    }
}

fn capacity_key(devno: &str) -> String {
    format!("fs:{devno}")
}

/// Resolve an open mapper name to its graph devno.
pub fn mapper_devno(graph: &BlockGraph, fs: &dyn FsProbe, mapping: &str) -> Option<String> {
    if let Some(d) = graph.mapper_devno_by_name(mapping) {
        return Some(d);
    }
    let mapper_path = format!("/dev/mapper/{mapping}");
    let resolved = fs.resolve_link(&mapper_path)?;
    let dm = resolved.rsplit('/').next().unwrap_or(&resolved).to_string();
    graph
        .devno_by_name(&dm)
        .or_else(|| graph.devno_by_name(&resolved))
}

/// Resolve a device path to a graph devno (for format/guard use).
pub fn device_devno(graph: &BlockGraph, fs: &dyn FsProbe, device: &str) -> Option<String> {
    let resolved = fs
        .resolve_link(device)
        .unwrap_or_else(|| device.to_string());
    graph
        .devno_by_name(&resolved)
        .or_else(|| graph.devno_by_name(device))
        .or_else(|| {
            let name = resolved.rsplit('/').next().unwrap_or(&resolved);
            graph.devno_by_name(name)
        })
}

fn scan_mounts(
    runner: &dyn CommandRunner,
    graph: &BlockGraph,
    fs: &dyn FsProbe,
) -> (Vec<RawMount>, bool) {
    let out = runner.run(
        "findmnt",
        &[
            "-P",
            "-n",
            "-o",
            "TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT,UUID,LABEL,MAJ:MIN",
        ],
    );
    if !out.success {
        return (Vec::new(), false);
    }
    let mut mounts = Vec::new();
    for line in out.stdout.lines() {
        // -P gives KEY="VALUE" pairs. Empty columns are KEY="" (not omitted),
        // so parsing by key is stable even when UUID/LABEL are empty.
        let get = |key: &str| -> String {
            unescape_findmnt(&crate::backend::lsblk::lsblk_pair_value(line, key))
        };
        let target = get("TARGET");
        let source_raw = get("SOURCE");
        if target.is_empty() || source_raw.is_empty() {
            continue;
        }
        let source = source_raw.clone();
        let source_for_resolve = strip_btrfs_subvol_suffix(&source_raw);
        let fstype = opt(get("FSTYPE"));
        let options = opt(get("OPTIONS"));
        let fsroot = opt(get("FSROOT"));
        let label = opt(get("LABEL"));
        let uuid = opt(get("UUID"));
        let devno_raw = get("MAJ:MIN");
        let fs_devno = if devno_raw.is_empty() || devno_raw == "-" || !devno_raw.contains(':') {
            String::new()
        } else {
            devno_raw
        };

        // Resolve the block-graph node. Prefer a findmnt devno that names a real
        // graph node; otherwise (anonymous btrfs devno, missing, or not a block
        // node) resolve the source device (with any btrfs [subvol] suffix stripped).
        let block_devno = if !fs_devno.is_empty() && graph.node_by_devno(&fs_devno).is_some() {
            Some(fs_devno.clone())
        } else {
            resolve_source_block_devno(graph, fs, &source_for_resolve)
        };
        let Some(block_devno) = block_devno else {
            // Keep only mounts attributable to a known block node; this filters
            // pseudo filesystems and unrelated sources.
            continue;
        };

        mounts.push(RawMount {
            target,
            source,
            fstype,
            options,
            fsroot,
            label,
            uuid,
            fs_devno: if fs_devno.is_empty() {
                block_devno.clone()
            } else {
                fs_devno
            },
            block_devno,
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    mounts.retain(|m| {
        seen.insert((
            m.target.clone(),
            m.source.clone(),
            m.fsroot.clone(),
            m.block_devno.clone(),
            m.fs_devno.clone(),
        ))
    });
    (mounts, true)
}

pub(crate) fn strip_btrfs_subvol_suffix(source: &str) -> String {
    // btrfs reports SOURCE as `/dev/mapper/name[/@subvol]`; strip the suffix so
    // the device path can be resolved. Only strip a final `[...]` group.
    if source.ends_with(']') {
        if let Some(bracket) = source.rfind('[') {
            if bracket > 0 {
                return source[..bracket].to_string();
            }
        }
    }
    source.to_string()
}

pub(crate) fn resolve_source_block_devno(
    graph: &BlockGraph,
    fs: &dyn FsProbe,
    source: &str,
) -> Option<String> {
    graph.devno_by_name(source).or_else(|| {
        let resolved = fs.resolve_link(source)?;
        graph.devno_by_name(&resolved).or_else(|| {
            let name = resolved.rsplit('/').next().unwrap_or(&resolved);
            graph.devno_by_name(name)
        })
    })
}

/// Direct mount-target lookup by source (fallback when graph resolution fails).
pub fn mount_targets_for_source(runner: &dyn CommandRunner, source: &str) -> Vec<String> {
    let out = runner.run("findmnt", &["-n", "-o", "TARGET", "--", source]);
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(unescape_findmnt)
        .collect()
}

fn opt(value: String) -> Option<String> {
    if value.is_empty() || value == "-" {
        None
    } else {
        Some(value)
    }
}

/// Unescape findmnt `-r` (raw) hex escapes like `\x20`.
pub fn unescape_findmnt(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            let h1 = (bytes[i + 2] as char).to_digit(16);
            let h2 = (bytes[i + 3] as char).to_digit(16);
            if let (Some(h1), Some(h2)) = (h1, h2) {
                out.push(((h1 * 16 + h2) & 0xff) as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_df_line(line: &str, columns: &[&str]) -> Option<DfUsage> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < columns.len() {
        return None;
    }
    let get = |name: &str| {
        columns
            .iter()
            .position(|column| *column == name)
            .and_then(|index| fields.get(index))
            .map(|value| value.to_string())
            .unwrap_or_default()
    };
    Some(DfUsage {
        size: get("size"),
        used: get("used"),
        avail: get("avail"),
        percent: get("pcent"),
        estimated: false,
    })
}

fn df_usage(runner: &dyn CommandRunner, target: &str) -> Option<DfUsage> {
    // `-P` cannot be combined with `--output` in GNU df; `--output` already
    // prints one line per filesystem.
    let args = vec!["-h", "--output=size,used,avail,pcent", "--", target];
    let columns = vec!["size", "used", "avail", "pcent"];
    let out = runner.run("df", &args);
    if !out.success {
        return None;
    }
    out.stdout
        .lines()
        .skip(1)
        .find(|line| !line.trim().is_empty())
        .and_then(|line| parse_df_line(line, &columns))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsUsage {
    pub device_size: u64,
    pub used: u64,
    pub free_est: u64,
    pub free_min: Option<u64>,
    pub free_statfs: Option<u64>,
}

pub fn btrfs_usage(runner: &dyn CommandRunner, target: &str) -> Option<BtrfsUsage> {
    // The Overall block is matched by its English labels; pin the locale.
    let out = runner.run_with_env(
        "btrfs",
        &["filesystem", "usage", "-b", "--", target],
        &[("LC_ALL", "C")],
    );
    if !out.success {
        return None;
    }
    parse_btrfs_usage(&out.stdout)
}

fn parse_btrfs_usage(text: &str) -> Option<BtrfsUsage> {
    let mut in_overall = false;
    let mut device_size: Option<u64> = None;
    let mut used: Option<u64> = None;
    let mut free_est: Option<u64> = None;
    let mut free_min: Option<u64> = None;
    let mut free_statfs: Option<u64> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "Overall:" {
            in_overall = true;
            continue;
        }
        if !in_overall {
            continue;
        }
        if !line.starts_with(char::is_whitespace) && !trimmed.is_empty() {
            break;
        }
        if let Some(value) = parse_btrfs_u64_field(trimmed, "Device size:") {
            device_size = Some(value);
        } else if let Some(value) = parse_btrfs_u64_field(trimmed, "Used:") {
            used = Some(value);
        } else if let Some(value) = parse_btrfs_u64_field(trimmed, "Free (estimated):") {
            free_est = Some(value);
            free_min = parse_btrfs_min(trimmed);
        } else if let Some(value) = parse_btrfs_u64_field(trimmed, "Free (statfs, df):") {
            free_statfs = Some(value);
        }
    }
    let device_size = device_size?;
    let free_est = free_est?;
    let avail = free_min.unwrap_or(free_est);
    let used = used.unwrap_or_else(|| device_size.saturating_sub(avail));
    Some(BtrfsUsage {
        device_size,
        used,
        free_est,
        free_min,
        free_statfs,
    })
}

fn parse_btrfs_u64_field(line: &str, label: &str) -> Option<u64> {
    let rest = line.strip_prefix(label)?;
    rest.split_whitespace().next()?.parse().ok()
}

fn parse_btrfs_min(line: &str) -> Option<u64> {
    let pos = line.find("(min:")?;
    let rest = &line[pos + "(min:".len()..];
    let num = rest
        .trim()
        .trim_end_matches(')')
        .split_whitespace()
        .next()?;
    num.parse().ok()
}

fn df_usage_from_btrfs(b: BtrfsUsage) -> DfUsage {
    let avail = b.free_min.unwrap_or(b.free_est);
    let used = b.device_size.saturating_sub(avail);
    let percent = if b.device_size == 0 {
        0
    } else {
        ((used as f64 * 100.0) / b.device_size as f64)
            .round()
            .clamp(0.0, 100.0) as u8
    };
    DfUsage {
        size: human_bytes(b.device_size),
        used: human_bytes(used),
        avail: human_bytes(avail),
        percent: format!("{percent}%"),
        estimated: false,
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "K", "M", "G", "T", "P", "E"];
    if bytes < 1024 {
        return format!("{bytes}B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 10.0 {
        format!("{:.0}{}", value, UNITS[unit])
    } else {
        format!("{:.1}{}", value, UNITS[unit])
    }
}

/// One parsed `/etc/fstab` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FstabEntry {
    pub spec: String,
    pub target: String,
    pub fstype: String,
    pub options: String,
}

/// Parse fstab text (comments and malformed rows skipped).
pub fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut fields = line.split_whitespace();
            Some(FstabEntry {
                spec: unescape_fstab(fields.next()?),
                target: unescape_fstab(fields.next()?),
                fstype: unescape_fstab(fields.next().unwrap_or("auto")),
                options: unescape_fstab(fields.next().unwrap_or("defaults")),
            })
        })
        .collect()
}

fn unescape_fstab(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        let mut octal_len = 0usize;
        let mut decoded = 0u32;
        while octal_len < 3 && index + 1 + octal_len < bytes.len() {
            let byte = bytes[index + 1 + octal_len];
            if !(b'0'..=b'7').contains(&byte) {
                break;
            }
            decoded = decoded * 8 + u32::from(byte - b'0');
            octal_len += 1;
        }
        if octal_len == 3 && decoded <= u8::MAX as u32 {
            out.push(decoded as u8);
            index += 1 + octal_len;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn read_fstab(path: &str) -> Vec<FstabEntry> {
    std::fs::read_to_string(path)
        .map(|text| parse_fstab(&text))
        .unwrap_or_default()
}

/// fstab rows that refer to a volume: by device path, UUID or mapper name.
pub fn related_fstab<'a>(
    entries: &'a [FstabEntry],
    device: Option<&str>,
    uuid: Option<&str>,
    mapper: Option<&str>,
) -> Vec<&'a FstabEntry> {
    entries
        .iter()
        .filter(|entry| {
            let spec = entry.spec.as_str();
            device.is_some_and(|device| spec == device)
                || uuid.is_some_and(|uuid| {
                    spec == format!("UUID={uuid}") || spec == format!("/dev/disk/by-uuid/{uuid}")
                })
                || mapper
                    .is_some_and(|mapper| spec == format!("/dev/mapper/{mapper}") || spec == mapper)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    fn graph_runner(lsblk: &str, findmnt: &str) -> MockRunner {
        let runner = MockRunner::new();
        let lsblk = lsblk.to_string();
        let findmnt = findmnt.to_string();
        runner.on("lsblk", move |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(lsblk.clone())
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", move |_, _| CommandOutput::ok(findmnt.clone()));
        runner
    }

    #[test]
    fn luks_lvm_mounts_are_discovered() {
        // Real lsblk naming: NAME is the mapper name, KNAME the kernel name,
        // and PKNAME the parent kernel name.
        let runner = graph_runner(
            "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:0\"\n\
NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"vg0-root\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n\
NAME=\"vg0-home\" KNAME=\"dm-2\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:2\"\n",
            "TARGET=\"/\" SOURCE=\"/dev/mapper/vg0-root\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"abc\" LABEL=\"\" MAJ:MIN=\"253:1\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/vg0-home\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"def\" LABEL=\"\" MAJ:MIN=\"253:2\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs.insert(
            "/dev/mapper".into(),
            vec!["cryptroot".into(), "vg0-root".into(), "vg0-home".into()],
        );
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        fs.links
            .insert("/dev/mapper/vg0-root".into(), "/dev/dm-1".into());
        fs.links
            .insert("/dev/mapper/vg0-home".into(), "/dev/dm-2".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 2);
        assert!(mounts.iter().any(|m| m.target == "/"));
        assert!(mounts.iter().any(|m| m.target == "/home"));
    }

    #[test]
    fn sibling_lv_not_attributed() {
        let runner = graph_runner(
            "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n\
NAME=\"dm-9\" TYPE=\"crypt\" PKNAME=\"sdb1\" SIZE=\"50G\" MAJ:MIN=\"253:9\"\n\
NAME=\"dm-3\" TYPE=\"lvm\" PKNAME=\"dm-9\" SIZE=\"50G\" MAJ:MIN=\"253:3\"\n",
            "TARGET=\"/\" SOURCE=\"/dev/mapper/vg0-root\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"a\" LABEL=\"\" MAJ:MIN=\"253:1\"\n\
TARGET=\"/other\" SOURCE=\"/dev/mapper/vg0-other\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"b\" LABEL=\"\" MAJ:MIN=\"253:3\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs.insert(
            "/dev/mapper".into(),
            vec![
                "cryptroot".into(),
                "vg0-root".into(),
                "other".into(),
                "vg0-other".into(),
            ],
        );
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        fs.links
            .insert("/dev/mapper/vg0-root".into(), "/dev/dm-1".into());
        fs.links
            .insert("/dev/mapper/other".into(), "/dev/dm-9".into());
        fs.links
            .insert("/dev/mapper/vg0-other".into(), "/dev/dm-3".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/");
    }

    #[test]
    fn btrfs_subvolumes_share_capacity_key_and_one_df() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@root\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@home\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n100G 40G 60G 40%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(mounts.len(), 2);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(mounts[0].capacity_key, mounts[1].capacity_key);
        let df = mounts[0].df.as_ref().unwrap();
        assert_eq!(df.used, "40G");
        assert!(df.estimated);
        assert_eq!(mounts[0].fsroot.as_deref(), Some("/@root"));
        assert_eq!(mounts[0].uuid.as_deref(), Some("u1"));
    }

    #[test]
    fn btrfs_subvol_anon_devno_is_discovered_via_source() {
        let runner = graph_runner(
            "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
            // Real-world btrfs: anon MAJ:MIN 0:xx and source has [subvol] suffix.
            "TARGET=\"/\" SOURCE=\"/dev/mapper/cryptroot[/@root]\" FSTYPE=\"btrfs\" OPTIONS=\"rw,subvol=/@root\" FSROOT=\"/@root\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/cryptroot[/@home]\" FSTYPE=\"btrfs\" OPTIONS=\"rw,subvol=/@home\" FSROOT=\"/@home\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 2);
        assert!(mounts
            .iter()
            .any(|m| m.target == "/" && m.fsroot.as_deref() == Some("/@root")));
        assert!(mounts
            .iter()
            .any(|m| m.target == "/home" && m.fsroot.as_deref() == Some("/@home")));
        assert_eq!(mounts[0].capacity_key, mounts[1].capacity_key);
        assert_eq!(mounts[0].capacity_key.as_deref(), Some("fs:0:33"));
    }

    #[test]
    fn btrfs_subvol_anon_devno_with_empty_uuid_label_uses_last_field() {
        let runner = graph_runner(
            "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
            // UUID and LABEL are empty; the devno must still be read from the last field.
            "TARGET=\"/\" SOURCE=\"/dev/mapper/cryptroot[/@root]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@root\" UUID=\"\" LABEL=\"\" MAJ:MIN=\"0:44\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/cryptroot[/@home]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@home\" UUID=\"\" LABEL=\"\" MAJ:MIN=\"0:44\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].capacity_key, mounts[1].capacity_key);
    }

    #[test]
    fn same_filesystem_on_different_block_devnos_shares_capacity() {
        // One btrfs filesystem exposed through two block devices: same fs
        // devno, different block devnos => one capacity group and one df.
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"dm-1\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:1\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/mnt/a\" SOURCE=\"/dev/mapper/a\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:55\"\n\
TARGET=\"/mnt/b\" SOURCE=\"/dev/mapper/b\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:55\"\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n10G 1G 9G 10%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["a".into(), "b".into()]);
        fs.links.insert("/dev/mapper/a".into(), "/dev/dm-0".into());
        fs.links.insert("/dev/mapper/b".into(), "/dev/dm-1".into());
        let inv = MountInventory::scan(&runner, &fs);
        let r0 = inv.graph.devno_by_name("a").unwrap();
        let r1 = inv.graph.devno_by_name("b").unwrap();
        let mounts = inv.under(&runner, &[r0, r1], DfRequest::Human);
        assert_eq!(mounts.len(), 2);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(mounts[0].capacity_key, mounts[1].capacity_key);
    }

    #[test]
    fn mount_targets_for_source_fallback_unescapes() {
        let runner = MockRunner::new();
        runner.on("findmnt", |args, _| {
            assert_eq!(args, ["-n", "-o", "TARGET", "--", "/dev/mapper/x"]);
            CommandOutput::ok("/mnt/my\\x20disk\n/mnt/other\n")
        });
        let targets = mount_targets_for_source(&runner, "/dev/mapper/x");
        assert_eq!(targets, vec!["/mnt/my disk", "/mnt/other"]);
    }

    #[test]
    fn three_btrfs_subvolumes_one_df_fallback_when_btrfs_missing() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/\" SOURCE=\"/dev/mapper/cryptroot[/@root]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@root\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/cryptroot[/@home]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@home\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n\
TARGET=\"/var/log\" SOURCE=\"/dev/mapper/cryptroot[/@log]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@log\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |args, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // GNU df rejects `-P` together with `--output`.
            assert!(!args.iter().any(|a| a == "-P"), "{args:?}");
            assert!(args.iter().any(|a| a == "-h"), "{args:?}");
            assert!(!args.iter().any(|a| a == "-B1"), "{args:?}");
            assert!(args.iter().any(|a| a == "--output=size,used,avail,pcent"));
            CommandOutput::ok("Size Used Avail Use%\n100 40 60 40%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(mounts.len(), 3);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(mounts
            .iter()
            .all(|m| m.capacity_key == mounts[0].capacity_key));
        assert!(mounts.iter().all(|m| m.df.as_ref().unwrap().used == "40"));
        assert!(mounts.iter().all(|m| m.df.as_ref().unwrap().estimated));
    }

    #[test]
    fn btrfs_usage_success_single_profile() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/data\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"d\" MAJ:MIN=\"0:33\"\n",
            )
        });
        let btrfs_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let btrfs_calls2 = btrfs_calls.clone();
        runner.on("btrfs", move |args, _| {
            btrfs_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                args,
                &["filesystem", "usage", "-b", "--", "/data"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            );
            CommandOutput::ok(
                "Overall:\n\
    \tDevice size:\t\t\t10737418240\n\
    \tDevice allocated:\t\t 2684354560\n\
    \tDevice unallocated:\t\t 8053063680\n\
    \tDevice missing:\t\t\t         0\n\
    \tUsed:\t\t\t\t 2147483648\n\
    \tFree (estimated):\t\t 8589934592\t(min: 4563402752)\n\
    \tFree (statfs, df):\t\t 8589934592\n\
    \tData ratio:\t\t\t      1.00\n\
    \tMetadata ratio:\t\t      2.00\n\
    \tGlobal reserve:\t\t   16777216\t(used: 0)\n\
    \tMultiple profiles:\t\t        no\n\
\n\
Data,single: Size:2147483648, Used:2147483648\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n1G 1G 0G 100%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
        fs.links
            .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("data").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(btrfs_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let df = mounts[0].df.as_ref().unwrap();
        assert_eq!(df.size, "10G");
        assert_eq!(df.avail, "4.2G");
        assert_eq!(df.used, "5.8G");
        assert_eq!(df.percent, "58%");
        assert!(!df.estimated);
    }

    #[test]
    fn btrfs_usage_success_raid1_min_free() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1T\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/mnt\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"\" MAJ:MIN=\"0:33\"\n",
            )
        });
        runner.on("btrfs", |_, _| {
            CommandOutput::ok(
                "Overall:\n\
    \tDevice size:\t\t\t2199023255552\n\
    \tDevice allocated:\t\t 2097152000000\n\
    \tDevice unallocated:\t\t  101871255552\n\
    \tDevice missing:\t\t\t         0\n\
    \tUsed:\t\t\t\t 1932735283200\n\
    \tFree (estimated):\t\t  266287972352\t(min: 215352344576)\n\
    \tFree (statfs, df):\t\t  266287972352\n\
    \tData ratio:\t\t\t      2.00\n\
    \tMetadata ratio:\t\t      2.00\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("")
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
        fs.links
            .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("data").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let df = mounts[0].df.as_ref().unwrap();
        assert!(!df.estimated);
        assert_eq!(df.size, "2.0T");
        // avail uses min: 215352344576
        assert_eq!(df.avail, "201G");
        assert_eq!(df.percent, "90%");
    }

    #[test]
    fn btrfs_missing_falls_back_to_df_estimated() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/data\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"\" MAJ:MIN=\"0:33\"\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n100G 92G 8G 92%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
        fs.links
            .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("data").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let df = mounts[0].df.as_ref().unwrap();
        assert!(df.estimated);
        assert_eq!(df.percent, "92%");
        assert_eq!(df.used, "92G");
    }

    #[test]
    fn btrfs_garbage_output_falls_back_to_df() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/data\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"\" MAJ:MIN=\"0:33\"\n",
            )
        });
        runner.on("btrfs", |_, _| CommandOutput::ok("nonsense\n"));
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n100G 50G 50G 50%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
        fs.links
            .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("data").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(mounts[0].df.as_ref().unwrap().estimated);
    }

    #[test]
    fn btrfs_command_failure_falls_back_to_df() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/data\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"\" MAJ:MIN=\"0:33\"\n",
            )
        });
        runner.on("btrfs", |_, _| {
            CommandOutput::fail(1, "error: not a btrfs filesystem")
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n100G 50G 50G 50%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
        fs.links
            .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("data").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(mounts[0].df.as_ref().unwrap().estimated);
    }

    #[test]
    fn non_btrfs_uses_df_only() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/data\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"\" MAJ:MIN=\"253:0\"\n",
            )
        });
        let btrfs_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let btrfs_calls2 = btrfs_calls.clone();
        runner.on("btrfs", move |_, _| {
            btrfs_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("should not be called")
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n100G 40G 60G 40%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
        fs.links
            .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("data").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(btrfs_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let df = mounts[0].df.as_ref().unwrap();
        assert!(!df.estimated);
        assert_eq!(df.percent, "40%");
    }

    #[test]
    fn btrfs_three_subvolumes_one_btrfs_call() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/\" SOURCE=\"/dev/mapper/cryptroot[/@root]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@root\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/cryptroot[/@home]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@home\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n\
TARGET=\"/var/log\" SOURCE=\"/dev/mapper/cryptroot[/@log]\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@log\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"0:33\"\n",
            )
        });
        let btrfs_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let btrfs_calls2 = btrfs_calls.clone();
        runner.on("btrfs", move |_, _| {
            btrfs_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok(
                "Overall:\n\
    \tDevice size:\t\t\t107374182400\n\
    \tUsed:\t\t\t\t 42949672960\n\
    \tFree (estimated):\t\t 64424509440\t(min: 64424509440)\n\
    \tFree (statfs, df):\t\t 64424509440\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |_, _| {
            df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            CommandOutput::ok("Size Used Avail Use%\n1 1 1 1%\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(btrfs_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(mounts.iter().all(|m| !m.df.as_ref().unwrap().estimated));
        assert!(mounts
            .iter()
            .all(|m| m.df.as_ref().unwrap().percent == "40%"));
    }

    #[test]
    fn btrfs_overall_block_parses_min_and_statfs() {
        let parsed = parse_btrfs_usage(
            "Overall:\n\
    \tDevice size:\t\t 10737418240\n\
    \tUsed:\t\t\t  2147483648\n\
    \tFree (estimated):\t  8589934592\t(min: 4563402752)\n\
    \tFree (statfs, df):\t  8589934592\n\
\n\
Data,single: Size:2147483648, Used:2147483648\n",
        )
        .unwrap();
        assert_eq!(parsed.device_size, 10737418240);
        assert_eq!(parsed.used, 2147483648);
        assert_eq!(parsed.free_est, 8589934592);
        assert_eq!(parsed.free_min, Some(4563402752));
        assert_eq!(parsed.free_statfs, Some(8589934592));
    }

    #[test]
    fn btrfs_without_min_uses_estimated_free() {
        let parsed = parse_btrfs_usage(
            "Overall:\n\
    \tDevice size:\t\t 1000\n\
    \tFree (estimated):\t 400\n",
        )
        .unwrap();
        assert_eq!(parsed.free_min, None);
        assert_eq!(parsed.free_statfs, None);
        let usage = df_usage_from_btrfs(parsed);
        assert_eq!(usage.avail, "400B");
        assert_eq!(usage.used, "600B");
        assert_eq!(usage.percent, "60%");
        assert!(!usage.estimated);
    }

    #[test]
    fn two_partitions_different_capacity_keys() {
        let runner = graph_runner(
            "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n\
NAME=\"dm-2\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:2\"\n",
            "TARGET=\"/a\" SOURCE=\"/dev/mapper/vg-a\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:1\"\n\
TARGET=\"/b\" SOURCE=\"/dev/mapper/vg-b\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u2\" LABEL=\"l2\" MAJ:MIN=\"253:2\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs.insert(
            "/dev/mapper".into(),
            vec!["cryptroot".into(), "vg-a".into(), "vg-b".into()],
        );
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        fs.links
            .insert("/dev/mapper/vg-a".into(), "/dev/dm-1".into());
        fs.links
            .insert("/dev/mapper/vg-b".into(), "/dev/dm-2".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 2);
        assert_ne!(mounts[0].capacity_key, mounts[1].capacity_key);
    }

    #[test]
    fn unescapes_findmnt_hex() {
        assert_eq!(unescape_findmnt("/mnt/my\\x20disk"), "/mnt/my disk");
    }

    #[test]
    fn scan_level_unescapes_target_in_mount_point() {
        let runner = graph_runner(
            "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"1G\" MAJ:MIN=\"8:2\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            "TARGET=\"/mnt/my\\x20disk\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/my disk");
    }

    #[test]
    fn bind_mount_is_discovered_and_shares_capacity_key() {
        let runner = graph_runner(
            "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            "TARGET=\"/mnt/a\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n\
TARGET=\"/mnt/b\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/bind\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].capacity_key, mounts[1].capacity_key);
        assert!(mounts.iter().any(|m| m.fsroot.as_deref() == Some("/bind")));
    }

    #[test]
    fn pseudo_filesystems_are_filtered() {
        let runner = graph_runner(
            "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            "TARGET=\"/proc\" SOURCE=\"proc\" FSTYPE=\"proc\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"\" LABEL=\"\" MAJ:MIN=\"0:5\"\n\
TARGET=\"/sys\" SOURCE=\"sysfs\" FSTYPE=\"sysfs\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"\" LABEL=\"\" MAJ:MIN=\"0:6\"\n\
TARGET=\"/mnt/data\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/data");
    }

    #[test]
    fn empty_label_does_not_shift_to_maj_min() {
        // Regression: with whitespace-split raw output, a missing LABEL shifted
        // columns so MAJ:MIN was read as the label (rendered as "[253:1]").
        let runner = graph_runner(
            "NAME=\"dm-0\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            "TARGET=\"/mnt/data\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"abc-123\" LABEL=\"\" MAJ:MIN=\"253:0\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/data");
        assert_eq!(mounts[0].label, None);
        assert_eq!(mounts[0].fstype.as_deref(), Some("ext4"));
    }

    #[test]
    fn inventory_scan_issues_one_findmnt_and_one_graph_lsblk_call() {
        let runner = graph_runner(
            "NAME=\"dm-0\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            "TARGET=\"/mnt\" SOURCE=\"/dev/mapper/x\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"l\" MAJ:MIN=\"253:0\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs.insert("/dev/mapper".into(), vec!["x".into()]);
        fs.links.insert("/dev/mapper/x".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("x").unwrap();
        let _ = inv.under(&runner, &[root], DfRequest::None);

        let findmnt_calls = runner.calls_for("findmnt").len();
        let lsblk_graph_calls = runner
            .calls_for("lsblk")
            .into_iter()
            .filter(|c| c.args.iter().any(|a| a.contains("MAJ:MIN")))
            .count();
        assert_eq!(
            findmnt_calls, 1,
            "one inventory scan should issue one findmnt call"
        );
        assert_eq!(
            lsblk_graph_calls, 1,
            "one inventory scan should issue one lsblk graph call"
        );
    }

    #[test]
    fn missing_tools_do_not_panic() {
        let runner = MockRunner::new();
        // no handlers registered => not_found responses
        let fs = FakeFs::new();
        let inv = MountInventory::scan(&runner, &fs);
        let mounts = inv.under(&runner, &["253:0".to_string()], DfRequest::Human);
        assert!(mounts.is_empty());
    }

    #[test]
    fn loop_backed_file_container_mount_found_via_mapper_root() {
        let runner = graph_runner(
            "NAME=\"loop0\" TYPE=\"loop\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"7:0\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"loop0\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n\
NAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"512M\" MAJ:MIN=\"253:1\"\n",
            "TARGET=\"/mnt/data\" SOURCE=\"/dev/mapper/vg0-data\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:1\"\n",
        );
        let mut fs = FakeFs::new();
        fs.dirs.insert(
            "/dev/mapper".into(),
            vec!["cryptfile".into(), "vg0-data".into()],
        );
        fs.links
            .insert("/dev/mapper/cryptfile".into(), "/dev/dm-0".into());
        fs.links
            .insert("/dev/mapper/vg0-data".into(), "/dev/dm-1".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptfile").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/data");
        assert_eq!(
            mounts[0].stack.first().map(String::as_str),
            Some("cryptfile")
        );
        assert_eq!(mounts[0].stack.last().map(String::as_str), Some("vg0-data"));
    }

    #[test]
    fn df_fallback_uses_second_target_when_first_fails() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/mnt/a\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@a\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n\
TARGET=\"/mnt/b\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"btrfs\" OPTIONS=\"rw\" FSROOT=\"/@b\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n",
            )
        });
        let df_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let df_calls2 = df_calls.clone();
        runner.on("df", move |args, _| {
            let n = df_calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let target = args.last().map(String::as_str).unwrap_or("");
            if target == "/mnt/a" {
                CommandOutput::fail(1, "busy")
            } else {
                // second target succeeds
                let _ = n;
                CommandOutput::ok("Size Used Avail Use%\n10G 1G 9G 10%\n")
            }
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("cryptroot").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::Human);
        assert_eq!(mounts.len(), 2);
        // one group => df attempted for first (fails) then second (succeeds) = 2 calls total
        assert_eq!(df_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(mounts.iter().all(|m| m.df.as_ref().unwrap().used == "1G"));
    }

    #[test]
    fn missing_devno_resolves_via_source_symlink() {
        let runner = graph_runner(
            "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            // MAJ:MIN column is missing ("-") so source symlink resolution is used.
            "TARGET=\"/mnt/data\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"\"\n",
        );
        let mut fs = FakeFs::new();
        // Graph knows dm-0 but we deliberately do NOT register the mapper name,
        // so graph.devno_by_name("/dev/mapper/cryptroot") fails and the code must
        // fall back to resolve_link -> /dev/dm-0 -> devno.
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("dm-0").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/data");
        assert_eq!(mounts[0].source, "/dev/mapper/cryptroot");
    }

    #[test]
    fn lsblk_s_fallback_connects_nested_chain_realistic_output() {
        // Realistic -P output from `lsblk -s -n -P -o NAME,PKNAME`: includes the
        // queried device and its ancestors, one immediate-parent edge per row.
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:0\"\n\
NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\"\n\
NAME=\"sdb\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:16\"\n\
NAME=\"sdb2\" TYPE=\"part\" PKNAME=\"sdb\" SIZE=\"50G\" MAJ:MIN=\"8:18\"\n\
NAME=\"md0\" TYPE=\"raid1\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"9:0\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"md0\" SIZE=\"50G\" MAJ:MIN=\"253:0\"\n",
                )
            } else if args.iter().any(|a| a == "-s") {
                // Real inverse output: NAME is a dependency (slave), PKNAME is
                // its tree parent/holder.
                CommandOutput::ok(
                    "NAME=\"dm-0\" PKNAME=\"\"\n\
NAME=\"md0\" PKNAME=\"dm-0\"\n\
NAME=\"sda2\" PKNAME=\"md0\"\n\
NAME=\"sdb2\" PKNAME=\"md0\"\n\
NAME=\"sda\" PKNAME=\"sda2\"\n\
NAME=\"sdb\" PKNAME=\"sdb2\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok("TARGET=\"/mnt/raid\" SOURCE=\"/dev/mapper/raidcrypt\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["raidcrypt".into()]);
        fs.links
            .insert("/dev/mapper/raidcrypt".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);

        // Root at md0: stack must show the real intermediate device (md0 -> crypt mapper).
        let root = inv.graph.devno_by_name("md0").unwrap();
        let mounts = inv.under(&runner, std::slice::from_ref(&root), DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/raid");
        assert_eq!(mounts[0].stack, vec!["md0", "raidcrypt"]);

        // Ancestry connects through md0 to both legs (not flattened).
        let leaf = inv.graph.devno_by_name("dm-0").unwrap();
        let ancestors = inv.graph.ancestors_inclusive(&leaf);
        assert!(ancestors.contains(&root));
        assert!(ancestors.contains(&inv.graph.devno_by_name("sda2").unwrap()));
        assert!(ancestors.contains(&inv.graph.devno_by_name("sdb2").unwrap()));
        // Inverse -s parsing must not add false descendants.
        let descendants = inv.graph.descendants_inclusive(&leaf);
        assert!(!descendants.contains(&inv.graph.devno_by_name("sda2").unwrap()));
        assert!(!descendants.contains(&inv.graph.devno_by_name("sdb2").unwrap()));

        // No flattened shortcut: stack from sda2 must go through md0.
        let sda2 = inv.graph.devno_by_name("sda2").unwrap();
        let mounts_sda2 = inv.under(&runner, &[sda2], DfRequest::None);
        assert_eq!(mounts_sda2.len(), 1);
        assert_eq!(mounts_sda2[0].stack, vec!["sda2", "md0", "raidcrypt"]);
    }

    #[test]
    fn lsblk_s_fallback_connects_multi_parent_md_device() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                // md0 has no PKNAME
                CommandOutput::ok(
                    "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\"\n\
NAME=\"sdb2\" TYPE=\"part\" PKNAME=\"sdb\" SIZE=\"50G\" MAJ:MIN=\"8:18\"\n\
NAME=\"md0\" TYPE=\"raid1\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"9:0\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"md0\" SIZE=\"50G\" MAJ:MIN=\"253:0\"\n",
                )
            } else if args.iter().any(|a| a == "-s") {
                let dev = args.last().map(String::as_str).unwrap_or("");
                if dev == "/dev/md0" {
                    // Real inverse output for the raid array: its component
                    // partitions are slaves whose holder is md0.
                    CommandOutput::ok(
                        "NAME=\"md0\" PKNAME=\"dm-0\"\n\
NAME=\"sda2\" PKNAME=\"md0\"\n\
NAME=\"sdb2\" PKNAME=\"md0\"\n\
NAME=\"sda\" PKNAME=\"sda2\"\n\
NAME=\"sdb\" PKNAME=\"sdb2\"\n",
                    )
                } else if dev == "/dev/dm-0" {
                    CommandOutput::ok(
                        "NAME=\"dm-0\" PKNAME=\"\"\n\
NAME=\"md0\" PKNAME=\"dm-0\"\n\
NAME=\"sda2\" PKNAME=\"md0\"\n\
NAME=\"sdb2\" PKNAME=\"md0\"\n\
NAME=\"sda\" PKNAME=\"sda2\"\n\
NAME=\"sdb\" PKNAME=\"sdb2\"\n",
                    )
                } else {
                    CommandOutput::ok("")
                }
            } else {
                CommandOutput::ok("")
            }
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok("TARGET=\"/mnt/raid\" SOURCE=\"/dev/mapper/raidcrypt\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u1\" LABEL=\"l1\" MAJ:MIN=\"253:0\"\n")
        });
        let mut fs = FakeFs::new();
        fs.dirs
            .insert("/dev/mapper".into(), vec!["raidcrypt".into()]);
        fs.links
            .insert("/dev/mapper/raidcrypt".into(), "/dev/dm-0".into());
        let inv = MountInventory::scan(&runner, &fs);
        let root = inv.graph.devno_by_name("md0").unwrap();
        let mounts = inv.under(&runner, &[root], DfRequest::None);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target, "/mnt/raid");
        // also discoverable via the mapper root
        let mapper_root = inv.graph.devno_by_name("raidcrypt").unwrap();
        let mounts2 = inv.under(&runner, &[mapper_root], DfRequest::None);
        assert_eq!(mounts2.len(), 1);
    }
}
