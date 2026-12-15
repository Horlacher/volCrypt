//! `findmnt`, `df`, and `/etc/fstab` helpers.

use std::collections::BTreeMap;

use crate::backend::lsblk::BlockGraph;
use crate::backend::{CommandRunner, FsProbe};
use crate::model::{DfUsage, MountPoint};

/// Whether `MountInventory::under` should run `df`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DfRequest {
    None,
    Human,
    Bytes,
}

/// One raw mount record from `findmnt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMount {
    pub target: String,
    pub source: String,
    pub fstype: Option<String>,
    pub options: Option<String>,
    pub fsroot: Option<String>,
    pub uuid: Option<String>,
    pub label: Option<String>,
    pub devno: String,
}

/// Block graph + all block-backed mounts, built once per gather pass.
#[derive(Debug, Clone)]
pub struct MountInventory {
    pub graph: BlockGraph,
    pub mounts: Vec<RawMount>,
}

impl MountInventory {
    /// Scan the block graph and all block-backed mounts.
    pub fn scan(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> Self {
        let graph = BlockGraph::scan(runner, fs);
        let mounts = scan_mounts(runner, &graph);
        Self { graph, mounts }
    }

    /// Mounts whose source is `roots` or a descendant of a root.
    /// `roots` are graph devnos. `df` is run once per capacity key.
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
            if !root_set.contains(&mount.devno) {
                continue;
            }
            // Pick the root that actually contains this mount.
            let root = roots
                .iter()
                .find(|r| self.graph.descendants_inclusive(r).contains(&mount.devno))
                .cloned()
                .unwrap_or_else(|| roots[0].clone());
            selected.push((mount.clone(), root));
        }
        // Group by capacity key for df.
        let mut df_by_key: BTreeMap<String, Option<DfUsage>> = BTreeMap::new();
        if df != DfRequest::None {
            let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (mount, _) in &selected {
                let key = capacity_key(&mount.devno);
                groups.entry(key).or_default().push(mount.target.clone());
            }
            for (key, targets) in groups {
                let mut usage = None;
                for target in targets {
                    usage = df_usage(runner, &target, df == DfRequest::Human);
                    if usage.is_some() {
                        break;
                    }
                }
                df_by_key.insert(key, usage);
            }
        }

        let mut out = Vec::new();
        for (mount, root) in selected {
            let key = capacity_key(&mount.devno);
            let df_value = if df == DfRequest::None {
                None
            } else {
                df_by_key.get(&key).cloned().unwrap_or(None)
            };
            let stack = self.graph.stack_display_names(&root, &mount.devno);
            out.push(MountPoint {
                target: mount.target,
                source: mount.source,
                fstype: mount.fstype,
                options: mount.options,
                label: mount.label,
                df: df_value,
                capacity_key: Some(key),
                fsroot: mount.fsroot,
                stack,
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
    if let Some(d) = graph.devno_by_name(mapping) {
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

fn scan_mounts(runner: &dyn CommandRunner, graph: &BlockGraph) -> Vec<RawMount> {
    let out = runner.run(
        "findmnt",
        &[
            "-rn",
            "-o",
            "TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT,UUID,LABEL,MAJ:MIN",
        ],
    );
    if !out.success {
        return Vec::new();
    }
    let mut mounts = Vec::new();
    for line in out.stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            // Be tolerant: try to parse what we can.
            // findmnt columns are fixed-order; missing trailing fields are rare.
        }
        // With -r (raw) and fixed columns, split_whitespace is safe because
        // spaces are escaped as \x20.
        let get = |i: usize| -> String {
            fields
                .get(i)
                .map(|v| unescape_findmnt(v))
                .unwrap_or_default()
        };
        let target = get(0);
        let source = get(1);
        if target.is_empty() {
            continue;
        }
        let fstype = opt(get(2));
        let options = opt(get(3));
        let fsroot = opt(get(4));
        let uuid = opt(get(5));
        let label = opt(get(6));
        let devno_raw = get(7);
        let devno = if !devno_raw.is_empty() {
            devno_raw
        } else {
            // Fallback: resolve source to a devno via graph.
            match graph.devno_by_name(&source) {
                Some(d) => d,
                None => {
                    // Not a block device we know.
                    continue;
                }
            }
        };
        if graph.node_by_devno(&devno).is_none() && graph.devno_by_name(&source).is_none() {
            // Keep only mounts matching known block nodes (filters pseudo fs).
            // If devno was given but not in graph, try source fallback.
            if devno.is_empty() {
                continue;
            }
            // devno may be present but node missing from graph (rare); keep only if source resolves.
            if graph.node_by_devno(&devno).is_none() {
                continue;
            }
        }
        // Filter pseudo/non-block mounts: require the devno to exist in graph.
        if graph.node_by_devno(&devno).is_none() {
            continue;
        }
        mounts.push(RawMount {
            target,
            source,
            fstype,
            options,
            fsroot,
            uuid,
            label,
            devno,
        });
    }
    mounts
}

fn opt(value: String) -> Option<String> {
    if value.is_empty() {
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
    })
}

fn df_usage(runner: &dyn CommandRunner, target: &str, human: bool) -> Option<DfUsage> {
    let size_flag = if human { "-h" } else { "-B1" };
    let args = vec![size_flag, "--output=size,used,avail,pcent", "--", target];
    let columns = vec!["size", "used", "avail", "pcent"];
    let out = runner.run("df", &args);
    if !out.success {
        return None;
    }
    out.stdout
        .lines()
        .skip(1)
        .last()
        .and_then(|line| parse_df_line(line, &columns))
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

/// Legacy per-source mount-target lookup (kept temporarily for migration).
pub fn mount_targets(runner: &dyn CommandRunner, source: &str) -> Vec<String> {
    let out = runner.run("findmnt", &["-rn", "-o", "TARGET", "--", source]);
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn findmnt_field_compat(runner: &dyn CommandRunner, target: &str, field: &str) -> Option<String> {
    let out = runner.run("findmnt", &["-rn", "-o", field, "--", target]);
    if !out.success { return None; }
    let value = out.stdout.trim();
    if value.is_empty() { None } else { Some(value.to_string()) }
}

fn blkid_label_compat(runner: &dyn CommandRunner, source: &str) -> Option<String> {
    let out = runner.run("blkid", &["-o", "value", "-s", "LABEL", "--", source]);
    if !out.success { return None; }
    let value = out.stdout.trim();
    if value.is_empty() { None } else { Some(value.to_string()) }
}

/// Legacy per-source mount listing (kept temporarily for migration).
pub fn mounts_for(runner: &dyn CommandRunner, source: &str, human: bool) -> Vec<MountPoint> {
    let targets = mount_targets(runner, source);
    let btrfs = targets
        .first()
        .and_then(|target| findmnt_field_compat(runner, target, "FSTYPE"))
        .as_deref()
        == Some("btrfs");
    let shared_df = if btrfs {
        targets.first().and_then(|target| df_usage(runner, target, human))
    } else {
        None
    };
    let mut mounts = Vec::new();
    for target in targets {
        let src = findmnt_field_compat(runner, &target, "SOURCE").unwrap_or_default();
        let df = if btrfs { shared_df.clone() } else { df_usage(runner, &target, human) };
        mounts.push(MountPoint {
            target: target.clone(),
            source: src.clone(),
            fstype: findmnt_field_compat(runner, &target, "FSTYPE"),
            options: findmnt_field_compat(runner, &target, "OPTIONS"),
            label: blkid_label_compat(runner, &src),
            df,
            capacity_key: None,
            fsroot: None,
            stack: Vec::new(),
        });
    }
    mounts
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
        let runner = graph_runner(
            "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n\
NAME=\"dm-2\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:2\"\n",
            "/ /dev/mapper/vg0-root ext4 rw / abc 253:1\n\
/home /dev/mapper/vg0-home ext4 rw / def 253:2\n",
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
            "/ /dev/mapper/vg0-root ext4 rw / a 253:1\n\
/other /dev/mapper/vg0-other ext4 rw / b 253:3\n",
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
                "/ /dev/mapper/cryptroot btrfs rw /@root u1 l1 253:0\n\
/home /dev/mapper/cryptroot btrfs rw /@home u1 l1 253:0\n",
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
        assert_eq!(mounts[0].df.as_ref().unwrap().used, "40G");
        assert_eq!(mounts[0].fsroot.as_deref(), Some("/@root"));
    }

    #[test]
    fn unescapes_findmnt_hex() {
        assert_eq!(unescape_findmnt("/mnt/my\\x20disk"), "/mnt/my disk");
    }
}
