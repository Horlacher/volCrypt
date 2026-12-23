//! `lsblk` helpers: partition scan, backing-device attributes, filesystem
//! identity.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::backend::{CommandRunner, FsProbe};
use crate::model::{FsInfo, LsblkInfo, StackKind, StackNode};

/// Parse a `KEY="VALUE"` field from `lsblk -P` output.
pub(crate) fn lsblk_pair_value(line: &str, key: &str) -> String {
    let needle = format!("{key}=\"");
    // Fields are space-separated. Require the key to start a field so that
    // e.g. `KNAME` cannot match inside `PKNAME`.
    let start = if line.starts_with(&needle) {
        Some(0)
    } else {
        line.find(&format!(" {needle}")).map(|index| index + 1)
    };
    let Some(start) = start else {
        return String::new();
    };
    let value = &line[start + needle.len()..];
    let Some(end) = value.find('"') else {
        return String::new();
    };
    value[..end].to_string()
}

/// List partition block devices (`/dev/...`), mirroring `list_partitions`.
pub fn list_partitions(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> Vec<String> {
    let out = runner.run("lsblk", &["-r", "-n", "-o", "NAME,TYPE"]);
    if out.available() && out.success {
        return out
            .stdout
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let name = fields.next()?;
                let kind = fields.next()?;
                (kind == "part").then(|| format!("/dev/{name}"))
            })
            .collect();
    }

    let mut partitions = Vec::new();
    for name in fs.read_dir("/dev") {
        if is_partition_name(&name) && fs.is_block_device(&format!("/dev/{name}")) {
            partitions.push(format!("/dev/{name}"));
        }
    }
    partitions
}

/// Partition scan plus per-device sizes from one batched `lsblk` call.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PartitionScan {
    pub partitions: Vec<String>,
    /// `/dev/<kernel-name>` -> human-readable `lsblk SIZE`.
    pub sizes: HashMap<String, String>,
}

/// List partitions and sizes in one `lsblk -rno NAME,SIZE,TYPE` scan.
pub fn list_partitions_with_sizes(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> PartitionScan {
    let out = runner.run("lsblk", &["-rno", "NAME,SIZE,TYPE"]);
    if out.available() && out.success {
        let mut scan = PartitionScan::default();
        for line in out.stdout.lines() {
            let mut fields = line.split_whitespace();
            let Some(name) = fields.next() else {
                continue;
            };
            let size = fields.next().unwrap_or("").to_string();
            let kind = fields.next().unwrap_or("");
            if kind != "part" {
                continue;
            }
            let path = format!("/dev/{name}");
            if !size.is_empty() {
                scan.sizes.insert(path.clone(), size);
            }
            scan.partitions.push(path);
        }
        return scan;
    }

    let mut scan = PartitionScan::default();
    for name in fs.read_dir("/dev") {
        if is_partition_name(&name) && fs.is_block_device(&format!("/dev/{name}")) {
            scan.partitions.push(format!("/dev/{name}"));
        }
    }
    scan
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockTargetKind {
    Disk,
    Partition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTarget {
    pub path: String,
    pub kind: BlockTargetKind,
    pub size: Option<String>,
    pub pkname: Option<String>,
}

/// List disks and partitions suitable as format targets.
///
/// Excludes loop/crypt/rom and every other type: a file container is targeted
/// by its file, never by its loop device or mapper.
pub fn list_format_targets(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> Vec<BlockTarget> {
    let out = runner.run("lsblk", &["-rno", "NAME,SIZE,TYPE,PKNAME"]);
    if out.available() && out.success {
        let mut disks = Vec::new();
        let mut parts = Vec::new();
        for line in out.stdout.lines() {
            let mut fields = line.split_whitespace();
            let Some(name) = fields.next() else {
                continue;
            };
            let size = fields.next().unwrap_or("").to_string();
            let kind = fields.next().unwrap_or("");
            let pkname = fields.next().unwrap_or("").to_string();
            let (kind, bucket) = match kind {
                "disk" => (BlockTargetKind::Disk, &mut disks),
                "part" => (BlockTargetKind::Partition, &mut parts),
                _ => continue,
            };
            bucket.push(BlockTarget {
                path: format!("/dev/{name}"),
                kind,
                size: (!size.is_empty()).then_some(size),
                pkname: (!pkname.is_empty()).then_some(pkname),
            });
        }
        disks.extend(parts);
        return disks;
    }

    // Best-effort fallback: only partitions, no reliable disk/parent metadata.
    fs.read_dir("/dev")
        .into_iter()
        .filter(|name| is_partition_name(name) && fs.is_block_device(&format!("/dev/{name}")))
        .map(|name| BlockTarget {
            path: format!("/dev/{name}"),
            kind: BlockTargetKind::Partition,
            size: None,
            pkname: None,
        })
        .collect()
}

/// Whether the partition at `child_path` belongs to the disk named
/// `disk_name`. A present PKNAME is authoritative: only an exact match
/// counts, so a raw name-prefix test can never claim another disk's
/// partition (`nvme0n1` must not claim `nvme0n11p1`, `sda` must not claim
/// `sdaa1`). The name fallback applies only when PKNAME is absent and
/// requires a partition suffix (`<disk><digits>` or `<disk>p<digits>`).
pub fn is_disk_child(disk_name: &str, child_path: &str, pkname: Option<&str>) -> bool {
    if let Some(pk) = pkname.filter(|pk| !pk.is_empty()) {
        return pk == disk_name;
    }
    let child_name = child_path.rsplit('/').next().unwrap_or(child_path);
    let Some(suffix) = child_name.strip_prefix(disk_name) else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    digits(suffix) || suffix.strip_prefix('p').is_some_and(digits)
}

/// Child partition paths of `disk_path` among `blocks`, sorted and deduplicated.
pub fn disk_child_paths(disk_path: &str, blocks: &[BlockTarget]) -> Vec<String> {
    let disk_name = disk_path.rsplit('/').next().unwrap_or(disk_path);
    let mut children: Vec<String> = blocks
        .iter()
        .filter(|block| {
            matches!(block.kind, BlockTargetKind::Partition)
                && is_disk_child(disk_name, &block.path, block.pkname.as_deref())
        })
        .map(|block| block.path.clone())
        .collect();
    children.sort();
    children.dedup();
    children
}

/// `TYPE` of one device (`disk`, `part`, ...), when lsblk can report it.
pub fn device_block_kind(runner: &dyn CommandRunner, device: &str) -> Option<BlockTargetKind> {
    match blk_field(runner, device, "TYPE")?.as_str() {
        "disk" => Some(BlockTargetKind::Disk),
        "part" => Some(BlockTargetKind::Partition),
        _ => None,
    }
}

/// Best-effort single-device `SIZE` lookup for blocks outside the partition scan.
pub fn device_size(runner: &dyn CommandRunner, fs: &dyn FsProbe, device: &str) -> Option<String> {
    if !fs.is_block_device(device) {
        return None;
    }
    blk_field(runner, device, "SIZE")
}

fn is_partition_name(name: &str) -> bool {
    let disk_prefix = |prefix: &str| {
        name.strip_prefix(prefix)
            .map(|rest| {
                let mut chars = rest.chars();
                chars.next().is_some_and(|c| c.is_ascii_lowercase())
                    && chars.next().is_some_and(|c| c.is_ascii_digit())
            })
            .unwrap_or(false)
    };
    disk_prefix("sd")
        || disk_prefix("vd")
        || disk_prefix("hd")
        || disk_prefix("xvd")
        || (name.starts_with("nvme") && partition_suffix_after_p(name))
        || (name.starts_with("mmcblk") && partition_suffix_after_p(name))
}

fn partition_suffix_after_p(name: &str) -> bool {
    name.rsplit_once('p')
        .map(|(_, suffix)| suffix.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or(false)
}

fn blk_field(runner: &dyn CommandRunner, device: &str, field: &str) -> Option<String> {
    let out = if device.starts_with('-') {
        runner.run("lsblk", &["-rno", field, "-d", "--", device])
    } else {
        runner.run("lsblk", &["-rno", field, "-d", device])
    };
    if !out.success {
        return None;
    }
    let value = out.stdout.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// One `lsblk -P` line for a single device (`-d`), for batched columns.
fn lsblk_pair_line(runner: &dyn CommandRunner, device: &str, columns: &str) -> Option<String> {
    let out = if device.starts_with('-') {
        runner.run("lsblk", &["-n", "-P", "-o", columns, "-d", "--", device])
    } else {
        runner.run("lsblk", &["-n", "-P", "-o", columns, "-d", device])
    };
    if !out.success {
        return None;
    }
    out.stdout
        .lines()
        .find(|line| !line.trim().is_empty())
        .map(str::to_string)
}

fn pair_value(line: &str, key: &str) -> Option<String> {
    let value = lsblk_pair_value(line, key);
    (!value.is_empty()).then_some(value)
}

/// One `lsblk -P` line for `columns`, degrading to per-column calls.
///
/// Some lsblk builds reject the whole invocation when a single requested
/// column is unknown (e.g. `PARTNAME` on an older util-linux), which would
/// silently drop every backing detail. Retry the columns individually and
/// merge the ones that succeed, so a limited lsblk still yields size,
/// sectors, parent, serial and WWN.
pub(crate) fn lsblk_pair_fields(
    runner: &dyn CommandRunner,
    device: &str,
    columns: &[&str],
) -> Option<String> {
    if let Some(line) = lsblk_pair_line(runner, device, &columns.join(",")) {
        return Some(line);
    }
    let partial: Vec<String> = columns
        .iter()
        .filter_map(|column| lsblk_pair_line(runner, device, column))
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    (!partial.is_empty()).then(|| partial.join(" "))
}

/// Backing-device attributes in one batched `lsblk` call.
///
/// `MODEL` (the full brand+model string, e.g. an NVMe model name) lives on
/// the physical disk, not on a partition or mapper, so when the queried
/// device reports none, walk up the `PKNAME` chain (partition -> disk,
/// mapper -> partition -> disk) and fill model/serial/WWN from the first
/// ancestor that has them. The device's own size/sectors are kept as-is.
pub fn backing_info(runner: &dyn CommandRunner, fs: &dyn FsProbe, device: &str) -> LsblkInfo {
    if !fs.is_block_device(device) {
        return LsblkInfo::default();
    }
    let Some(line) = lsblk_pair_fields(
        runner,
        device,
        &[
            "MODEL",
            "SIZE",
            "LOG-SEC",
            "PHY-SEC",
            "RO",
            "PARTNAME",
            "PARTLABEL",
            "PKNAME",
            "SERIAL",
            "WWN",
        ],
    ) else {
        return LsblkInfo::default();
    };
    let mut info = LsblkInfo {
        model: pair_value(&line, "MODEL"),
        size: pair_value(&line, "SIZE"),
        logical_sector: pair_value(&line, "LOG-SEC").and_then(|v| v.parse().ok()),
        physical_sector: pair_value(&line, "PHY-SEC").and_then(|v| v.parse().ok()),
        read_only: pair_value(&line, "RO").as_deref() == Some("1"),
        partname: pair_value(&line, "PARTNAME"),
        partlabel: pair_value(&line, "PARTLABEL"),
        pkname: pair_value(&line, "PKNAME"),
        serial: pair_value(&line, "SERIAL"),
        wwn: pair_value(&line, "WWN"),
    };
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut parent = info.pkname.clone();
    for _ in 0..4 {
        if info.model.is_some() {
            break;
        }
        let Some(pkname) = parent.take() else { break };
        if pkname.is_empty() || !visited.insert(pkname.clone()) {
            break;
        }
        let parent_path = format!("/dev/{pkname}");
        let Some(parent_line) =
            lsblk_pair_fields(runner, &parent_path, &["MODEL", "SERIAL", "WWN", "PKNAME"])
        else {
            break;
        };
        if info.model.is_none() {
            info.model = pair_value(&parent_line, "MODEL");
        }
        if info.serial.is_none() {
            info.serial = pair_value(&parent_line, "SERIAL");
        }
        if info.wwn.is_none() {
            info.wwn = pair_value(&parent_line, "WWN");
        }
        parent = pair_value(&parent_line, "PKNAME");
    }
    info
}

/// Loop device -> backing file, from `losetup -n -O NAME,BACK-FILE`.
///
/// Fallback for mappers whose `cryptsetup status` omits the `loop:` line.
/// Lines that do not start with an absolute loop device path (e.g. canned
/// `losetup -j` output) are ignored.
pub fn loop_backing_files(runner: &dyn CommandRunner) -> HashMap<String, String> {
    let out = runner.run("losetup", &["-n", "-O", "NAME,BACK-FILE"]);
    let mut files = HashMap::new();
    if !out.success {
        return files;
    }
    for line in out.stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(sep) = line.find(|c: char| c.is_whitespace()) else {
            continue;
        };
        let (device, file) = (&line[..sep], &line[sep..]);
        let device = device.trim().trim_end_matches(':');
        let file = file.trim();
        if device.starts_with("/dev/loop") && file.starts_with('/') {
            files.insert(device.to_string(), file.to_string());
        }
    }
    files
}

/// One block device node in the lsblk graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockNode {
    /// lsblk NAME: kernel name (`sda2`, `loop0`) or mapper name for dm
    /// devices (`cryptroot`, `vg0-root`).
    pub name: String,
    /// Internal kernel name (`dm-2`, `sda2`); used for `/dev` paths and to
    /// resolve `PKNAME`, which is always a kernel name.
    pub kname: String,
    /// Human display name: mapper name for dm devices when known, else `name`.
    pub display: String,
    /// lsblk TYPE (`disk`, `part`, `crypt`, `lvm`, `loop`, ...).
    pub kind: String,
    /// Filesystem/type signature (e.g. `crypto_LUKS`, `LVM2_member`).
    pub fstype: Option<String>,
    /// Human-readable size from lsblk.
    pub size: Option<String>,
    /// "MAJ:MIN" device number — the graph key.
    pub devno: String,
}

impl BlockNode {
    /// Stable device path: the `/dev/mapper` alias for dm devices, the
    /// kernel path otherwise.
    pub fn device_path(&self) -> String {
        let mapper = if self.display != self.kname {
            Some(self.display.as_str())
        } else if self.name != self.kname {
            Some(self.name.as_str())
        } else {
            None
        };
        match mapper {
            Some(name) => format!("/dev/mapper/{name}"),
            None => format!("/dev/{}", self.kname),
        }
    }
}

/// Parent/child block graph keyed by MAJ:MIN devno.
#[derive(Debug, Clone, Default)]
pub struct BlockGraph {
    nodes: BTreeMap<String, BlockNode>,
    parents: BTreeMap<String, Vec<String>>,
    children: BTreeMap<String, Vec<String>>,
    /// Lookup by kernel name (`dm-2`) or kernel device path; dm mapper
    /// aliases live in `mapper_to_devno`.
    name_to_devno: BTreeMap<String, String>,
    /// dm mapper aliases (`cryptroot`), kept apart so a mapper that shares
    /// its name with a kernel device does not shadow it.
    mapper_to_devno: BTreeMap<String, String>,
    /// Devnos for which `lsblk -s` fallback was already attempted, so
    /// unparentable nodes (loop, failed lookup) are not queried repeatedly.
    fallback_attempted: BTreeSet<String>,
}

impl BlockGraph {
    /// Parse an `lsblk -P` tree into a graph. `text` is the raw stdout.
    pub fn from_text(text: &str, fs: &dyn FsProbe) -> Self {
        let mut graph = Self::default();
        let mapper_names = dm_display_names(fs);
        // First pass: nodes.
        let mut pending_parents: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let name = lsblk_pair_value(line, "NAME");
            let kname = lsblk_pair_value(line, "KNAME");
            let kind = lsblk_pair_value(line, "TYPE");
            let pkname = lsblk_pair_value(line, "PKNAME");
            let size = lsblk_pair_value(line, "SIZE");
            let devno = lsblk_pair_value(line, "MAJ:MIN");
            if devno.is_empty() || (name.is_empty() && kname.is_empty()) {
                continue;
            }
            // Older lsblk output (and some test doubles) omit KNAME; NAME is
            // the kernel name in that case.
            let kname = if kname.is_empty() {
                name.clone()
            } else {
                kname
            };
            let display = mapper_names
                .get(&kname)
                .cloned()
                .unwrap_or_else(|| name.clone());
            let fstype = lsblk_pair_value(line, "FSTYPE");
            let node = BlockNode {
                name: name.clone(),
                kname: kname.clone(),
                display: display.clone(),
                kind,
                fstype: (!fstype.is_empty()).then_some(fstype),
                size: (!size.is_empty()).then_some(size),
                devno: devno.clone(),
            };
            // Kernel names are first-wins: a dm mapper may reuse the name of
            // the partition it was opened from, and PKNAME lookups below
            // always mean the kernel device.
            graph
                .name_to_devno
                .entry(kname.clone())
                .or_insert_with(|| devno.clone());
            graph
                .name_to_devno
                .entry(format!("/dev/{kname}"))
                .or_insert_with(|| devno.clone());
            let is_dm = kname.starts_with("dm-");
            if name != kname {
                if is_dm {
                    graph
                        .mapper_to_devno
                        .entry(name.clone())
                        .or_insert_with(|| devno.clone());
                } else {
                    graph
                        .name_to_devno
                        .entry(name.clone())
                        .or_insert_with(|| devno.clone());
                }
            }
            if display != kname {
                graph
                    .mapper_to_devno
                    .entry(display.clone())
                    .or_insert_with(|| devno.clone());
            }
            graph.nodes.insert(devno.clone(), node);
            if !pkname.is_empty() && pkname != kname {
                pending_parents.push((devno, pkname));
            }
        }
        // Second pass: edges (resolve pkname to devno).
        for (child_devno, pkname) in pending_parents {
            if let Some(parent_devno) = graph.name_to_devno.get(&pkname).cloned() {
                graph.add_edge(&parent_devno, &child_devno);
            }
        }
        graph
    }

    /// Scan the system block graph from one `lsblk` call.
    ///
    /// Pairs output (`-P`) already prints one line per device; it cannot be
    /// combined with `-r`. `NAME` is the mapper name for dm devices while
    /// `PKNAME` is always the parent kernel name, so both `NAME` and `KNAME`
    /// are indexed for lookups.
    pub fn scan(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> Self {
        let out = runner.run(
            "lsblk",
            &["-n", "-P", "-o", "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN"],
        );
        if !out.success {
            return Self::default();
        }
        Self::from_text(&out.stdout, fs)
    }

    fn add_edge(&mut self, parent: &str, child: &str) {
        if parent == child || parent.is_empty() || child.is_empty() {
            return;
        }
        let p = self.parents.entry(child.to_string()).or_default();
        if !p.iter().any(|v| v == parent) {
            p.push(parent.to_string());
        }
        let c = self.children.entry(parent.to_string()).or_default();
        if !c.iter().any(|v| v == child) {
            c.push(child.to_string());
        }
    }

    /// Connect missing parent edges using `lsblk -s` when PKNAME was empty
    /// (md/multipath/thin-pool). Best-effort.
    ///
    /// `lsblk -s` is inverse mode: each line reports a dependency (`NAME`) and
    /// its tree parent/holder (`PKNAME`). The normal graph edge is therefore
    /// dependency -> holder. Uses pair output so only immediate relationships
    /// are added (never "all ancestors as direct parents").
    pub fn connect_parents_fallback(&mut self, runner: &dyn CommandRunner, devno: &str) {
        self.connect_parents_fallback_inner(runner, devno, false);
    }

    fn connect_parents_fallback_inner(
        &mut self,
        runner: &dyn CommandRunner,
        devno: &str,
        allow_existing_parents: bool,
    ) {
        let has_parents = self.parents.get(devno).is_some_and(|p| !p.is_empty());
        if has_parents && !allow_existing_parents {
            return;
        }
        if !self.fallback_attempted.insert(devno.to_string()) {
            return;
        }
        let Some(name) = self.nodes.get(devno).map(|n| n.kname.clone()) else {
            return;
        };
        let out = runner.run(
            "lsblk",
            &[
                "-s",
                "-n",
                "-P",
                "-o",
                "NAME,PKNAME",
                &format!("/dev/{name}"),
            ],
        );
        if !out.success {
            return;
        }
        for line in out.stdout.lines() {
            let (dep_name, holder_name) = if line.contains("NAME=") {
                (
                    lsblk_pair_value(line, "NAME"),
                    lsblk_pair_value(line, "PKNAME"),
                )
            } else {
                let mut parts = line.split_whitespace();
                (
                    parts.next().unwrap_or("").to_string(),
                    parts.next().unwrap_or("").to_string(),
                )
            };
            if dep_name.is_empty() || holder_name.is_empty() || dep_name == holder_name {
                continue;
            }
            let Some(dep_devno) = self.devno_by_name(&dep_name) else {
                continue;
            };
            let Some(holder_devno) = self.devno_by_name(&holder_name) else {
                continue;
            };
            // Inverse tree: NAME is a dependency (slave) of PKNAME (holder).
            self.add_edge(&dep_devno, &holder_devno);
        }
    }

    /// For `devno` and its ancestors, try `lsblk -s` to connect multi-parent
    /// layouts (md/multipath/thin-pool) where PKNAME was empty or incomplete.
    /// Walks upward until no new parents are connected.
    pub fn connect_unparented_ancestors_fallback(
        &mut self,
        runner: &dyn CommandRunner,
        devno: &str,
    ) {
        let mut stack = vec![devno.to_string()];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur.clone()) {
                continue;
            }
            let Some(node) = self.nodes.get(&cur) else {
                continue;
            };
            let is_disk = node.kind == "disk";
            let is_multi_parent =
                node.kind.starts_with("raid") || node.kind == "md" || node.kind == "mpath";
            let has_parents = self.parents.get(&cur).is_some_and(|p| !p.is_empty());
            if !is_disk && (!has_parents || is_multi_parent) {
                let before = self.parents.get(&cur).map(|p| p.len()).unwrap_or(0);
                self.connect_parents_fallback_inner(runner, &cur, is_multi_parent);
                let after_parents = self.parents.get(&cur).cloned().unwrap_or_default();
                let _grew = after_parents.len() > before;
                for p in after_parents {
                    stack.push(p);
                }
            } else if has_parents {
                for p in self.parents.get(&cur).cloned().unwrap_or_default() {
                    stack.push(p);
                }
            }
        }
    }

    pub fn devno_by_name(&self, name: &str) -> Option<String> {
        // `/dev/mapper/<name>` is a dm alias: it must win over a kernel
        // device that happens to share the name.
        if let Some(mapper) = name.strip_prefix("/dev/mapper/") {
            return self
                .mapper_to_devno
                .get(mapper)
                .or_else(|| self.name_to_devno.get(mapper))
                .cloned();
        }
        let normalized = normalize_block_name(name);
        self.name_to_devno
            .get(&normalized)
            .or_else(|| self.mapper_to_devno.get(&normalized))
            .cloned()
    }

    /// Devno of a dm mapper by mapper name (`cryptroot` or
    /// `/dev/mapper/cryptroot`). Returns `None` for same-named kernel devices:
    /// callers that accept a kernel name resolve it themselves.
    pub fn mapper_devno_by_name(&self, name: &str) -> Option<String> {
        let name = name.strip_prefix("/dev/mapper/").unwrap_or(name);
        self.mapper_to_devno.get(name).cloned()
    }

    pub fn node_by_devno(&self, devno: &str) -> Option<&BlockNode> {
        self.nodes.get(devno)
    }

    pub fn nodes(&self) -> impl Iterator<Item = &BlockNode> {
        self.nodes.values()
    }

    pub fn ancestors_inclusive(&self, devno: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut stack = vec![devno.to_string()];
        while let Some(cur) = stack.pop() {
            if !out.insert(cur.clone()) {
                continue;
            }
            if let Some(parents) = self.parents.get(&cur) {
                for p in parents {
                    stack.push(p.clone());
                }
            }
        }
        out
    }

    pub fn descendants_inclusive(&self, devno: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut stack = vec![devno.to_string()];
        while let Some(cur) = stack.pop() {
            if !out.insert(cur.clone()) {
                continue;
            }
            if let Some(children) = self.children.get(&cur) {
                for c in children {
                    stack.push(c.clone());
                }
            }
        }
        out
    }

    /// Display-name stack from `root_devno` down to `target_devno`.
    /// Picks the shortest path when multiple exist.
    pub fn stack_display_names(&self, root_devno: &str, target_devno: &str) -> Vec<String> {
        self.path_display_names(root_devno, target_devno)
    }

    /// Structured stack from `root_devno` down to `target_devno`.
    pub fn stack_nodes(&self, root_devno: &str, target_devno: &str) -> Vec<StackNode> {
        self.path_stack_nodes(root_devno, target_devno)
    }

    /// Direct parents of `devno`, empty when it is a root.
    pub fn parents_of(&self, devno: &str) -> &[String] {
        self.parents.get(devno).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Devno path from `from_devno` down to `to_devno`.
    /// Shortest path; ties broken deterministically by sorted child devno.
    pub fn path_devnos(&self, from_devno: &str, to_devno: &str) -> Vec<String> {
        if from_devno == to_devno {
            return self
                .node_by_devno(to_devno)
                .map(|_| vec![to_devno.to_string()])
                .unwrap_or_default();
        }
        use std::collections::VecDeque;
        let mut q: VecDeque<Vec<String>> = VecDeque::new();
        q.push_back(vec![from_devno.to_string()]);
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(path) = q.pop_front() {
            let Some(last) = path.last() else { continue };
            if !seen.insert(last.clone()) && last != to_devno {
                continue;
            }
            if last == to_devno {
                return path;
            }
            if let Some(children) = self.children.get(last) {
                let mut children = children.clone();
                children.sort();
                for c in children {
                    if path.iter().any(|p| p == &c) {
                        continue;
                    }
                    let mut next = path.clone();
                    next.push(c);
                    q.push_back(next);
                }
            }
        }
        self.node_by_devno(to_devno)
            .map(|_| vec![to_devno.to_string()])
            .unwrap_or_default()
    }

    /// Display-name path from `from_devno` down to `to_devno`.
    pub fn path_display_names(&self, from_devno: &str, to_devno: &str) -> Vec<String> {
        self.path_devnos(from_devno, to_devno)
            .into_iter()
            .map(|d| {
                self.node_by_devno(&d)
                    .map(|n| n.display.clone())
                    .unwrap_or(d)
            })
            .collect()
    }

    /// Structured path from `from_devno` down to `to_devno`.
    pub fn path_stack_nodes(&self, from_devno: &str, to_devno: &str) -> Vec<StackNode> {
        self.path_devnos(from_devno, to_devno)
            .into_iter()
            .filter_map(|d| self.stack_node(&d))
            .collect()
    }

    /// Structured stack layer for one devno, when the node is known.
    pub fn stack_node(&self, devno: &str) -> Option<StackNode> {
        self.node_by_devno(devno).map(stack_node)
    }
}

fn stack_node(node: &BlockNode) -> StackNode {
    StackNode {
        name: node.display.clone(),
        kind: StackKind::from_lsblk(&node.kind),
        size: node.size.clone(),
    }
}

fn normalize_block_name(name: &str) -> String {
    if let Some(stripped) = name.strip_prefix("/dev/mapper/") {
        return stripped.to_string();
    }
    if let Some(stripped) = name.strip_prefix("/dev/") {
        return stripped.to_string();
    }
    name.to_string()
}

/// Map dm kernel names (`dm-0`) to mapper display names by resolving
/// `/dev/mapper/*` symlinks.
fn dm_display_names(fs: &dyn FsProbe) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in fs.read_dir("/dev/mapper") {
        if entry == "control" || entry == "." || entry == ".." {
            continue;
        }
        let path = format!("/dev/mapper/{entry}");
        let resolved = fs.resolve_link(&path).unwrap_or_else(|| path.clone());
        let kernel = resolved.rsplit('/').next().unwrap_or(&resolved).to_string();
        if kernel.starts_with("dm-") {
            out.insert(kernel.clone(), entry.clone());
            out.insert(resolved, entry);
        }
    }
    out
}

fn blkid_field(runner: &dyn CommandRunner, path: &str, field: &str) -> Option<String> {
    let out = if path.starts_with('-') {
        runner.run("blkid", &["-o", "value", "-s", field, "--", path])
    } else {
        runner.run("blkid", &["-o", "value", "-s", field, path])
    };
    if !out.success {
        return None;
    }
    let value = out.stdout.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Filesystem identity (`TYPE|UUID|LABEL` in the script) for a path.
///
/// One batched `lsblk -P` call in the common case; missing fields fall
/// back to `blkid`, and a failed/empty `lsblk` keeps the per-field path.
pub fn fs_identity(runner: &dyn CommandRunner, path: &str) -> Option<FsInfo> {
    if let Some(line) = lsblk_pair_line(runner, path, "FSTYPE,UUID,LABEL") {
        if let Some(fstype) = pair_value(&line, "FSTYPE") {
            let uuid = pair_value(&line, "UUID").or_else(|| blkid_field(runner, path, "UUID"));
            let label = pair_value(&line, "LABEL").or_else(|| blkid_field(runner, path, "LABEL"));
            return Some(FsInfo {
                fstype,
                uuid,
                label,
            });
        }
    }
    let fstype = blk_field(runner, path, "FSTYPE").or_else(|| blkid_field(runner, path, "TYPE"))?;
    let uuid = blk_field(runner, path, "UUID").or_else(|| blkid_field(runner, path, "UUID"));
    let label = blk_field(runner, path, "LABEL").or_else(|| blkid_field(runner, path, "LABEL"));
    Some(FsInfo {
        fstype,
        uuid,
        label,
    })
}

/// All partition names and types as `(name, type)` rows.
pub fn name_type_rows(runner: &dyn CommandRunner) -> Vec<(String, String)> {
    let out = runner.run("lsblk", &["-r", "-n", "-o", "NAME,TYPE"]);
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((fields.next()?.to_string(), fields.next()?.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn block_graph_keeps_kernel_names_apart_from_mapper_aliases() {
        let fs = FakeFs::new();
        // `cryptsetup open /dev/nvme0n1p8 nvme0n1p8`: partition and mapper
        // share the name; the kernel path must stay the partition.
        let graph = BlockGraph::from_text(
            "NAME=\"nvme0n1p8\" KNAME=\"nvme0n1p8\" TYPE=\"part\" PKNAME=\"nvme0n1\" SIZE=\"250G\" MAJ:MIN=\"259:8\" FSTYPE=\"crypto_LUKS\"\n\
             NAME=\"nvme0n1p8\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"nvme0n1p8\" SIZE=\"250G\" MAJ:MIN=\"253:0\" FSTYPE=\"btrfs\"\n",
            &fs,
        );
        assert_eq!(
            graph.devno_by_name("/dev/nvme0n1p8").as_deref(),
            Some("259:8")
        );
        assert_eq!(
            graph.devno_by_name("/dev/mapper/nvme0n1p8").as_deref(),
            Some("253:0")
        );
        assert_eq!(
            graph.mapper_devno_by_name("nvme0n1p8").as_deref(),
            Some("253:0")
        );
        // The dm node still hangs below the partition it was opened from.
        assert!(graph.descendants_inclusive("259:8").contains("253:0"));
    }

    #[test]
    fn lists_only_partitions() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a == "NAME,TYPE") {
                CommandOutput::ok("sda\nsda1 part\nsda2 part\nnvme0n1 disk\nnvme0n1p1 part\n")
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new()
            .with_block("/dev/sda1")
            .with_block("/dev/sda2");
        assert_eq!(
            list_partitions(&runner, &fs),
            ["/dev/sda1", "/dev/sda2", "/dev/nvme0n1p1"]
        );
    }

    #[test]
    fn scans_partition_sizes_in_one_batched_call() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a == "NAME,SIZE,TYPE") {
                CommandOutput::ok(
                    "sda1 499.8G part\nsda2 512M part\nnvme0n1p1 1T part\nnvme0n1 1.8T disk\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new();
        let scan = list_partitions_with_sizes(&runner, &fs);
        assert_eq!(
            scan.partitions,
            ["/dev/sda1", "/dev/sda2", "/dev/nvme0n1p1"]
        );
        assert_eq!(scan.sizes["/dev/sda1"], "499.8G");
        assert_eq!(scan.sizes["/dev/sda2"], "512M");
        assert_eq!(scan.sizes["/dev/nvme0n1p1"], "1T");
        let scans = runner
            .calls_for("lsblk")
            .into_iter()
            .filter(|call| call.args.iter().any(|arg| arg == "NAME,SIZE,TYPE"))
            .count();
        assert_eq!(scans, 1);
    }

    #[test]
    fn falls_back_to_dev_scan_without_lsblk() {
        let runner = MockRunner::new();
        let fs = FakeFs::new()
            .with_block("/dev/sda1")
            .with_block("/dev/nvme0n1p2")
            .with_block("/dev/loop0")
            .with_block("/dev/sda");
        let mut fs = fs;
        fs.dirs.insert(
            "/dev".into(),
            vec![
                "sda".into(),
                "sda1".into(),
                "nvme0n1p2".into(),
                "loop0".into(),
            ],
        );
        assert_eq!(
            list_partitions(&runner, &fs),
            ["/dev/sda1", "/dev/nvme0n1p2"]
        );
    }

    #[test]
    fn reads_backing_fields() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            // Batched pair call: the partition (sda2) has no model/serial/
            // WWN of its own; those live on the parent disk (sda).
            let dev = args.last().map(String::as_str).unwrap_or("");
            let line = match dev {
                "/dev/sda2" => {
                    "MODEL=\"\" SIZE=\"500G\" LOG-SEC=\"512\" PHY-SEC=\"4096\" \
                                RO=\"0\" PARTNAME=\"root\" PARTLABEL=\"rootfs\" PKNAME=\"sda\" \
                                SERIAL=\"\" WWN=\"\""
                }
                "/dev/sda" => {
                    "MODEL=\"Samsung SSD 870\" SERIAL=\"S123\" WWN=\"0x5000\" PKNAME=\"\""
                }
                _ => "",
            };
            CommandOutput::ok(format!("{line}\n"))
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let info = backing_info(&runner, &fs, "/dev/sda2");
        assert_eq!(info.model.as_deref(), Some("Samsung SSD 870"));
        // The partition's own size is kept, not replaced by the disk size.
        assert_eq!(info.size.as_deref(), Some("500G"));
        assert_eq!(info.logical_sector, Some(512));
        assert_eq!(info.physical_sector, Some(4096));
        assert!(!info.read_only);
        assert_eq!(info.partname.as_deref(), Some("root"));
        assert_eq!(info.partlabel.as_deref(), Some("rootfs"));
        assert_eq!(info.pkname.as_deref(), Some("sda"));
        assert_eq!(info.serial.as_deref(), Some("S123"));
        assert_eq!(info.wwn.as_deref(), Some("0x5000"));
        // One batched call for the partition plus one for its parent disk,
        // instead of nine per-field calls.
        assert_eq!(runner.calls_for("lsblk").len(), 2);
    }

    #[test]
    fn backing_info_degrades_when_one_column_is_unsupported() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            let columns = args
                .iter()
                .position(|arg| arg == "-o")
                .and_then(|index| args.get(index + 1))
                .map(String::as_str)
                .unwrap_or("");
            // Limited lsblk builds reject the whole call when any requested
            // column is unknown, then still answer single-column queries.
            if columns.contains(',') || columns == "PARTNAME" {
                return CommandOutput::fail(1, "lsblk: unknown column: PARTNAME");
            }
            let dev = args.last().map(String::as_str).unwrap_or("");
            let value = match (dev, columns) {
                ("/dev/sda2", "SIZE") => "500G",
                ("/dev/sda2", "LOG-SEC") => "512",
                ("/dev/sda2", "PHY-SEC") => "4096",
                ("/dev/sda2", "RO") => "0",
                ("/dev/sda2", "PKNAME") => "sda",
                ("/dev/sda", "MODEL") => "Samsung SSD 870",
                _ => "",
            };
            CommandOutput::ok(format!("{columns}=\"{value}\"\n"))
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let info = backing_info(&runner, &fs, "/dev/sda2");
        assert_eq!(info.size.as_deref(), Some("500G"));
        assert_eq!(info.logical_sector, Some(512));
        assert_eq!(info.physical_sector, Some(4096));
        assert_eq!(info.pkname.as_deref(), Some("sda"));
        assert_eq!(info.model.as_deref(), Some("Samsung SSD 870"));
        assert_eq!(info.partname, None);
    }

    #[test]
    fn backing_disk_with_model_needs_one_call() {
        let runner = MockRunner::new();
        runner.on("lsblk", |_, _| {
            CommandOutput::ok(
                "MODEL=\"WD_BLACK SN850X\" SIZE=\"1T\" LOG-SEC=\"512\" PHY-SEC=\"512\" \
                 RO=\"0\" PARTNAME=\"\" PKNAME=\"\" SERIAL=\"W1\" WWN=\"\"\n",
            )
        });
        let fs = FakeFs::new().with_block("/dev/nvme0n1");
        let info = backing_info(&runner, &fs, "/dev/nvme0n1");
        assert_eq!(info.model.as_deref(), Some("WD_BLACK SN850X"));
        assert_eq!(runner.calls_for("lsblk").len(), 1);
    }

    #[test]
    fn backing_mapper_walks_through_partition_to_disk_model() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            let dev = args.last().map(String::as_str).unwrap_or("");
            let line = match dev {
                "/dev/mapper/cryptroot" => {
                    "MODEL=\"\" SIZE=\"500G\" PKNAME=\"sda2\" SERIAL=\"\" WWN=\"\""
                }
                "/dev/sda2" => "MODEL=\"\" SERIAL=\"\" WWN=\"\" PKNAME=\"sda\"",
                "/dev/sda" => "MODEL=\"ST1000DM010\" SERIAL=\"Z9\" WWN=\"0x5000\" PKNAME=\"\"",
                _ => "",
            };
            CommandOutput::ok(format!("{line}\n"))
        });
        let fs = FakeFs::new().with_block("/dev/mapper/cryptroot");
        let info = backing_info(&runner, &fs, "/dev/mapper/cryptroot");
        assert_eq!(info.model.as_deref(), Some("ST1000DM010"));
        assert_eq!(info.serial.as_deref(), Some("Z9"));
        assert_eq!(runner.calls_for("lsblk").len(), 3);
    }

    #[test]
    fn filesystem_identity_uses_one_batched_pair_call() {
        let runner = MockRunner::new();
        runner.on("lsblk", |_, _| {
            CommandOutput::ok("FSTYPE=\"ext4\" UUID=\"fs-uuid\" LABEL=\"data\"\n")
        });
        runner.on("blkid", |_, _| {
            panic!("blkid must not be called when the batched lsblk call succeeds")
        });
        let fs = fs_identity(&runner, "/dev/mapper/data").unwrap();
        assert_eq!(fs.fstype, "ext4");
        assert_eq!(fs.uuid.as_deref(), Some("fs-uuid"));
        assert_eq!(fs.label.as_deref(), Some("data"));
        assert_eq!(runner.calls_for("lsblk").len(), 1);
    }

    #[test]
    fn child_derivation_is_pkname_authoritative() {
        // PKNAME present: exact match only, no cross-disk prefix claims.
        assert!(!is_disk_child(
            "nvme0n1",
            "/dev/nvme0n11p1",
            Some("nvme0n11")
        ));
        assert!(is_disk_child("nvme0n1", "/dev/nvme0n1p1", Some("nvme0n1")));
        assert!(!is_disk_child("sda", "/dev/sdaa1", Some("sdaa")));
        assert!(is_disk_child("sda", "/dev/sda1", Some("sda")));
        // PKNAME absent: partition-suffix fallback still matches real children.
        assert!(is_disk_child("sda", "/dev/sda1", None));
        assert!(is_disk_child("nvme0n1", "/dev/nvme0n1p2", None));
        assert!(!is_disk_child("nvme0n1", "/dev/nvme0n11p1", None));
        assert!(!is_disk_child("sda", "/dev/sdaa1", None));
        assert!(!is_disk_child("sda", "/dev/sda", None));
    }

    #[test]
    fn parses_loop_backing_files_and_ignores_junk() {
        let runner = MockRunner::new();
        runner.on("losetup", |args, _| {
            assert!(args.iter().any(|arg| arg == "NAME,BACK-FILE"), "{args:?}");
            CommandOutput::ok(
                "/dev/loop0 /home/user/container.img\n/dev/loop2 /data/my file.img\njunk line\n/dev/loop0: []: (/tmp/x.img)\n",
            )
        });
        let files = loop_backing_files(&runner);
        assert_eq!(
            files.get("/dev/loop0").map(String::as_str),
            Some("/home/user/container.img")
        );
        assert_eq!(
            files.get("/dev/loop2").map(String::as_str),
            Some("/data/my file.img")
        );
        assert_eq!(files.len(), 2);
    }

    #[test]
    fn filesystem_identity_falls_back_to_blkid() {
        let runner = MockRunner::new();
        runner.on("lsblk", |_, _| CommandOutput::ok(""));
        runner.on("blkid", |args, _| {
            let field = args.get(3).map(String::as_str).unwrap_or("");
            CommandOutput::ok(match field {
                "TYPE" => "ext4\n",
                "UUID" => "fs-uuid\n",
                "LABEL" => "data\n",
                _ => "",
            })
        });
        let fs = fs_identity(&runner, "/dev/mapper/data").unwrap();
        assert_eq!(fs.fstype, "ext4");
        assert_eq!(fs.uuid.as_deref(), Some("fs-uuid"));
        assert_eq!(fs.label.as_deref(), Some("data"));
    }

    #[test]
    fn block_graph_pkname_chain_yields_ancestors_and_descendants() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                // Real lsblk: NAME is the mapper name for dm devices, KNAME is
                // the kernel name, and PKNAME is the parent kernel name.
                CommandOutput::ok(
                    "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:0\"\n\
NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"vg0-root\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        let mut fs = FakeFs::new();
        fs.dirs.insert(
            "/dev/mapper".into(),
            vec!["cryptroot".into(), "vg0-root".into()],
        );
        fs.links
            .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
        fs.links
            .insert("/dev/mapper/vg0-root".into(), "/dev/dm-1".into());
        let graph = BlockGraph::scan(&runner, &fs);

        let root = graph.devno_by_name("sda2").unwrap();
        let leaf = graph.devno_by_name("vg0-root").unwrap();
        let nodes = graph.stack_nodes(&root, &leaf);
        let kinds: Vec<StackKind> = nodes.iter().map(|node| node.kind).collect();
        assert_eq!(
            kinds,
            [StackKind::Partition, StackKind::Crypt, StackKind::Lvm]
        );
        assert_eq!(nodes[0].name, "sda2");
        assert_eq!(nodes[1].name, "cryptroot");
        assert_eq!(nodes[0].size.as_deref(), Some("100G"));
        let ancestors = graph.ancestors_inclusive(&leaf);
        assert!(ancestors.contains(&root));
        assert!(ancestors.contains(&graph.devno_by_name("dm-0").unwrap()));
        let desc = graph.descendants_inclusive(&root);
        assert!(desc.contains(&leaf));
        // display name resolved for dm
        assert_eq!(graph.node_by_devno(&leaf).unwrap().display, "vg0-root");
    }

    #[test]
    fn block_graph_branching_dm_tree_keeps_siblings_separate() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"vg0-a\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n\
NAME=\"vg0-b\" KNAME=\"dm-2\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:2\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new();
        let graph = BlockGraph::scan(&runner, &fs);
        let root = graph.devno_by_name("dm-0").unwrap();
        let lv1 = graph.devno_by_name("dm-1").unwrap();
        let lv2 = graph.devno_by_name("dm-2").unwrap();
        let d1 = graph.descendants_inclusive(&lv1);
        assert!(d1.contains(&lv1));
        assert!(!d1.contains(&lv2));
        let droot = graph.descendants_inclusive(&root);
        assert!(droot.contains(&lv1) && droot.contains(&lv2));
        // siblings do not share ancestry downward
        let a1 = graph.ancestors_inclusive(&lv1);
        assert!(a1.contains(&root));
        assert!(!a1.contains(&lv2));
    }

    #[test]
    fn block_graph_uses_valid_lsblk_pairs_argv() {
        let runner = MockRunner::new();
        runner.on("lsblk", |_, _| CommandOutput::ok(""));
        let graph = BlockGraph::scan(&runner, &FakeFs::new());
        assert!(graph.nodes.is_empty());
        let calls = runner.calls_for("lsblk");
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].args,
            ["-n", "-P", "-o", "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN"]
        );
        // `-r` and `-P` are mutually exclusive in util-linux.
        assert!(!calls[0].args.iter().any(|arg| arg == "-r"));
    }

    #[test]
    fn parents_fallback_queries_kernel_name_and_connects_dm_parents() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:0\"\n\
NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\"\n\
NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"253:0\"\n",
                )
            } else if args.iter().any(|a| a == "-s") {
                // The fallback must query the kernel device node, not
                // /dev/cryptroot (which does not exist).
                assert_eq!(args.last().map(String::as_str), Some("/dev/dm-0"));
                // Real `lsblk -s` inverse output: NAME is a dependency (slave),
                // PKNAME is its tree parent/holder.
                CommandOutput::ok(
                    "NAME=\"cryptroot\" PKNAME=\"\"\nNAME=\"sda2\" PKNAME=\"cryptroot\"\nNAME=\"sda\" PKNAME=\"sda2\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new();
        let mut graph = BlockGraph::scan(&runner, &fs);
        let root = graph.devno_by_name("cryptroot").unwrap();
        graph.connect_unparented_ancestors_fallback(&runner, &root);
        let ancestors = graph.ancestors_inclusive(&root);
        assert!(ancestors.contains(&graph.devno_by_name("sda2").unwrap()));
    }

    #[test]
    fn parents_fallback_completes_partially_connected_multi_parent_md() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                // md0 already has one known parent (sda2) but is missing sdb2.
                CommandOutput::ok(
                    "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:0\"\n\
NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\"\n\
NAME=\"sdb\" KNAME=\"sdb\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:16\"\n\
NAME=\"sdb2\" KNAME=\"sdb2\" TYPE=\"part\" PKNAME=\"sdb\" SIZE=\"50G\" MAJ:MIN=\"8:18\"\n\
NAME=\"md0\" KNAME=\"md0\" TYPE=\"raid1\" PKNAME=\"sda2\" SIZE=\"50G\" MAJ:MIN=\"9:0\"\n\
NAME=\"dm-0\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"md0\" SIZE=\"50G\" MAJ:MIN=\"253:0\"\n",
                )
            } else if args.iter().any(|a| a == "-s") {
                let dev = args.last().map(String::as_str).unwrap_or("");
                if dev == "/dev/md0" {
                    CommandOutput::ok(
                        "NAME=\"md0\" PKNAME=\"dm-0\"\n\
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
        let mut graph = BlockGraph::scan(&runner, &FakeFs::new());
        let leaf = graph.devno_by_name("dm-0").unwrap();
        graph.connect_unparented_ancestors_fallback(&runner, &leaf);
        let ancestors = graph.ancestors_inclusive(&leaf);
        assert!(ancestors.contains(&graph.devno_by_name("sda2").unwrap()));
        assert!(ancestors.contains(&graph.devno_by_name("sdb2").unwrap()));
        assert!(ancestors.contains(&graph.devno_by_name("md0").unwrap()));
        let descendants = graph.descendants_inclusive(&leaf);
        assert!(!descendants.contains(&graph.devno_by_name("sda2").unwrap()));
        assert!(!descendants.contains(&graph.devno_by_name("sdb2").unwrap()));
    }

    #[test]
    fn parents_fallback_is_not_retried_for_unparentable_node() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"loop0\" KNAME=\"loop0\" TYPE=\"loop\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"7:0\"\n",
                )
            } else if args.iter().any(|a| a == "-s") {
                CommandOutput::fail(1, "no parents")
            } else {
                CommandOutput::ok("")
            }
        });
        let mut graph = BlockGraph::scan(&runner, &FakeFs::new());
        let root = graph.devno_by_name("loop0").unwrap();
        graph.connect_unparented_ancestors_fallback(&runner, &root);
        graph.connect_unparented_ancestors_fallback(&runner, &root);
        graph.connect_unparented_ancestors_fallback(&runner, &root);
        let s_calls = runner
            .calls_for("lsblk")
            .into_iter()
            .filter(|call| call.args.iter().any(|a| a == "-s"))
            .count();
        assert_eq!(
            s_calls, 1,
            "lsblk -s should be attempted only once per node"
        );
    }

    #[test]
    fn pair_value_does_not_match_a_longer_key() {
        let line =
            "NAME=\"cryptroot\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"1G\" MAJ:MIN=\"253:0\"";
        assert_eq!(lsblk_pair_value(line, "NAME"), "cryptroot");
        assert_eq!(lsblk_pair_value(line, "KNAME"), "");
        assert_eq!(lsblk_pair_value(line, "PKNAME"), "sda2");
    }
}
