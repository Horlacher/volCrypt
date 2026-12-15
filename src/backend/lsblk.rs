//! `lsblk` helpers: partition scan, backing-device attributes, filesystem
//! identity.

use std::collections::HashMap;

use crate::backend::{CommandRunner, FsProbe};
use crate::model::{FsInfo, LsblkInfo};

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

/// Backing-device attributes via `lsblk` (one field per call, like the script).
pub fn backing_info(runner: &dyn CommandRunner, fs: &dyn FsProbe, device: &str) -> LsblkInfo {
    if !fs.is_block_device(device) {
        return LsblkInfo::default();
    }
    LsblkInfo {
        model: blk_field(runner, device, "MODEL"),
        size: blk_field(runner, device, "SIZE"),
        logical_sector: blk_field(runner, device, "LOG-SEC").and_then(|v| v.parse().ok()),
        physical_sector: blk_field(runner, device, "PHY-SEC").and_then(|v| v.parse().ok()),
        read_only: blk_field(runner, device, "RO").as_deref() == Some("1"),
        partname: blk_field(runner, device, "PARTNAME"),
        pkname: blk_field(runner, device, "PKNAME"),
        serial: blk_field(runner, device, "SERIAL"),
        wwn: blk_field(runner, device, "WWN"),
    }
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
pub fn fs_identity(runner: &dyn CommandRunner, path: &str) -> Option<FsInfo> {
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
            let field = args.get(1).map(String::as_str).unwrap_or("");
            let value = match field {
                "MODEL" => "Samsung SSD",
                "SIZE" => "500G",
                "LOG-SEC" => "512",
                "PHY-SEC" => "4096",
                "RO" => "0",
                "PARTNAME" => "root",
                "SERIAL" => "S123",
                "WWN" => "0x5000",
                _ => "",
            };
            CommandOutput::ok(format!("{value}\n"))
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let info = backing_info(&runner, &fs, "/dev/sda2");
        assert_eq!(info.model.as_deref(), Some("Samsung SSD"));
        assert_eq!(info.size.as_deref(), Some("500G"));
        assert_eq!(info.logical_sector, Some(512));
        assert_eq!(info.physical_sector, Some(4096));
        assert!(!info.read_only);
        assert_eq!(info.partname.as_deref(), Some("root"));
        assert_eq!(info.serial.as_deref(), Some("S123"));
        assert_eq!(info.wwn.as_deref(), Some("0x5000"));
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
}
