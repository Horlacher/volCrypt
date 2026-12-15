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
