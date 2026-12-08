//! `findmnt`, `df`, `blkid` and `/etc/fstab` helpers.

use crate::backend::CommandRunner;
use crate::model::{DfUsage, MountPoint};

/// Mount targets backed by `source` (a mapper path).
pub fn mount_targets(runner: &dyn CommandRunner, source: &str) -> Vec<String> {
    let out = runner.run("findmnt", &["-rn", "-o", "TARGET", source]);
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

fn findmnt_field(runner: &dyn CommandRunner, target: &str, field: &str) -> Option<String> {
    let out = runner.run("findmnt", &["-rn", "-o", field, target]);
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

fn blkid_label(runner: &dyn CommandRunner, source: &str) -> Option<String> {
    let out = runner.run("blkid", &["-o", "value", "-s", "LABEL", source]);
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

fn df_usage(
    runner: &dyn CommandRunner,
    target: &str,
    btrfs_shared: bool,
    human: bool,
) -> Option<DfUsage> {
    let size_flag = if human { "-h" } else { "-B1" };
    let (args, columns): (Vec<&str>, Vec<&str>) = if btrfs_shared {
        (
            vec![
                size_flag,
                "--output=source,size,used,avail,pcent,target",
                target,
            ],
            vec!["source", "size", "used", "avail", "pcent", "target"],
        )
    } else {
        (
            vec![size_flag, "--output=size,used,avail,pcent", target],
            vec!["size", "used", "avail", "pcent"],
        )
    };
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

/// Mounted views of `source`, with `df` usage (btrfs-aware: subvolumes share
/// one df result).
pub fn mounts_for(runner: &dyn CommandRunner, source: &str, human: bool) -> Vec<MountPoint> {
    let targets = mount_targets(runner, source);
    let mut mounts = Vec::new();
    let btrfs = targets
        .first()
        .and_then(|target| findmnt_field(runner, target, "FSTYPE"))
        .as_deref()
        == Some("btrfs");
    let shared_df = if btrfs {
        targets
            .first()
            .and_then(|target| df_usage(runner, target, true, human))
    } else {
        None
    };
    for target in targets {
        let source = findmnt_field(runner, &target, "SOURCE").unwrap_or_default();
        let df = if btrfs {
            shared_df.clone()
        } else {
            df_usage(runner, &target, false, human)
        };
        mounts.push(MountPoint {
            label: blkid_label(runner, &source),
            target: target.clone(),
            source,
            fstype: findmnt_field(runner, &target, "FSTYPE"),
            options: findmnt_field(runner, &target, "OPTIONS"),
            df,
        });
    }
    mounts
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
        if octal_len == 0 {
            out.push(bytes[index]);
            index += 1;
        } else if decoded <= u8::MAX as u32 {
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
    use crate::testkit::MockRunner;

    #[test]
    fn btrfs_subvolumes_share_one_df() {
        let runner = MockRunner::new();
        runner.on("findmnt", |args, _| {
            if args.get(2).map(String::as_str) == Some("TARGET") {
                CommandOutput::ok("/\n/home\n")
            } else {
                match args.get(2).map(String::as_str).unwrap_or("") {
                    "FSTYPE" => CommandOutput::ok("btrfs\n"),
                    "SOURCE" => CommandOutput::ok("/dev/mapper/data\n"),
                    "OPTIONS" => CommandOutput::ok("rw,subvol=/\n"),
                    _ => CommandOutput::ok(""),
                }
            }
        });
        runner.on("df", |_, _| {
            CommandOutput::ok(
                "Filesystem Size Used Avail Use% Mounted\n/dev/mapper/data 100G 40G 60G 40% /\n",
            )
        });
        runner.on("blkid", |_, _| CommandOutput::ok(""));
        let mounts = mounts_for(&runner, "/dev/mapper/data", true);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].df.as_ref().unwrap().used, "40G");
        assert_eq!(mounts[1].df.as_ref().unwrap().used, "40G");
    }

    #[test]
    fn non_btrfs_gets_per_mount_df() {
        let runner = MockRunner::new();
        runner.on("findmnt", |args, _| {
            match args.get(2).map(String::as_str).unwrap_or("") {
                "TARGET" => CommandOutput::ok("/data\n"),
                "FSTYPE" => CommandOutput::ok("ext4\n"),
                "SOURCE" => CommandOutput::ok("/dev/mapper/data\n"),
                "OPTIONS" => CommandOutput::ok("rw\n"),
                _ => CommandOutput::ok(""),
            }
        });
        runner.on("df", |_, _| {
            CommandOutput::ok("Size Used Avail Use%\n10G 2G 8G 20%\n")
        });
        runner.on("blkid", |_, _| CommandOutput::ok(""));
        let mounts = mounts_for(&runner, "/dev/mapper/data", true);
        assert_eq!(mounts[0].df.as_ref().unwrap().size, "10G");
        assert_eq!(mounts[0].df.as_ref().unwrap().percent, "20%");
    }

    #[test]
    fn parses_fstab_and_matches_volume() {
        let text = "\
# comment
UUID=abc / ext4 defaults 0 1
/dev/mapper/data /data xfs rw,noatime 0 2
/dev/sdz1 /mnt xfs defaults 0 2
";
        let entries = parse_fstab(text);
        assert_eq!(entries.len(), 3);
        let related = related_fstab(&entries, None, Some("abc"), Some("data"));
        assert_eq!(related.len(), 2);
        assert_eq!(related[0].target, "/");
        assert_eq!(related[1].target, "/data");
    }
}
