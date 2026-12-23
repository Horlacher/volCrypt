use std::collections::HashMap;
use std::sync::OnceLock;

use crate::backend::dmsetup;
use crate::backend::findmnt_df::MountInventory;
use crate::backend::lsblk::{self, BlockGraph};

use super::Context;

/// Per-inspect lazy cache of system-wide scans. Nothing is global or reused
/// across actions.
pub struct SystemSnapshot<'a> {
    ctx: &'a Context<'a>,
    lsblk_tree: OnceLock<Option<String>>,
    graph: OnceLock<Option<BlockGraph>>,
    mounts: OnceLock<Option<MountInventory>>,
    loop_files: OnceLock<HashMap<String, String>>,
    dm_names: OnceLock<Vec<String>>,
    lsblk_rows: OnceLock<Option<Vec<HashMap<String, String>>>>,
}

/// Preferred union of columns needed by the block graph and by inspect helpers.
const LSBLK_TREE_COLUMNS: &str =
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN,FSTYPE,UUID,LABEL,MODEL,SERIAL,WWN,PARTNAME,PARTLABEL,LOG-SEC,PHY-SEC,RO";

/// Fallback column sets when the preferred union is rejected by an older lsblk.
const LSBLK_TREE_FALLBACKS: &[&str] = &[
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN,FSTYPE,UUID,LABEL,MODEL,SERIAL,WWN,LOG-SEC,PHY-SEC,RO",
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN,FSTYPE,UUID,LABEL,MODEL,SERIAL,WWN,LOG-SEC,PHY-SEC",
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN,FSTYPE,UUID,LABEL,MODEL,SERIAL,WWN",
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN,FSTYPE,UUID,LABEL",
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN",
];

impl<'a> SystemSnapshot<'a> {
    pub fn new(ctx: &'a Context<'a>) -> Self {
        Self {
            ctx,
            lsblk_tree: OnceLock::new(),
            graph: OnceLock::new(),
            mounts: OnceLock::new(),
            loop_files: OnceLock::new(),
            dm_names: OnceLock::new(),
            lsblk_rows: OnceLock::new(),
        }
    }

    pub fn dm_names(&self) -> &[String] {
        self.dm_names
            .get_or_init(|| dmsetup::open_mappings(self.ctx.runner))
            .as_slice()
    }

    pub fn loop_files(&self) -> &HashMap<String, String> {
        self.loop_files
            .get_or_init(|| lsblk::loop_backing_files(self.ctx.runner))
    }

    /// Raw `lsblk -P` tree with the richest supported column set. `None` when lsblk fails.
    pub fn lsblk_tree(&self) -> Option<&str> {
        self.lsblk_tree
            .get_or_init(|| {
                let out = self
                    .ctx
                    .runner
                    .run("lsblk", &["-n", "-P", "-o", LSBLK_TREE_COLUMNS]);
                if out.success {
                    return Some(out.stdout);
                }
                // Degrade by dropping columns that older lsblk may not support,
                // keeping FSTYPE/MODEL/SERIAL/WWN whenever possible.
                for cols in LSBLK_TREE_FALLBACKS {
                    let out = self.ctx.runner.run("lsblk", &["-n", "-P", "-o", cols]);
                    if out.success {
                        return Some(out.stdout);
                    }
                }
                None
            })
            .as_deref()
    }

    pub fn graph(&self) -> Option<&BlockGraph> {
        self.graph
            .get_or_init(|| {
                self.lsblk_tree()
                    .map(|text| BlockGraph::from_text(text, self.ctx.fs))
            })
            .as_ref()
    }

    /// Mount inventory (findmnt + graph). Reuses the snapshot graph.
    pub fn mounts(&self) -> Option<&MountInventory> {
        self.mounts
            .get_or_init(|| {
                let graph = self.graph().cloned().unwrap_or_default();
                Some(MountInventory::from_graph(
                    self.ctx.runner,
                    self.ctx.fs,
                    graph,
                ))
            })
            .as_ref()
    }

    /// Devno for a mount source, following a symlink (`/dev/disk/by-uuid/...`)
    /// when the graph has no entry for the path itself.
    pub fn source_devno(&self, source: &str) -> Option<String> {
        crate::backend::findmnt_df::resolve_source_block_devno(self.graph()?, self.ctx.fs, source)
    }

    /// Parsed lsblk tree rows as key/value maps (for device index). None when unavailable.
    pub fn lsblk_rows(&self) -> Option<&[HashMap<String, String>]> {
        self.lsblk_rows
            .get_or_init(|| {
                let text = self.lsblk_tree()?;
                let mut rows = Vec::new();
                for line in text.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    rows.push(parse_lsblk_pairs(line));
                }
                Some(rows)
            })
            .as_deref()
    }

    /// Best-effort filesystem identity from the cached lsblk tree.
    ///
    /// Returns `Some` when the path is found in the tree and the FSTYPE column
    /// is present (even if empty => authoritative "no filesystem"). Returns
    /// `None` when the tree is unavailable, the path is not present, or the
    /// tree lacks FSTYPE info (degraded/minimal columns).
    pub fn fs_info_for_path(&self, path: &str) -> Option<crate::model::FsInfo> {
        let rows = self.lsblk_rows()?;
        let row = find_row_for_path(rows, path)?;
        let fstype = row.get("FSTYPE").cloned()?;
        Some(crate::model::FsInfo {
            fstype,
            uuid: row.get("UUID").cloned().filter(|s| !s.is_empty()),
            label: row.get("LABEL").cloned().filter(|s| !s.is_empty()),
        })
    }

    /// Backing-device attributes from the cached lsblk tree (no per-device spawn).
    ///
    /// Returns `Some` when the device is present in the tree and the tree carries
    /// backing-detail columns. Missing MODEL/SERIAL/WWN do not force a fallback.
    /// When a backing column is absent from a short-column tree, a single targeted
    /// lsblk probe fills the missing fields. Returns `None` when the tree is
    /// unavailable, the device is absent, or the tree has no backing-detail columns.
    pub fn backing_info_for(&self, device: &str) -> Option<crate::model::LsblkInfo> {
        let rows = self.lsblk_rows()?;
        let row = find_row_for_path(rows, device)?;
        // Minimal/degraded tree (no backing columns): let the per-device probe
        // handle it so its own degradation logic applies.
        let has_any_backing = row.contains_key("LOG-SEC")
            || row.contains_key("PHY-SEC")
            || row.contains_key("RO")
            || row.contains_key("PARTNAME")
            || row.contains_key("PARTLABEL");
        if !has_any_backing {
            return None;
        }
        const BACKING_COLS: &[&str] = &[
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
        ];
        let missing: Vec<&str> = BACKING_COLS
            .iter()
            .copied()
            .filter(|c| !row.contains_key(*c))
            .collect();
        let extra: HashMap<String, String> = if missing.is_empty() {
            HashMap::new()
        } else {
            // One targeted combined call. If it fails (unsupported column in the
            // set), fall back to the full per-device probe for exact semantics.
            let cols = missing.join(",");
            let out = if device.starts_with('-') {
                self.ctx
                    .runner
                    .run("lsblk", &["-n", "-P", "-o", &cols, "-d", "--", device])
            } else {
                self.ctx
                    .runner
                    .run("lsblk", &["-n", "-P", "-o", &cols, "-d", device])
            };
            if !out.success {
                return None;
            }
            out.stdout
                .lines()
                .next()
                .map(parse_lsblk_pairs)
                .unwrap_or_default()
        };
        let get = |key: &str| -> Option<String> {
            row.get(key)
                .cloned()
                .or_else(|| extra.get(key).cloned())
                .filter(|v| !v.is_empty())
        };
        let ro = row.get("RO").cloned().or_else(|| extra.get("RO").cloned());
        let mut info = crate::model::LsblkInfo {
            model: get("MODEL"),
            size: get("SIZE"),
            logical_sector: get("LOG-SEC").and_then(|v| v.parse().ok()),
            physical_sector: get("PHY-SEC").and_then(|v| v.parse().ok()),
            read_only: ro.as_deref() == Some("1"),
            partname: get("PARTNAME"),
            partlabel: get("PARTLABEL"),
            pkname: get("PKNAME"),
            serial: get("SERIAL"),
            wwn: get("WWN"),
        };
        let mut visited: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut parent = info.pkname.clone();
        for _ in 0..4 {
            if info.model.is_some() && info.serial.is_some() && info.wwn.is_some() {
                break;
            }
            let Some(pkname) = parent.take() else { break };
            if pkname.is_empty() || !visited.insert(pkname.clone()) {
                break;
            }
            let Some(parent_row) = rows.iter().find(|r| {
                r.get("KNAME").map(String::as_str) == Some(pkname.as_str())
                    || r.get("NAME").map(String::as_str) == Some(pkname.as_str())
            }) else {
                // Ancestor not in tree: probe it directly (bounded) instead of
                // returning a model-less Some that diverges from backing_info().
                let parent_path = format!("/dev/{pkname}");
                let Some(parent_line) = lsblk::lsblk_pair_fields(
                    self.ctx.runner,
                    &parent_path,
                    &["MODEL", "SERIAL", "WWN", "PKNAME"],
                ) else {
                    break;
                };
                if info.model.is_none() {
                    info.model = Some(lsblk::lsblk_pair_value(&parent_line, "MODEL"))
                        .filter(|v| !v.is_empty());
                }
                if info.serial.is_none() {
                    info.serial = Some(lsblk::lsblk_pair_value(&parent_line, "SERIAL"))
                        .filter(|v| !v.is_empty());
                }
                if info.wwn.is_none() {
                    info.wwn = Some(lsblk::lsblk_pair_value(&parent_line, "WWN"))
                        .filter(|v| !v.is_empty());
                }
                parent =
                    Some(lsblk::lsblk_pair_value(&parent_line, "PKNAME")).filter(|v| !v.is_empty());
                continue;
            };
            if info.model.is_none() {
                info.model = parent_row.get("MODEL").cloned().filter(|v| !v.is_empty());
            }
            if info.serial.is_none() {
                info.serial = parent_row.get("SERIAL").cloned().filter(|v| !v.is_empty());
            }
            if info.wwn.is_none() {
                info.wwn = parent_row.get("WWN").cloned().filter(|v| !v.is_empty());
            }
            parent = parent_row.get("PKNAME").cloned().filter(|v| !v.is_empty());
        }
        Some(info)
    }
}

fn row_kname(row: &HashMap<String, String>) -> &str {
    row.get("KNAME").map(String::as_str).unwrap_or("")
}

fn find_row_for_path<'a>(
    rows: &'a [HashMap<String, String>],
    path: &str,
) -> Option<&'a HashMap<String, String>> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mapper = path.strip_prefix("/dev/mapper/").unwrap_or(name);
    // /dev/<vg>/<lv> -> LVM dm-name form (dashes doubled inside components).
    let vg_lv = path.strip_prefix("/dev/").and_then(|rest| {
        let (vg, lv) = rest.split_once('/')?;
        if vg.is_empty() || lv.is_empty() || lv.contains('/') {
            return None;
        }
        Some(crate::backend::lvm::dm_name(vg, lv))
    });
    let matches = |r: &HashMap<String, String>| {
        let rname = r.get("NAME").map(String::as_str).unwrap_or("");
        let rkname = r.get("KNAME").map(String::as_str).unwrap_or("");
        rname == name
            || rkname == name
            || rname == mapper
            || vg_lv.as_deref() == Some(rname)
            || vg_lv.as_deref() == Some(rkname)
    };
    // A dm mapper can share its NAME with the partition it was opened from
    // (`cryptsetup open /dev/nvme0n1p8 nvme0n1p8`): both rows carry
    // NAME="nvme0n1p8". /dev/mapper/<name> is always the dm device, while a
    // plain /dev/<name> path is the kernel device, so disambiguate by KNAME
    // before falling back to tree order.
    if path.starts_with("/dev/mapper/") {
        if let Some(row) = rows
            .iter()
            .find(|r| matches(r) && row_kname(r).starts_with("dm-"))
        {
            return Some(row);
        }
    } else if let Some(row) = rows.iter().find(|r| matches(r) && row_kname(r) == name) {
        return Some(row);
    }
    if let Some(vg_lv) = vg_lv.as_deref() {
        if let Some(row) = rows.iter().find(|r| {
            let rname = r.get("NAME").map(String::as_str).unwrap_or("");
            rname == vg_lv || row_kname(r) == vg_lv
        }) {
            return Some(row);
        }
    }
    rows.iter().find(|r| matches(r))
}

fn parse_lsblk_pairs(line: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = line;
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace());
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = &rest[..eq];
        let after_eq = &rest[eq + 1..];
        if !after_eq.starts_with('"') {
            rest = after_eq;
            continue;
        }
        let value_start = &after_eq[1..];
        let (value, next) = match value_start.find('"') {
            Some(end) => (&value_start[..end], &value_start[end + 1..]),
            None => (value_start, ""),
        };
        // Consume the whole field even for an unrecognized key: advancing one
        // byte would re-parse its tail (FOO_NAME -> NAME).
        if !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == ':')
        {
            out.insert(key.to_string(), value.to_string());
        }
        rest = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn find_row_for_path_matches_lv_devfs_alias() {
        let mut row = HashMap::new();
        row.insert("NAME".into(), "vg0-root".into());
        row.insert("KNAME".into(), "dm-3".into());
        row.insert("TYPE".into(), "lvm".into());
        row.insert("FSTYPE".into(), "ext4".into());
        let rows = vec![row];
        let found = find_row_for_path(&rows, "/dev/vg0/root").expect("alias");
        assert_eq!(found.get("NAME").map(String::as_str), Some("vg0-root"));
        let found = find_row_for_path(&rows, "/dev/mapper/vg0-root").expect("mapper");
        assert_eq!(found.get("NAME").map(String::as_str), Some("vg0-root"));
        let found = find_row_for_path(&rows, "/dev/dm-3").expect("kname");
        assert_eq!(found.get("NAME").map(String::as_str), Some("vg0-root"));
    }

    #[test]
    fn find_row_for_path_matches_dashed_vg_lv_names() {
        let mut row = HashMap::new();
        row.insert("NAME".into(), "my--vg-data--1".into());
        row.insert("KNAME".into(), "dm-5".into());
        row.insert("TYPE".into(), "lvm".into());
        row.insert("FSTYPE".into(), "xfs".into());
        let rows = vec![row];
        let found = find_row_for_path(&rows, "/dev/my-vg/data-1").expect("dashed alias");
        assert_eq!(
            found.get("NAME").map(String::as_str),
            Some("my--vg-data--1")
        );
    }

    #[test]
    fn find_row_for_path_prefers_the_dm_mapper_over_a_same_named_partition() {
        let row = |name: &str, kname: &str, fstype: &str| {
            let mut row = HashMap::new();
            row.insert("NAME".into(), name.to_string());
            row.insert("KNAME".into(), kname.to_string());
            row.insert("FSTYPE".into(), fstype.to_string());
            row
        };
        // `cryptsetup open /dev/nvme0n1p8 nvme0n1p8`: the container partition
        // and the dm mapper share NAME; only the mapper holds the btrfs.
        let rows = vec![
            row("nvme0n1p8", "nvme0n1p8", "crypto_LUKS"),
            row("nvme0n1p8", "dm-0", "btrfs"),
        ];
        let found = find_row_for_path(&rows, "/dev/mapper/nvme0n1p8").expect("mapper row");
        assert_eq!(found.get("FSTYPE").map(String::as_str), Some("btrfs"));
        let found = find_row_for_path(&rows, "/dev/nvme0n1p8").expect("partition row");
        assert_eq!(found.get("FSTYPE").map(String::as_str), Some("crypto_LUKS"));
    }

    #[test]
    fn parse_lsblk_pairs_does_not_match_keys_inside_other_keys() {
        let line =
            r#"PKNAME="sda" PARTNAME="p1" PARTLABEL="System" FSTYPE="" SIZE="10G" MAJ:MIN="8:1""#;
        let row = parse_lsblk_pairs(line);
        assert_eq!(row.get("PKNAME").map(String::as_str), Some("sda"));
        assert_eq!(row.get("PARTNAME").map(String::as_str), Some("p1"));
        assert_eq!(row.get("PARTLABEL").map(String::as_str), Some("System"));
        assert_eq!(row.get("FSTYPE").map(String::as_str), Some(""));
        assert_eq!(row.get("SIZE").map(String::as_str), Some("10G"));
        assert_eq!(row.get("MAJ:MIN").map(String::as_str), Some("8:1"));
        assert!(!row.contains_key("KNAME"));
        assert!(!row.contains_key("NAME"));
        assert!(!row.contains_key("LABEL"));
    }

    #[test]
    fn parse_lsblk_pairs_keeps_spaces_and_equals_in_values() {
        let line = r#"NAME="sda" LABEL="My Disk" UUID="a=b c" FSTYPE="""#;
        let row = parse_lsblk_pairs(line);
        assert_eq!(row.get("LABEL").map(String::as_str), Some("My Disk"));
        assert_eq!(row.get("UUID").map(String::as_str), Some("a=b c"));
        assert_eq!(row.get("FSTYPE").map(String::as_str), Some(""));
    }

    #[test]
    fn parse_lsblk_pairs_skips_unknown_keys_without_synthesizing_suffixes() {
        let line = r#"NAME="sda" FOO_NAME="spurious" ID_FS_TYPE="ext4""#;
        let row = parse_lsblk_pairs(line);
        assert_eq!(row.get("NAME").map(String::as_str), Some("sda"));
        assert!(!row.contains_key("TYPE"));
        assert_eq!(row.len(), 1, "{row:?}");
    }

    #[test]
    fn lsblk_tree_falls_back_when_union_columns_unsupported() {
        let runner = MockRunner::new();
        let fs = FakeFs::new();
        runner.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            if cols.contains("PARTNAME") {
                return CommandOutput::fail(1, "lsblk: unknown column: PARTNAME");
            }
            if cols.contains("FSTYPE") {
                return CommandOutput::ok(
                    "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"8:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MODEL=\"Disk\" SERIAL=\"S1\" WWN=\"\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\"\n",
                );
            }
            CommandOutput::ok(
                "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"8:0\"\n",
            )
        });
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        let ctx = crate::gather::Context::new(&runner, &fs);
        let snap = SystemSnapshot::new(&ctx);
        let rows = snap.lsblk_rows().expect("rows");
        assert!(rows[0].contains_key("FSTYPE"));
        assert_eq!(rows[0].get("MODEL").map(String::as_str), Some("Disk"));
        // Found-with-empty-FSTYPE is authoritative "no fs".
        let fs_info = snap.fs_info_for_path("/dev/sda").expect("path present");
        assert_eq!(fs_info.fstype, "");
    }

    #[test]
    fn backing_info_for_rich_tree_makes_no_extra_lsblk_calls() {
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1");
        runner.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            if cols == LSBLK_TREE_COLUMNS {
                return CommandOutput::ok(
                    "NAME=\"sda1\" KNAME=\"sda1\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"10G\" MAJ:MIN=\"8:1\" FSTYPE=\"crypto_LUKS\" UUID=\"u1\" LABEL=\"\" MODEL=\"\" SERIAL=\"\" WWN=\"\" PARTNAME=\"p1\" PARTLABEL=\"\" LOG-SEC=\"512\" PHY-SEC=\"4096\" RO=\"0\"\n\
                     NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MODEL=\"Samsung\" SERIAL=\"S1\" WWN=\"W1\" PARTNAME=\"\" PARTLABEL=\"\" LOG-SEC=\"512\" PHY-SEC=\"4096\" RO=\"0\"\n",
                );
            }
            CommandOutput::fail(1, "unexpected lsblk call")
        });
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        let ctx = crate::gather::Context::new(&runner, &fs);
        let snap = SystemSnapshot::new(&ctx);
        let info = snap.backing_info_for("/dev/sda1").expect("info");
        assert_eq!(info.model.as_deref(), Some("Samsung"));
        assert_eq!(info.serial.as_deref(), Some("S1"));
        assert_eq!(info.wwn.as_deref(), Some("W1"));
        assert_eq!(info.logical_sector, Some(512));
        assert_eq!(info.physical_sector, Some(4096));
        assert_eq!(info.partname.as_deref(), Some("p1"));
        assert!(!info.read_only);
        let lsblk_calls = runner.calls_for("lsblk");
        assert_eq!(lsblk_calls.len(), 1, "lsblk calls: {lsblk_calls:?}");
    }

    #[test]
    fn backing_info_for_short_column_tree_merges_missing_fields() {
        // Tree lacks RO/PARTNAME/PARTLABEL (fallback set 2). A single targeted
        // combined call fills the missing columns.
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1").with_block("/dev/sda");
        runner.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            let is_tree = !args.iter().any(|a| a == "-d");
            if is_tree {
                if cols.contains("PARTNAME") || cols.contains("RO") {
                    return CommandOutput::fail(1, "lsblk: unknown column");
                }
                if cols.contains("LOG-SEC") {
                    return CommandOutput::ok(
                        "NAME=\"sda1\" KNAME=\"sda1\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"10G\" MAJ:MIN=\"8:1\" FSTYPE=\"crypto_LUKS\" UUID=\"u1\" LABEL=\"\" MODEL=\"\" SERIAL=\"\" WWN=\"\" LOG-SEC=\"512\" PHY-SEC=\"4096\"\n\
                         NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MODEL=\"Samsung\" SERIAL=\"S1\" WWN=\"W1\" LOG-SEC=\"512\" PHY-SEC=\"4096\"\n",
                    );
                }
                return CommandOutput::fail(1, "unsupported");
            }
            // Targeted per-device missing-column call from backing_info_for.
            if cols == "RO,PARTNAME,PARTLABEL" {
                let dev = args.last().map(String::as_str).unwrap_or("");
                if dev == "/dev/sda1" {
                    return CommandOutput::ok(
                        "RO=\"1\" PARTNAME=\"p1\" PARTLABEL=\"System\"\n",
                    );
                }
            }
            CommandOutput::fail(1, "unexpected")
        });
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        let ctx = crate::gather::Context::new(&runner, &fs);
        let snap = SystemSnapshot::new(&ctx);
        let got = snap.backing_info_for("/dev/sda1").expect("info");

        // Oracle: lsblk::backing_info on a runner that serves the same values
        // via per-column degradation (combined fails, individuals succeed).
        let runner2 = MockRunner::new();
        runner2.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            let dev = args.last().map(String::as_str).unwrap_or("");
            // Combined 10-col device call fails (unsupported PARTNAME in set).
            if cols.contains(',') && cols.contains("PARTNAME") {
                return CommandOutput::fail(1, "lsblk: unknown column");
            }
            // Ancestor combined call succeeds.
            if cols == "MODEL,SERIAL,WWN,PKNAME" && dev == "/dev/sda" {
                return CommandOutput::ok(
                    "MODEL=\"Samsung\" SERIAL=\"S1\" WWN=\"W1\" PKNAME=\"\"\n",
                );
            }
            let (sda1, sda) = match cols {
                "MODEL" => ("", "Samsung"),
                "SIZE" => ("10G", "100G"),
                "LOG-SEC" => ("512", "512"),
                "PHY-SEC" => ("4096", "4096"),
                "RO" => ("1", "0"),
                "PARTNAME" => ("p1", ""),
                "PARTLABEL" => ("System", ""),
                "PKNAME" => ("sda", ""),
                "SERIAL" => ("", "S1"),
                "WWN" => ("", "W1"),
                _ => return CommandOutput::fail(1, format!("unexpected cols={cols} dev={dev}")),
            };
            let val = if dev == "/dev/sda1" { sda1 } else { sda };
            CommandOutput::ok(format!("{cols}=\"{val}\"\n"))
        });
        let expected = crate::backend::lsblk::backing_info(&runner2, &fs, "/dev/sda1");
        assert_eq!(got, expected);

        let lsblk_calls = runner.calls_for("lsblk");
        let targeted: Vec<_> = lsblk_calls
            .iter()
            .filter(|c| c.args.iter().any(|a| a == "-d"))
            .collect();
        assert_eq!(targeted.len(), 1, "targeted lsblk calls: {targeted:?}");
    }

    #[test]
    fn backing_info_for_minimal_tree_returns_none() {
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1");
        runner.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            // Only the minimal fallback (no backing-detail columns) succeeds.
            if cols == "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN" {
                return CommandOutput::ok(
                    "NAME=\"sda1\" KNAME=\"sda1\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"10G\" MAJ:MIN=\"8:1\"\n",
                );
            }
            CommandOutput::fail(1, "unsupported")
        });
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        let ctx = crate::gather::Context::new(&runner, &fs);
        let snap = SystemSnapshot::new(&ctx);
        assert!(snap.backing_info_for("/dev/sda1").is_none());
    }

    #[test]
    fn backing_info_for_ancestor_missing_from_tree_probes_ancestor() {
        // Tree has the partition but not the parent disk row.
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1").with_block("/dev/sda");
        runner.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            let is_tree = !args.iter().any(|a| a == "-d");
            let dev = args.last().map(String::as_str).unwrap_or("");
            if is_tree {
                if cols == LSBLK_TREE_COLUMNS {
                    return CommandOutput::ok(
                        "NAME=\"sda1\" KNAME=\"sda1\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"10G\" MAJ:MIN=\"8:1\" FSTYPE=\"crypto_LUKS\" UUID=\"u1\" LABEL=\"\" MODEL=\"\" SERIAL=\"\" WWN=\"\" PARTNAME=\"p1\" PARTLABEL=\"\" LOG-SEC=\"512\" PHY-SEC=\"4096\" RO=\"0\"\n",
                    );
                }
                return CommandOutput::fail(1, "nope");
            }
            // Ancestor probe (single call from backing_info_for).
            if dev == "/dev/sda" && cols.contains("MODEL") {
                return CommandOutput::ok(
                    "MODEL=\"Samsung\" SERIAL=\"S1\" WWN=\"W1\" PKNAME=\"\"\n",
                );
            }
            CommandOutput::fail(1, "unexpected")
        });
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
        let ctx = crate::gather::Context::new(&runner, &fs);
        let snap = SystemSnapshot::new(&ctx);
        let got = snap.backing_info_for("/dev/sda1").expect("info");

        let runner2 = MockRunner::new();
        runner2.on("lsblk", |args, _| {
            let cols = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            let dev = args.last().map(String::as_str).unwrap_or("");
            if cols.contains(',') {
                if dev == "/dev/sda1" {
                    return CommandOutput::ok("MODEL=\"\" SIZE=\"10G\" LOG-SEC=\"512\" PHY-SEC=\"4096\" RO=\"0\" PARTNAME=\"p1\" PARTLABEL=\"\" PKNAME=\"sda\" SERIAL=\"\" WWN=\"\"\n");
                }
                if dev == "/dev/sda" {
                    return CommandOutput::ok("MODEL=\"Samsung\" SERIAL=\"S1\" WWN=\"W1\" PKNAME=\"\"\n");
                }
            }
            CommandOutput::fail(1, "unexpected")
        });
        let expected = crate::backend::lsblk::backing_info(&runner2, &fs, "/dev/sda1");
        assert_eq!(got, expected);
        let lsblk_calls = runner.calls_for("lsblk");
        assert_eq!(lsblk_calls.len(), 2, "lsblk calls: {lsblk_calls:?}");
    }
}
