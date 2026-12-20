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
    /// Returns `None` when the tree is unavailable, the device is absent, or the
    /// tree lacks backing-detail columns (degraded/minimal tree).
    pub fn backing_info_for(&self, device: &str) -> Option<crate::model::LsblkInfo> {
        let rows = self.lsblk_rows()?;
        let row = find_row_for_path(rows, device)?;
        // Minimal/degraded tree (no backing columns): let the per-device probe
        // handle it so its own degradation logic applies.
        if !row.contains_key("LOG-SEC") && !row.contains_key("PHY-SEC") && !row.contains_key("RO") {
            return None;
        }
        let mut info = crate::model::LsblkInfo {
            model: row.get("MODEL").cloned().filter(|v| !v.is_empty()),
            size: row.get("SIZE").cloned().filter(|v| !v.is_empty()),
            logical_sector: row.get("LOG-SEC").and_then(|v| v.parse().ok()),
            physical_sector: row.get("PHY-SEC").and_then(|v| v.parse().ok()),
            read_only: row.get("RO").map(String::as_str) == Some("1"),
            partname: row.get("PARTNAME").cloned().filter(|v| !v.is_empty()),
            partlabel: row.get("PARTLABEL").cloned().filter(|v| !v.is_empty()),
            pkname: row.get("PKNAME").cloned().filter(|v| !v.is_empty()),
            serial: row.get("SERIAL").cloned().filter(|v| !v.is_empty()),
            wwn: row.get("WWN").cloned().filter(|v| !v.is_empty()),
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
                break;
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
    rows.iter().find(|r| {
        let rname = r.get("NAME").map(String::as_str).unwrap_or("");
        let rkname = r.get("KNAME").map(String::as_str).unwrap_or("");
        rname == name
            || rkname == name
            || rname == mapper
            || vg_lv.as_deref() == Some(rname)
            || vg_lv.as_deref() == Some(rkname)
    })
}

fn parse_lsblk_pairs(line: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    // Reuse the existing pair parser by probing known keys. Insert when the
    // key is present in the line (even if empty) so callers can distinguish
    // "present but empty" from "column not in this tree".
    for key in LSBLK_TREE_COLUMNS.split(',') {
        let needle = format!("{key}=\"");
        if line.contains(&needle) {
            out.insert(key.to_string(), lsblk::lsblk_pair_value(line, key));
        }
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
}
