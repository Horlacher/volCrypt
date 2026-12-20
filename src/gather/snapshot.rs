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
}

/// Union of columns needed by the block graph and by inspect helpers.
const LSBLK_TREE_COLUMNS: &str =
    "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN,FSTYPE,UUID,LABEL,MODEL,SERIAL,WWN,PARTNAME,PARTLABEL,LOG-SEC,PHY-SEC,RO";

impl<'a> SystemSnapshot<'a> {
    pub fn new(ctx: &'a Context<'a>) -> Self {
        Self {
            ctx,
            lsblk_tree: OnceLock::new(),
            graph: OnceLock::new(),
            mounts: OnceLock::new(),
            loop_files: OnceLock::new(),
            dm_names: OnceLock::new(),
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

    /// Raw `lsblk -P` tree with the union column set. `None` when lsblk fails.
    pub fn lsblk_tree(&self) -> Option<&str> {
        self.lsblk_tree
            .get_or_init(|| {
                let out = self
                    .ctx
                    .runner
                    .run("lsblk", &["-n", "-P", "-o", LSBLK_TREE_COLUMNS]);
                if out.success {
                    Some(out.stdout)
                } else {
                    // Degrade: try the minimal graph columns so the graph still works.
                    let out = self.ctx.runner.run(
                        "lsblk",
                        &["-n", "-P", "-o", "NAME,KNAME,TYPE,PKNAME,SIZE,MAJ:MIN"],
                    );
                    out.success.then_some(out.stdout)
                }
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
    pub fn lsblk_rows(&self) -> Option<Vec<HashMap<String, String>>> {
        let text = self.lsblk_tree()?;
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            rows.push(parse_lsblk_pairs(line));
        }
        Some(rows)
    }
}

fn parse_lsblk_pairs(line: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    // Reuse the existing pair parser by probing known keys.
    for key in LSBLK_TREE_COLUMNS.split(',') {
        let value = lsblk::lsblk_pair_value(line, key);
        if !value.is_empty() {
            out.insert(key.to_string(), value);
        }
    }
    out
}
