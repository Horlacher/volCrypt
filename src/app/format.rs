use std::path::PathBuf;

use crate::actions::{FormatOptions, LuksVersion};
use crate::backend::lsblk;
use crate::benchmark;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockKind {
    Disk,
    Partition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatTarget {
    Block { path: String, kind: BlockKind },
    File {
        path: PathBuf,
        exists: bool,
        size_bytes: Option<u64>,
    },
}

impl FormatTarget {
    pub fn display_path(&self) -> String {
        match self {
            FormatTarget::Block { path, .. } => path.clone(),
            FormatTarget::File { path, .. } => path.display().to_string(),
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            FormatTarget::Block {
                kind: BlockKind::Disk,
                ..
            } => "disk",
            FormatTarget::Block {
                kind: BlockKind::Partition,
                ..
            } => "partition",
            FormatTarget::File { .. } => "file",
        }
    }

    pub fn is_block(&self) -> bool {
        matches!(self, FormatTarget::Block { .. })
    }
}

#[derive(Debug, Clone)]
pub struct TargetRow {
    pub target: FormatTarget,
    /// Size shown in the list, e.g. "32G".
    pub size: Option<String>,
    /// fs/LUKS/partition identity, filled for the selected row.
    pub identity: Option<String>,
    /// Guard reasons, filled for the selected row.
    pub warnings: Vec<String>,
    /// Whether identity/warnings have been probed.
    pub probed: bool,
    /// Parent kernel name for partitions (from lsblk PKNAME).
    pub pkname: Option<String>,
}

impl TargetRow {
    pub fn from_block(block: lsblk::BlockTarget) -> Self {
        let kind = match block.kind {
            lsblk::BlockTargetKind::Disk => BlockKind::Disk,
            lsblk::BlockTargetKind::Partition => BlockKind::Partition,
        };
        Self {
            target: FormatTarget::Block {
                path: block.path,
                kind,
            },
            size: block.size,
            identity: None,
            warnings: Vec::new(),
            probed: false,
            pkname: block.pkname,
        }
    }

    pub fn file_picker() -> Self {
        Self {
            target: FormatTarget::File {
                path: PathBuf::new(),
                exists: false,
                size_bytes: None,
            },
            size: None,
            identity: None,
            warnings: Vec::new(),
            probed: true,
            pkname: None,
        }
    }

    pub fn is_file_picker(&self) -> bool {
        matches!(
            &self.target,
            FormatTarget::File { path, .. } if path.as_os_str().is_empty()
        )
    }
}

#[derive(Debug, Clone)]
pub struct FormatState {
    pub targets: Vec<TargetRow>,
    pub selected: usize,
    pub version: LuksVersion,
    pub options: FormatOptions,
    pub recommendation: Option<benchmark::Recommendation>,
    pub benchmark: Option<benchmark::Benchmark>,
    pub error: Option<String>,
    /// Selected target snapshot used by options/confirm.
    pub target: Option<FormatTarget>,
}

impl FormatState {
    pub fn selected_row(&self) -> Option<&TargetRow> {
        self.targets.get(self.selected)
    }

    pub fn selected_row_mut(&mut self) -> Option<&mut TargetRow> {
        self.targets.get_mut(self.selected)
    }
}
