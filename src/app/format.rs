use std::path::PathBuf;

use crate::actions::{FormatOptions, LuksVersion};
use crate::backend::lsblk;
use crate::benchmark;
use crate::gather::Context;

pub const FORMAT_PAGE_ROWS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockKind {
    Disk,
    Partition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatTarget {
    Block {
        path: String,
        kind: BlockKind,
    },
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

    /// Base name for a generated keyfile of this target.
    pub fn keyfile_name(&self) -> String {
        match self {
            FormatTarget::Block { path, .. } => {
                path.rsplit('/').next().unwrap_or("volume").to_string()
            }
            FormatTarget::File { path, .. } => path
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_else(|| "volume".to_string()),
        }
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

/// Guard reasons for a format target.
///
/// For disks, `child_paths` should contain the target's child partition paths.
/// For files, the path is resolved and attached loop devices are guarded too.
pub fn format_target_guard_reasons(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    target: &FormatTarget,
    child_paths: &[String],
) -> Vec<String> {
    let mut reasons = Vec::new();
    match target {
        FormatTarget::Block { path, kind } => {
            if matches!(kind, BlockKind::Disk) {
                reasons.extend(crate::actions::format_disk_guard_reasons(
                    runner,
                    fs,
                    path,
                    child_paths,
                ));
            } else {
                reasons.extend(crate::actions::format_device_guard_reasons(
                    runner, fs, path,
                ));
            }
        }
        FormatTarget::File { path, exists, .. } => {
            // Real metadata wins over the flag captured when the file was
            // picked, so a file deleted since then is guarded here, before
            // the confirmation token. The trait probe covers paths the
            // real filesystem cannot see (test doubles).
            let path_str = path.display().to_string();
            let std_meta = std::fs::metadata(path).ok();
            let exists_now = match &std_meta {
                Some(_) => true,
                None => fs.path_exists(&path_str) || fs.is_regular_file(&path_str),
            };
            // A picked path with `exists: false` is a pending creation: the
            // file is created only after confirmation, so its absence is
            // not a guard reason (and there is no loop attachment to check).
            let pending_creation = !exists_now && !*exists && !path.as_os_str().is_empty();
            // A pending creation's parent is validated as a hard error at
            // options submit, and creation re-checks it after confirmation.
            if !pending_creation {
                if !exists_now {
                    if *exists {
                        reasons.push("file does not exist".into());
                    } else {
                        reasons.push("file does not exist (creation not available yet)".into());
                    }
                } else if std_meta.as_ref().is_some_and(|meta| !meta.is_file()) {
                    reasons.push(format!("{} is not a regular file", path.display()));
                }
            }
            if exists_now && !path.as_os_str().is_empty() {
                // Shared device guards cover LUKS-header and loop-attachment
                // reasons (including open-mapper backing checks).
                reasons.extend(crate::actions::format_device_guard_reasons(
                    runner, fs, &path_str,
                ));
            }
            // Existing files are covered by the shared fail-closed losetup
            // check above; keep it here only for a picked file that has
            // since vanished, so the shared guard's regular-file check
            // cannot run.
            if !pending_creation && !exists_now && !path.as_os_str().is_empty() {
                let resolved = fs.resolve_link(&path_str).unwrap_or(path_str.clone());
                let losetup = runner.run("losetup", &["-j", &resolved]);
                if !losetup.success {
                    reasons.push("cannot check loop attachment (losetup failed)".into());
                }
            }
        }
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

/// Child partition paths for a disk target, using PKNAME when available.
pub fn disk_child_paths(disk_path: &str, rows: &[TargetRow]) -> Vec<String> {
    let blocks: Vec<lsblk::BlockTarget> = rows
        .iter()
        .filter_map(|row| match &row.target {
            FormatTarget::Block {
                path,
                kind: BlockKind::Partition,
            } => Some(lsblk::BlockTarget {
                path: path.clone(),
                kind: lsblk::BlockTargetKind::Partition,
                size: row.size.clone(),
                pkname: row.pkname.clone(),
            }),
            _ => None,
        })
        .collect();
    lsblk::disk_child_paths(disk_path, &blocks)
}

/// Child partition paths for a disk target discovered from a fresh lsblk scan.
pub fn disk_child_paths_from_scan(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    disk_path: &str,
) -> Vec<String> {
    let blocks = lsblk::list_format_targets(runner, fs);
    lsblk::disk_child_paths(disk_path, &blocks)
}

/// Probe one format target for identity and guard warnings.
///
/// This is the shared work used by the synchronous wrapper and the background
/// probe worker. It performs command/FS work and must not touch the terminal.
pub(in crate::app) fn probe_format_target_work(
    ctx: &Context<'_>,
    target: &FormatTarget,
    child_paths: &[String],
) -> (Option<String>, Vec<String>) {
    match target {
        FormatTarget::Block { path, .. } => {
            let identity = crate::backend::lsblk::fs_identity(ctx.runner, path).map(|info| {
                let mut parts = vec![info.fstype];
                if let Some(label) = info.label.filter(|v| !v.is_empty()) {
                    parts.push(format!("label={label}"));
                }
                if let Some(uuid) = info.uuid.filter(|v| !v.is_empty()) {
                    parts.push(format!("uuid={uuid}"));
                }
                parts.join(" ")
            });
            let warnings = format_target_guard_reasons(ctx.runner, ctx.fs, target, child_paths);
            (identity, warnings)
        }
        FormatTarget::File { path, exists, .. } => {
            let identity = if *exists {
                let path_str = path.display().to_string();
                crate::backend::lsblk::fs_identity(ctx.runner, &path_str).map(|info| info.fstype)
            } else {
                None
            };
            let warnings = format_target_guard_reasons(ctx.runner, ctx.fs, target, &[]);
            (identity, warnings)
        }
    }
}

/// Short confirmation token for a guarded target.
pub fn guard_confirmation_token(target: &FormatTarget) -> String {
    match target {
        FormatTarget::Block { path, .. } => path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(path)
            .to_string(),
        FormatTarget::File { path, .. } => path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .to_string(),
    }
}
