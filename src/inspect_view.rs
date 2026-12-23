//! Section/row content model for Inspect (view-only, not serialized).

use std::collections::{BTreeMap, BTreeSet};

use crossterm::event::KeyCode;
use unicode_width::UnicodeWidthStr;

use crate::app::ActionItem;
use crate::model::{
    AvailableMount, DfUsage, FstabRef, HeaderProbe, InspectReport, MountPoint, OpenState, Severity,
    StackKind, VolumeFormat, WarningIndicator,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    Identity,
    Container,
    Encryption,
    Storage,
    Diagnostics,
}

impl Group {
    pub fn label(self) -> &'static str {
        match self {
            Group::Identity => "Volume",
            Group::Container => "Container",
            Group::Encryption => "Encryption Volume",
            Group::Storage => "Storage contents",
            Group::Diagnostics => "Diagnostics",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SectionId {
    Overview,
    Stack,
    Container,
    Filesystem,
    Findings,
    VolumeHeader,
    KeySlots,
    Tokens,
    HardwareSources,
    Crypttab,
    Lvm,
    Fstab,
}

pub const INSPECT_PAGE_ROWS: usize = 10;

/// Indent before a row's selection marker, shared by renderer and column budget.
pub const ROW_INDENT: usize = 3;
/// Width of the selection marker column.
pub const MARKER_W: usize = 2;

#[derive(Clone, Copy)]
enum Align {
    Left,
    Right,
}

/// Fit `text` into exactly `width` cells, truncating with `…` when needed.
fn pad_cell(text: &str, width: usize, align: Align) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    let text_width = UnicodeWidthStr::width(text);
    if text_width > width {
        for ch in text.chars() {
            let w = UnicodeWidthStr::width(ch.to_string().as_str());
            if used + w + 1 > width {
                break;
            }
            out.push(ch);
            used += w;
        }
        if width > used {
            out.push('…');
            used += UnicodeWidthStr::width("…");
        }
        while used < width {
            out.push(' ');
            used += 1;
        }
        return out;
    }
    let pad = width.saturating_sub(text_width);
    match align {
        Align::Left => {
            out.push_str(text);
            out.push_str(&" ".repeat(pad));
        }
        Align::Right => {
            out.push_str(&" ".repeat(pad));
            out.push_str(text);
        }
    }
    out
}

pub const SECTION_ORDER: [SectionId; 12] = [
    SectionId::Overview,
    SectionId::Stack,
    SectionId::Findings,
    SectionId::Container,
    SectionId::VolumeHeader,
    SectionId::KeySlots,
    SectionId::Tokens,
    SectionId::HardwareSources,
    SectionId::Crypttab,
    SectionId::Lvm,
    SectionId::Filesystem,
    SectionId::Fstab,
];

impl SectionId {
    pub fn title(self) -> &'static str {
        match self {
            SectionId::Overview => "Overview",
            SectionId::Stack => "Stack",
            SectionId::Container => "Container",
            SectionId::Filesystem => "Filesystem",
            SectionId::Findings => "Findings",
            SectionId::VolumeHeader => "Volume header",
            SectionId::KeySlots => "Key slots",
            SectionId::Tokens => "Tokens",
            SectionId::HardwareSources => "Hardware sources",
            SectionId::Crypttab => "crypttab",
            SectionId::Lvm => "LVM",
            SectionId::Fstab => "fstab",
        }
    }

    pub fn group(self) -> Group {
        match self {
            SectionId::Overview | SectionId::Stack | SectionId::Findings => Group::Identity,
            SectionId::Container => Group::Container,
            SectionId::VolumeHeader
            | SectionId::KeySlots
            | SectionId::Tokens
            | SectionId::HardwareSources
            | SectionId::Crypttab => Group::Encryption,
            SectionId::Lvm | SectionId::Filesystem | SectionId::Fstab => Group::Storage,
        }
    }

    pub fn default_open(self) -> bool {
        matches!(
            self,
            SectionId::Overview | SectionId::Stack | SectionId::Filesystem | SectionId::Findings
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    pub text: String,
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
}

impl Value {
    pub fn text(&self) -> &str {
        match self {
            Value::Text(text) => text,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    None,
    Bullet,
    Warn,
    Ok,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectAction {
    Volume(ActionItem),
    Mount {
        target: String,
    },
    /// Pick a target directory, then mount `source` there explicitly.
    MountPicker {
        source: String,
    },
    Unmount {
        target: String,
    },
    Browse {
        target: String,
    },
    /// Open the change-key form for one slot, prefilled with its id.
    EditKey {
        device: String,
        slot: u32,
    },
    /// Open the add-key form (slot empty = next free slot).
    CreateKey {
        device: String,
    },
    /// Open the remove-key form for one slot (destructive chip; the
    /// form + confirm flow still gates execution).
    RemoveKey {
        device: String,
        slot: u32,
    },
    /// Open the PBKDF conversion form for one slot.
    ConvertKey {
        device: String,
        slot: u32,
    },
    /// Show one token's type and linked keyslots.
    ShowToken {
        device: String,
        token_id: u32,
    },
    /// Export one token's JSON payload to a file.
    ExportToken {
        device: String,
        token_id: u32,
    },
    /// Remove one token (destructive; backup + export + typed confirmation).
    RemoveToken {
        device: String,
        token_id: u32,
    },
    /// Import a token JSON payload.
    ImportToken {
        device: String,
    },
    /// Re-run the default header-backup verification and re-probe inspect.
    VerifyHeaderBackup {
        device: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowAction {
    pub key: KeyCode,
    /// Hidden second key that triggers the same action (never shown in chips).
    pub alias: Option<KeyCode>,
    pub label: &'static str,
    pub action: InspectAction,
    pub destructive: bool,
    pub primary: bool,
}

pub fn row_action(
    key: KeyCode,
    label: &'static str,
    action: InspectAction,
    destructive: bool,
    primary: bool,
) -> RowAction {
    RowAction {
        key,
        alias: None,
        label,
        action,
        destructive,
        primary,
    }
}

/// Map a volume-level action to its inspect row key and short chip label.
pub fn volume_row_action(item: ActionItem) -> RowAction {
    let (key, label) = match item {
        ActionItem::Unlock => (KeyCode::Char('u'), "unlock"),
        ActionItem::UnlockDialog => (KeyCode::Char('U'), "unlock options"),
        ActionItem::Lock => (KeyCode::Char('l'), "lock"),
        ActionItem::Keys => (KeyCode::Char('K'), "keys"),
        ActionItem::ChangePassphrase => (KeyCode::Char('p'), "passphrase"),
        ActionItem::BackupHeader => (KeyCode::Char('b'), "backup"),
        ActionItem::ConvertToLuks2 => (KeyCode::Char('X'), "convert"),
        ActionItem::EditLabel => (KeyCode::Char('L'), "label"),
        ActionItem::RestoreHeader => (KeyCode::Char('R'), "restore"),
        ActionItem::RepairHeader => (KeyCode::Char('G'), "repair"),
        ActionItem::Wipe => (KeyCode::Char('w'), "wipe"),
        ActionItem::EditCrypttab => (KeyCode::Char('e'), "edit crypttab entry"),
        ActionItem::ResumeReencrypt => (KeyCode::Char('E'), "resume"),
    };
    let mut action = row_action(
        key,
        label,
        InspectAction::Volume(item),
        item.is_destructive(),
        false,
    );
    if item == ActionItem::EditCrypttab {
        // `e` is the visible key; `c` stays a hidden alias.
        action.alias = Some(KeyCode::Char('c'));
    }
    action
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectSection {
    pub id: SectionId,
    pub group: Group,
    pub title: &'static str,
    pub summary: Option<String>,
    pub badge: Option<Badge>,
    pub default_open: bool,
    pub rows: Vec<InspectRow>,
    pub actions: Vec<RowAction>,
}

/// One styled piece of a Stack row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackSpan {
    pub text: String,
    pub role: StackRole,
}

/// What a Stack span carries, so the renderer can style information bits
/// apart instead of printing one flat line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackRole {
    /// Tree connector, arrow, or a ` · ` / ` → ` separator.
    Connector,
    /// A layer marker or human label, colored by layer kind.
    Layer(StackKind),
    /// The technical device name, when a human label leads the layer.
    Name,
    /// Secondary attribute: disk model, partition label, encryption format.
    Detail,
    /// Capacity.
    Size,
}

/// Shared colour intent for a Stack span, mapped per frontend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackTone {
    Physical,
    Aggregate,
    Virtual,
    Encryption,
    File,
    Storage,
    Muted,
}

impl StackTone {
    pub fn from_kind(kind: StackKind) -> Self {
        match kind {
            StackKind::Disk | StackKind::Partition | StackKind::Mpath => Self::Physical,
            StackKind::Md => Self::Aggregate,
            StackKind::Lvm | StackKind::Loop => Self::Virtual,
            StackKind::Crypt => Self::Encryption,
            StackKind::File => Self::File,
            StackKind::Filesystem | StackKind::Subvolume => Self::Storage,
            StackKind::Other => Self::Muted,
        }
    }
}

impl StackRole {
    pub fn tone(self) -> StackTone {
        match self {
            StackRole::Connector | StackRole::Detail | StackRole::Name => StackTone::Muted,
            StackRole::Size => StackTone::Aggregate,
            StackRole::Layer(kind) => StackTone::from_kind(kind),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectRow {
    Field {
        key: RowKey,
        label: String,
        value: Value,
        actions: Vec<RowAction>,
    },
    Item {
        key: RowKey,
        glyph: Glyph,
        text: String,
        actions: Vec<RowAction>,
    },
    /// A device-stack row with per-segment styling.
    Stack {
        key: RowKey,
        spans: Vec<StackSpan>,
        actions: Vec<RowAction>,
    },
    Gauge {
        key: RowKey,
        percent: Option<u8>,
        percent_label: Option<String>,
        used: String,
        free: String,
        total: String,
        actions: Vec<RowAction>,
    },
}

impl InspectRow {
    pub fn key(&self) -> &RowKey {
        match self {
            InspectRow::Field { key, .. }
            | InspectRow::Item { key, .. }
            | InspectRow::Stack { key, .. }
            | InspectRow::Gauge { key, .. } => key,
        }
    }

    pub fn actions(&self) -> &[RowAction] {
        match self {
            InspectRow::Field { actions, .. }
            | InspectRow::Item { actions, .. }
            | InspectRow::Stack { actions, .. }
            | InspectRow::Gauge { actions, .. } => actions,
        }
    }

    /// Capacity-group headers and placeholder rows that reuse the section
    /// header key (`RowKey::Section`, e.g. "not mounted" / "no findings")
    /// are visible but never selectable: a second row with the header's
    /// key would make cursor lookup always find the header first and
    /// trap `j`/`k` on that key.
    pub fn is_selectable(&self) -> bool {
        !matches!(
            self.key(),
            RowKey::CapacityGroup { .. } | RowKey::Section(_)
        )
    }

    /// Drop every action from this row (used while a reencryption is in
    /// progress, where only the resume handoff may be offered).
    pub fn clear_actions(&mut self) {
        match self {
            InspectRow::Field { actions, .. }
            | InspectRow::Item { actions, .. }
            | InspectRow::Stack { actions, .. }
            | InspectRow::Gauge { actions, .. } => actions.clear(),
        }
    }

    pub fn push_action(&mut self, action: RowAction) {
        match self {
            InspectRow::Field { actions, .. }
            | InspectRow::Item { actions, .. }
            | InspectRow::Stack { actions, .. }
            | InspectRow::Gauge { actions, .. } => actions.push(action),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RowKey {
    Section(SectionId),
    Field(SectionId, &'static str),
    Mount {
        target: String,
    },
    CapacityGroup {
        key: String,
    },
    KeySlot(u32),
    Fstab {
        target: String,
    },
    /// An unmounted filesystem (or fstab-only target) in Capacity.
    Available {
        source: String,
    },
    Finding {
        code: String,
        ordinal: usize,
    },
    LvmVg {
        name: String,
    },
    LvmLv {
        path: String,
    },
    ThinPool {
        vg: String,
        name: String,
    },
    Token(u32),
}

impl RowKey {
    pub fn section_id(&self) -> SectionId {
        match self {
            RowKey::Section(id) => *id,
            RowKey::Field(id, _) => *id,
            RowKey::Mount { .. } | RowKey::CapacityGroup { .. } => SectionId::Filesystem,
            RowKey::KeySlot(_) => SectionId::KeySlots,
            RowKey::Fstab { .. } => SectionId::Fstab,
            RowKey::Available { .. } => SectionId::Filesystem,
            RowKey::Finding { .. } => SectionId::Findings,
            RowKey::LvmVg { .. } | RowKey::LvmLv { .. } | RowKey::ThinPool { .. } => SectionId::Lvm,
            RowKey::Token(_) => SectionId::Tokens,
        }
    }
}

/// One filesystem-instance capacity group (shared by TUI and CLI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityGroup {
    pub key: String,
    pub fstype: Option<String>,
    pub source: String,
    pub uuid: Option<String>,
    pub label: Option<String>,
    pub df: Option<DfUsage>,
    pub mounts: Vec<MountPoint>,
    pub pool: Option<ThinPoolRef>,
}

impl CapacityGroup {
    /// `UUID=… · LABEL=…` for the filesystem on this group, when known.
    pub fn identity_detail(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(uuid) = &self.uuid {
            parts.push(format!("UUID={uuid}"));
        }
        if let Some(label) = &self.label {
            parts.push(format!("LABEL={label}"));
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }
}

/// View-side reference to a thin pool on one of this group's LVs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThinPoolRef {
    pub vg: String,
    pub name: String,
    pub data_percent: Option<u8>,
    pub metadata_percent: Option<u8>,
}

/// Group mounts strictly by `capacity_key`; mounts without one stay singletons.
pub fn capacity_groups(mounts: &[MountPoint]) -> Vec<CapacityGroup> {
    let mut by_key: BTreeMap<String, Vec<MountPoint>> = BTreeMap::new();
    for mount in mounts {
        let key = mount
            .capacity_key
            .clone()
            .unwrap_or_else(|| format!("single:{}", mount.target));
        by_key.entry(key).or_default().push(mount.clone());
    }
    let mut groups: Vec<CapacityGroup> = by_key
        .into_iter()
        .map(|(key, mut group_mounts)| {
            group_mounts.sort_by(|a, b| a.target.cmp(&b.target));
            let fstype = group_mounts.first().and_then(|m| m.fstype.clone());
            let source = group_mounts
                .first()
                .map(|m| m.source.clone())
                .unwrap_or_default();
            let df = group_mounts.iter().find_map(|m| m.df.clone());
            let uuid = group_mounts
                .iter()
                .find_map(|m| m.uuid.clone().filter(|uuid| !uuid.is_empty()));
            let label = group_mounts
                .iter()
                .find_map(|m| m.label.clone().filter(|label| !label.is_empty()));
            CapacityGroup {
                key,
                fstype,
                source,
                uuid,
                label,
                df,
                mounts: group_mounts,
                pool: None,
            }
        })
        .collect();
    groups.sort_by(|a, b| {
        let a_first = a.mounts.first().map(|m| m.target.as_str()).unwrap_or("");
        let b_first = b.mounts.first().map(|m| m.target.as_str()).unwrap_or("");
        a_first.cmp(b_first).then_with(|| a.key.cmp(&b.key))
    });
    groups
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityForm {
    Full,
    NoTotal,
    Detail,
    TwoLine,
}

/// Fixed column widths for the capacity section, chosen once per render from
/// the content width and the widest target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityColumns {
    pub target: u16,
    pub fs: u16,
    pub source: u16,
    pub bar: u16,
    pub percent: u16,
    pub used: u16,
    pub free: u16,
    pub total: u16,
    pub form: CapacityForm,
}

impl CapacityColumns {
    /// Lay out the capacity section for a content width of `width` cells and
    /// the widest target among single-mount groups.
    ///
    /// Every column comes from the same width budget, so a long target or
    /// source shrinks instead of pushing the bar and sizes past the edge.
    /// Form thresholds (100/85/70) stay fixed; below a form's minimum the
    /// layout degrades to a narrower form. Within a form, source is dropped
    /// before fs, and fs before the target. For every chosen form,
    /// `before_target + target + <fixed rest> <= width`.
    pub fn for_width(width: u16, max_target: u16) -> Self {
        const DETAIL_MIN: u16 = 20;
        const MIN_TARGET: u16 = 4;
        let before_target = (ROW_INDENT + MARKER_W) as u16;
        let percent: u16 = 4;

        let wanted = match width {
            100.. => CapacityForm::Full,
            85..=99 => CapacityForm::NoTotal,
            70..=84 => CapacityForm::Detail,
            _ => CapacityForm::TwoLine,
        };
        let order = [
            CapacityForm::Full,
            CapacityForm::NoTotal,
            CapacityForm::Detail,
            CapacityForm::TwoLine,
        ];
        let start = order.iter().position(|f| *f == wanted).unwrap_or(3);

        let mut form = CapacityForm::TwoLine;
        let mut bar: u16 = 12;
        let mut used: u16 = 0;
        let mut free: u16 = 0;
        let mut total: u16 = 0;
        for candidate in &order[start..] {
            let (b, u, fr, t) = match candidate {
                CapacityForm::Full => (20u16, 8u16, 8u16, 8u16),
                CapacityForm::NoTotal => (18, 8, 8, 0),
                CapacityForm::Detail => (16, 0, 0, 0),
                CapacityForm::TwoLine => (12, 0, 0, 0),
            };
            let min_ok = match candidate {
                CapacityForm::Full | CapacityForm::NoTotal => {
                    let sizes = if *candidate == CapacityForm::Full {
                        1 + u + 1 + fr + 1 + t
                    } else {
                        1 + u + 1 + fr
                    };
                    before_target + MIN_TARGET + 1 + b + 1 + percent + sizes <= width
                }
                CapacityForm::Detail => {
                    before_target + MIN_TARGET + 1 + b + 1 + percent + 2 + DETAIL_MIN <= width
                }
                CapacityForm::TwoLine => before_target + b + 1 + percent + 2 < width,
            };
            if min_ok || *candidate == CapacityForm::TwoLine {
                form = *candidate;
                bar = b;
                used = u;
                free = fr;
                total = t;
                break;
            }
        }

        let mut fs: u16 = 8;
        let mut target: u16 = max_target.max(MIN_TARGET);
        let mut source: u16 = 0;

        match form {
            CapacityForm::Full | CapacityForm::NoTotal => {
                let sizes = if form == CapacityForm::Full {
                    1 + used + 1 + free + 1 + total
                } else {
                    1 + used + 1 + free
                };
                while fs > 0 {
                    let fixed = before_target + 1 + fs + 1 + bar + 1 + percent + sizes;
                    if width >= fixed + MIN_TARGET {
                        break;
                    }
                    fs -= 1;
                }
                let fs_cost = if fs > 0 { 1 + fs } else { 0 };
                let fixed = before_target + fs_cost + 1 + bar + 1 + percent + sizes;
                target = max_target.max(MIN_TARGET).min(width.saturating_sub(fixed));
                if fixed + target > width {
                    target = width.saturating_sub(fixed);
                }
            }
            CapacityForm::Detail => {
                while fs > 0 {
                    let fixed = before_target + 1 + fs + 1 + bar + 1 + percent + 2 + DETAIL_MIN;
                    if width >= fixed + MIN_TARGET {
                        break;
                    }
                    fs -= 1;
                }
                let fs_cost = if fs > 0 { 1 + fs } else { 0 };
                let fixed = before_target + fs_cost + 1 + bar + 1 + percent + 2 + DETAIL_MIN;
                target = max_target.max(MIN_TARGET).min(width.saturating_sub(fixed));
                if fixed + target > width {
                    target = width.saturating_sub(fixed);
                }
            }
            CapacityForm::TwoLine => {
                // Shrink bar if needed so line 2 fits very narrow widths.
                let line2_fixed = before_target + 1 + percent + 2 + 1;
                if width < line2_fixed + bar {
                    bar = width.saturating_sub(line2_fixed).max(1);
                }
                // Line 1: keep target, drop source, then drop fs, then shrink target.
                loop {
                    let fs_cost = if fs > 0 { 2 + fs } else { 0 };
                    let fixed_no_source = before_target + target + fs_cost;
                    if fixed_no_source <= width {
                        break;
                    }
                    if fs > 0 {
                        fs -= 1;
                        continue;
                    }
                    target = width.saturating_sub(before_target).max(1);
                    fs = 0;
                    break;
                }
                let preferred = max_target.max(MIN_TARGET);
                if target > preferred {
                    target = preferred;
                }
                let fs_cost = if fs > 0 { 2 + fs } else { 0 };
                let mut fixed_no_source = before_target + target + fs_cost;
                if fixed_no_source > width {
                    target = width.saturating_sub(before_target + fs_cost).max(1);
                    fixed_no_source = before_target + target + fs_cost;
                    if fixed_no_source > width && fs > 0 {
                        fs = 0;
                        target = width.saturating_sub(before_target).max(1);
                        fixed_no_source = before_target + target;
                    }
                }
                source = width.saturating_sub(fixed_no_source + 2);
            }
        }

        Self {
            target,
            fs,
            source,
            bar,
            percent,
            used,
            free,
            total,
            form,
        }
    }
}

/// Filled cells for `percent` in a bar of `width`, rounded and clamped.
pub fn bar_filled(percent: u8, width: usize) -> usize {
    if width == 0 {
        return 0;
    }
    let filled = (f32::from(percent) / 100.0 * width as f32).round() as usize;
    filled.min(width)
}

/// Bar string; missing percent renders a full placeholder bar.
pub fn bar_string(percent: Option<u8>, width: usize) -> String {
    match percent {
        Some(percent) => {
            let filled = bar_filled(percent, width);
            format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
        }
        None => "░".repeat(width),
    }
}

/// Percent cell right-aligned in 4 cells; missing data shows ` --%`.
pub fn percent_cell(percent_label: Option<&str>) -> String {
    match percent_label
        .map(str::trim)
        .filter(|label| !label.is_empty())
    {
        Some(label) => {
            let w = unicode_width::UnicodeWidthStr::width(label);
            if w <= 4 {
                format!("{}{}", " ".repeat(4 - w), label)
            } else {
                label.to_string()
            }
        }
        None => " --%".to_string(),
    }
}

/// Parse a raw `df` percent (`"42%"`, `"105%"`) clamped to `0..=100`.
pub fn parse_df_percent(raw: &str) -> Option<u8> {
    let value: f32 = raw.trim().trim_end_matches('%').trim().parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(value.round().clamp(0.0, 100.0) as u8)
}

fn gauge_data(df: Option<&DfUsage>) -> (Option<u8>, Option<String>, String, String, String) {
    match df {
        Some(df) => {
            let percent = parse_df_percent(&df.percent);
            let label = percent.is_some().then(|| df.percent.clone());
            (
                percent,
                label,
                df.used.clone(),
                df.avail.clone(),
                df.size.clone(),
            )
        }
        None => (None, None, String::new(), String::new(), String::new()),
    }
}

fn field_row(
    section: SectionId,
    id: &'static str,
    label: &str,
    value: impl Into<String>,
) -> InspectRow {
    InspectRow::Field {
        key: RowKey::Field(section, id),
        label: label.to_string(),
        value: Value::Text(value.into()),
        actions: Vec::new(),
    }
}

fn item_row(key: RowKey, glyph: Glyph, text: impl Into<String>) -> InspectRow {
    InspectRow::Item {
        key,
        glyph,
        text: text.into(),
        actions: Vec::new(),
    }
}

fn mount_actions(target: &str) -> Vec<RowAction> {
    vec![
        row_action(
            KeyCode::Enter,
            "browse",
            InspectAction::Browse {
                target: target.to_string(),
            },
            false,
            true,
        ),
        row_action(
            KeyCode::Char('u'),
            "unmount",
            InspectAction::Unmount {
                target: target.to_string(),
            },
            false,
            false,
        ),
    ]
}

pub(crate) fn subvol_detail(mount: &MountPoint) -> Option<String> {
    if let Some(fsroot) = &mount.fsroot {
        if fsroot != "/" && !fsroot.is_empty() {
            return Some(format!("subvol={fsroot}"));
        }
    }
    let options = mount.options.as_deref()?;
    options.split(',').find_map(|option| {
        option
            .strip_prefix("subvol=")
            .map(|v| format!("subvol={v}"))
    })
}

fn mountpoint_text(report: &InspectReport) -> String {
    match report.device.mounts.as_slice() {
        [] => "not mounted".to_string(),
        [only] => only.target.clone(),
        [first, rest @ ..] => format!("{} (and {} more)", first.target, rest.len()),
    }
}

/// One-line identity and mount gist used as the inspect title.
pub fn summary_strip(report: &InspectReport) -> String {
    summary_strip_with_display(report, None)
}

pub fn summary_strip_with_display(report: &InspectReport, display: Option<&str>) -> String {
    let identity = display
        .map(str::trim)
        .filter(|display| !display.is_empty() && *display != "-")
        .map(str::to_string)
        .or_else(|| {
            report
                .device
                .display
                .clone()
                .filter(|display| !display.is_empty() && display != "-")
        })
        .unwrap_or_else(|| crate::naming::base_name(&report.device));
    let mut parts = vec![identity];
    let mut mount = match report.device.mounts.first() {
        Some(_) => format!("mounted {}", mountpoint_text(report)),
        None => "not mounted".to_string(),
    };
    if report.open_mode.as_ref().is_some_and(|m| m.read_only) {
        mount.push_str(" · read-only");
    }
    parts.push(mount);
    parts.join(" · ")
}

fn section(
    id: SectionId,
    summary: Option<String>,
    badge: Option<Badge>,
    rows: Vec<InspectRow>,
    actions: Vec<RowAction>,
) -> InspectSection {
    InspectSection {
        id,
        group: id.group(),
        title: id.title(),
        summary,
        badge,
        default_open: id.default_open(),
        rows,
        actions,
    }
}

fn dim_badge(text: impl Into<String>) -> Option<Badge> {
    Some(Badge {
        text: text.into(),
        severity: None,
    })
}

fn volume_actions_filtered(volume_actions: &[ActionItem], wanted: &[ActionItem]) -> Vec<RowAction> {
    let mut actions: Vec<RowAction> = volume_actions
        .iter()
        .filter(|item| wanted.contains(item))
        .map(|item| volume_row_action(*item))
        .collect();
    // `u` is the unlock key everywhere. When the only unlock path is the
    // options dialog (`U`), plain `u` opens it too instead of doing nothing.
    let is = |action: &RowAction, item: ActionItem| action.action == InspectAction::Volume(item);
    if actions.iter().any(|a| is(a, ActionItem::UnlockDialog))
        && !actions.iter().any(|a| is(a, ActionItem::Unlock))
    {
        if let Some(dialog) = actions.iter_mut().find(|a| is(a, ActionItem::UnlockDialog)) {
            dialog.alias = Some(KeyCode::Char('u'));
        }
    }
    actions
}

fn keyfile_gist(keyfile: &crate::model::KeyfileInfo) -> String {
    match (keyfile.kind, keyfile.secret_name.as_deref()) {
        (crate::model::KeyfileKind::Sops, Some(name)) => format!("sops:{name}"),
        (crate::model::KeyfileKind::Agenix, Some(name)) => format!("agenix:{name}"),
        (crate::model::KeyfileKind::SystemdCredential, Some(name)) => format!("cred:{name}"),
        (crate::model::KeyfileKind::Random, _) => "random".to_string(),
        (crate::model::KeyfileKind::BlockDevice, _) => keyfile.path.clone(),
        (crate::model::KeyfileKind::Keyscript, Some(name)) => format!("keyscript:{name}"),
        (crate::model::KeyfileKind::Initrd, _) => "initrd".to_string(),
        _ => std::path::Path::new(&keyfile.path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&keyfile.path)
            .to_string(),
    }
}

fn keyfile_detail_value(keyfile: &crate::model::KeyfileInfo) -> String {
    use crate::model::KeyfileKind;
    // The secret name is often just the tail of the path (for example
    // `luks/shared` under /run/secrets/luks/shared); showing both wastes a
    // whole row in narrow views.
    let name = keyfile
        .secret_name
        .as_deref()
        .filter(|name| !name.is_empty() && !std::path::Path::new(&keyfile.path).ends_with(name));
    let kind_label = match keyfile.kind {
        KeyfileKind::Sops => Some(match name {
            Some(name) => format!("SOPS {name}"),
            None => "SOPS".to_string(),
        }),
        KeyfileKind::Agenix => Some(match name {
            Some(name) => format!("agenix {name}"),
            None => "agenix".to_string(),
        }),
        KeyfileKind::SystemdCredential => Some(match name {
            Some(name) => format!("credential {name}"),
            None => "credential".to_string(),
        }),
        KeyfileKind::Random => Some("random".to_string()),
        KeyfileKind::BlockDevice => Some("block device".to_string()),
        KeyfileKind::Keyscript => Some(match name {
            Some(name) => format!("keyscript {name}"),
            None => "keyscript".to_string(),
        }),
        KeyfileKind::Initrd => Some("initrd".to_string()),
        KeyfileKind::File => None,
    };

    let mut value = if let Some(label) = kind_label {
        format!("{label} · {}", keyfile.path)
    } else {
        keyfile.path.clone()
    };

    if keyfile.exists {
        if let Some(perms) = &keyfile.perms {
            value.push_str(&format!(" · {perms}"));
        }
        match keyfile.kind {
            crate::model::KeyfileKind::Random => {
                value.push_str(" (ephemeral random key)");
            }
            crate::model::KeyfileKind::BlockDevice => {
                value.push_str(" (block device)");
            }
            crate::model::KeyfileKind::Keyscript => {
                value.push_str(" (script argument)");
            }
            crate::model::KeyfileKind::Initrd => {
                value.push_str(" (initrd key)");
            }
            _ => {
                if keyfile.insecure {
                    value.push_str(" (group/other bits set; use 0600/0400)");
                }
            }
        }
    } else {
        match keyfile.kind {
            crate::model::KeyfileKind::Sops => {
                value.push_str(" (not materialized)");
            }
            crate::model::KeyfileKind::Agenix => {
                value.push_str(" (not materialized)");
            }
            crate::model::KeyfileKind::SystemdCredential => {
                value.push_str(" (not available)");
            }
            crate::model::KeyfileKind::Initrd => {
                value.push_str(" (expected in initrd)");
            }
            _ => {
                value.push_str(" (missing)");
            }
        }
    }
    value
}

fn overview_section(report: &InspectReport, volume_actions: &[ActionItem]) -> InspectSection {
    let device = &report.device;
    let id = SectionId::Overview;
    let mut state = match device.open {
        OpenState::Opened => "OPENED".to_string(),
        OpenState::Closed => "CLOSED".to_string(),
        OpenState::Offline => "OFFLINE".to_string(),
    };
    let read_only = report.open_mode.as_ref().is_some_and(|m| m.read_only);
    if read_only {
        state.push_str(" · read-only");
    }
    let mut rows = vec![field_row(id, "state", "State", &state)];
    if device.open == OpenState::Opened {
        rows.push(field_row(
            id,
            "mountpoint",
            "Mountpoint",
            mountpoint_text(report),
        ));
        if let Some(mapper) = &device.mapper {
            rows.push(field_row(
                id,
                "mapper",
                "Mapper",
                format!("/dev/mapper/{mapper}"),
            ));
        }
    }
    let in_crypttab = if !device.in_crypttab() {
        "NO".to_string()
    } else if let Some(keyfile) = &report.keyfile {
        format!("YES · {}", keyfile_gist(keyfile))
    } else {
        "YES · passphrase".to_string()
    };
    rows.push(field_row(id, "in_crypttab", "In crypttab", in_crypttab));
    let summary = format!("{state} · {}", mountpoint_text(report));
    let actions = volume_actions_filtered(
        volume_actions,
        &[
            ActionItem::Unlock,
            ActionItem::UnlockDialog,
            ActionItem::Lock,
            ActionItem::Keys,
            ActionItem::ChangePassphrase,
            ActionItem::EditLabel,
        ],
    );
    section(
        id,
        Some(summary),
        dim_badge(device.volume_format().label()),
        rows,
        actions,
    )
}

/// One rendered layer of a stack: the gathered block data plus details the
/// inspect report knows about that layer (model, partition label, LUKS, fs).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StackEntry {
    kind: StackKind,
    /// Technical identity, used to merge the same layer across mounts.
    name: String,
    /// Human label shown before `name` (disk model, partition label, ...).
    label: Option<String>,
    /// Technical attribute shown after `name` (LUKS/fs format).
    detail: Option<String>,
    size: Option<String>,
}

impl StackEntry {
    fn same_node(&self, other: &Self) -> bool {
        self.kind == other.kind && self.name == other.name
    }
}

#[derive(Debug, Clone)]
struct StackTreeNode {
    entry: StackEntry,
    children: Vec<StackTreeNode>,
}

impl StackTreeNode {
    fn new(entry: StackEntry) -> Self {
        Self {
            entry,
            children: Vec::new(),
        }
    }

    fn child_mut(&mut self, entry: &StackEntry) -> &mut Self {
        let index = match self
            .children
            .iter()
            .position(|child| child.entry.same_node(entry))
        {
            Some(index) => index,
            None => {
                self.children.push(StackTreeNode::new(entry.clone()));
                self.children.len() - 1
            }
        };
        &mut self.children[index]
    }
}

fn sort_nodes(nodes: &mut [StackTreeNode]) {
    nodes.sort_by(|a, b| {
        a.entry
            .name
            .cmp(&b.entry.name)
            .then_with(|| a.entry.kind.cmp(&b.entry.kind))
    });
    for node in nodes {
        sort_nodes(&mut node.children);
    }
}

/// Merge every mount's stack into a forest, so shared layers (the disk, the
/// LUKS mapper, one btrfs) appear once with their subvolumes as branches.
fn stack_forest(report: &InspectReport) -> Vec<StackTreeNode> {
    let mut roots: Vec<StackTreeNode> = Vec::new();
    for mount in &report.device.mounts {
        push_stack_chain(&mut roots, stack_entries(report, mount));
    }
    // A locked volume has no mounts: render the container chain gathered from
    // the block graph instead. It stops at the encryption boundary, so
    // nothing from inside the closed payload is shown.
    if roots.is_empty() && !report.device.stack.is_empty() {
        push_stack_chain(&mut roots, container_entries(report));
    }
    sort_nodes(&mut roots);
    roots
}

fn push_stack_chain(roots: &mut Vec<StackTreeNode>, entries: Vec<StackEntry>) {
    let Some((head, rest)) = entries.split_first() else {
        return;
    };
    let root_index = match roots.iter().position(|node| node.entry.same_node(head)) {
        Some(index) => index,
        None => {
            roots.push(StackTreeNode::new(head.clone()));
            roots.len() - 1
        }
    };
    let mut current = &mut roots[root_index];
    for entry in rest {
        current = current.child_mut(entry);
    }
}

/// Entries for a closed volume's container chain: physical layers plus the
/// encryption boundary the closed payload starts at.
fn container_entries(report: &InspectReport) -> Vec<StackEntry> {
    let mut entries: Vec<StackEntry> = report
        .device
        .stack
        .iter()
        .map(|node| StackEntry {
            kind: node.kind,
            // The basename is the merge key on purpose: only one container file
            // is shown per report, and `same_node` merges by (kind, name).
            name: if node.kind == StackKind::File {
                std::path::Path::new(&node.name)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| node.name.clone())
            } else {
                node.name.clone()
            },
            label: None,
            detail: None,
            size: node.size.clone(),
        })
        .collect();
    annotate_physical(report, &mut entries);
    append_closed_encryption(report, &mut entries);
    annotate_crypt(report, &mut entries);
    entries
}

/// Mark where a closed volume's payload begins: the container stays the last
/// physical layer and the encryption layer on top of it is never entered.
fn append_closed_encryption(report: &InspectReport, entries: &mut Vec<StackEntry>) {
    if report.device.open == OpenState::Opened
        || report.device.volume_format() == VolumeFormat::Unknown
    {
        return;
    }
    entries.push(StackEntry {
        kind: StackKind::Crypt,
        name: String::new(),
        label: None,
        detail: None,
        size: None,
    });
}

fn stack_entries(report: &InspectReport, mount: &MountPoint) -> Vec<StackEntry> {
    let mut entries: Vec<StackEntry> = if mount.stack_nodes.is_empty() {
        mount
            .stack
            .iter()
            .map(|name| StackEntry {
                kind: StackKind::Other,
                name: name.clone(),
                label: None,
                detail: None,
                size: None,
            })
            .collect()
    } else {
        mount
            .stack_nodes
            .iter()
            .map(|node| StackEntry {
                kind: node.kind,
                name: node.name.clone(),
                label: None,
                detail: None,
                size: node.size.clone(),
            })
            .collect()
    };
    if entries.is_empty() {
        return entries;
    }
    if let Some(mapper) = &report.device.mapper {
        if let Some(entry) = entries
            .iter_mut()
            .find(|entry| &entry.name == mapper && entry.kind == StackKind::Other)
        {
            entry.kind = StackKind::Crypt;
        }
    }
    annotate_physical(report, &mut entries);
    annotate_crypt(report, &mut entries);
    append_filesystem(mount, &mut entries);
    // The mountpoint closes the branch: one leaf per mount, so a shared
    // filesystem stays readable as a tree of where each part is mounted.
    entries.push(StackEntry {
        kind: StackKind::Other,
        name: mount.target.clone(),
        label: None,
        detail: None,
        size: None,
    });
    entries
}

/// Attach disk model, partition label and container size to the layers they
/// belong to. Each attribute appears once, at the layer that introduces it.
fn annotate_physical(report: &InspectReport, entries: &mut [StackEntry]) {
    let Some(backing) = report.device.backing.as_ref() else {
        return;
    };
    let model = backing.model.as_deref().filter(|value| !value.is_empty());
    if let Some(model) = model {
        let index = backing
            .pkname
            .as_deref()
            .and_then(|pkname| {
                entries
                    .iter()
                    .position(|entry| entry.kind == StackKind::Disk && entry.name == pkname)
            })
            .or_else(|| {
                entries
                    .iter()
                    .position(|entry| entry.kind == StackKind::Disk)
            });
        if let Some(index) = index {
            entries[index]
                .label
                .get_or_insert_with(|| model.to_string());
        }
    }
    if let Some(label) = backing
        .partlabel
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        if let Some(entry) = entries
            .iter_mut()
            .rev()
            .find(|entry| entry.kind == StackKind::Partition)
        {
            entry.label.get_or_insert_with(|| label.to_string());
        }
    }
    if let Some(size) = backing.size.as_deref().filter(|value| !value.is_empty()) {
        if let Some(entry) = entries
            .iter_mut()
            .rev()
            .find(|entry| entry.kind == StackKind::Partition && entry.size.is_none())
        {
            entry.size = Some(size.to_string());
        }
    }
}

fn annotate_crypt(report: &InspectReport, entries: &mut [StackEntry]) {
    let device = &report.device;
    let index = device
        .mapper
        .as_deref()
        .and_then(|mapper| {
            entries
                .iter()
                .position(|entry| entry.kind == StackKind::Crypt && entry.name == mapper)
        })
        .or_else(|| {
            entries
                .iter()
                .rposition(|entry| entry.kind == StackKind::Crypt)
        });
    let Some(entry) = index.map(|index| &mut entries[index]) else {
        return;
    };
    let label = device
        .luks_label()
        .map(str::trim)
        .filter(|label| !label.is_empty());
    let format = device.volume_format().label();
    if device.open == OpenState::Opened || device.mapper.is_some() {
        // The mapper is the technical name; a header label (when present)
        // leads it, and the format trails as a dim attribute.
        entry.label = label.map(str::to_string);
        entry.detail = Some(format.to_string());
    } else {
        // A closed container has no separate runtime name: its own device
        // name is already on the row above, so only the header identity is
        // new. Without a label the format is the only identity.
        entry.name.clear();
        entry.label = Some(label.unwrap_or(format).to_string());
        entry.detail = label.map(|_| format.to_string());
    }
}

fn normalized_size(size: &str) -> String {
    match size.parse::<u64>() {
        Ok(bytes) => crate::actions::format_container_size(bytes),
        Err(_) => size.to_string(),
    }
}

fn append_filesystem(mount: &MountPoint, entries: &mut Vec<StackEntry>) {
    let Some(fstype) = mount.fstype.as_deref().filter(|value| !value.is_empty()) else {
        return;
    };
    let label = mount
        .label
        .as_deref()
        .filter(|label| !label.is_empty())
        .map(str::to_string);
    entries.push(StackEntry {
        kind: StackKind::Filesystem,
        name: fstype.to_string(),
        label,
        detail: None,
        size: mount.df.as_ref().map(|df| normalized_size(&df.size)),
    });
    if let Some(name) = subvolume_name(mount) {
        entries.push(StackEntry {
            kind: StackKind::Subvolume,
            name,
            label: None,
            detail: None,
            size: None,
        });
    }
}

fn subvolume_name(mount: &MountPoint) -> Option<String> {
    let detail = subvol_detail(mount)?;
    let path = detail.strip_prefix("subvol=")?;
    let name = path.trim_matches('/');
    (!name.is_empty()).then(|| name.to_string())
}

fn stack_section(report: &InspectReport) -> Option<InspectSection> {
    let id = SectionId::Stack;
    let roots = stack_forest(report);
    if roots.is_empty() {
        return None;
    }
    let mut rows = Vec::new();
    for root in &roots {
        push_stack_rows(root, "", None, None, &mut rows, id);
    }
    Some(section(id, None, None, rows, Vec::new()))
}

/// Prefix for the rows below a rendered row.
fn children_prefix(prefix: &str, connector: Option<bool>) -> String {
    match connector {
        Some(is_last) => format!("{prefix}{}", if is_last { "   " } else { "│  " }),
        None => prefix.to_string(),
    }
}

/// Emit rows for `node` and its subtree. `connector` is `None` for a root,
/// `Some(is_last)` below it; `inherited_size` is the nearest ancestor size.
///
/// The unbranched spine stays on one row (`disk → part → LUKS`). When the
/// spine ends in a branch point, that node moves to its own row so the
/// branches indent under it instead of under the first layer of the spine.
fn push_stack_rows(
    node: &StackTreeNode,
    prefix: &str,
    connector: Option<bool>,
    inherited_size: Option<&str>,
    rows: &mut Vec<InspectRow>,
    id: SectionId,
) {
    let mut chain: Vec<&StackTreeNode> = vec![node];
    let mut end = node;
    while end.children.len() == 1 {
        end = &end.children[0];
        chain.push(end);
    }
    let below = children_prefix(prefix, connector);
    if end.children.len() > 1 && chain.len() > 1 {
        chain.pop();
        let baseline = push_chain_row(rows, id, prefix, connector, &chain, inherited_size);
        let baseline = push_arrow_row(rows, id, &format!("{below} "), &[end], baseline.as_deref());
        push_children(end, &format!("{below}   "), baseline.as_deref(), rows, id);
        return;
    }
    let baseline = push_chain_row(rows, id, prefix, connector, &chain, inherited_size);
    push_children(end, &below, baseline.as_deref(), rows, id);
}

fn push_children(
    node: &StackTreeNode,
    prefix: &str,
    inherited_size: Option<&str>,
    rows: &mut Vec<InspectRow>,
    id: SectionId,
) {
    for (index, child) in node.children.iter().enumerate() {
        push_stack_rows(
            child,
            prefix,
            Some(index + 1 == node.children.len()),
            inherited_size,
            rows,
            id,
        );
    }
}

/// Push one row for `chain` and return the size baseline for rows below it.
fn push_chain_row(
    rows: &mut Vec<InspectRow>,
    id: SectionId,
    prefix: &str,
    connector: Option<bool>,
    chain: &[&StackTreeNode],
    inherited_size: Option<&str>,
) -> Option<String> {
    let entries: Vec<&StackEntry> = chain.iter().map(|node| &node.entry).collect();
    let (mut spans, baseline) = chain_spans(&entries, inherited_size);
    if let Some(is_last) = connector {
        let mut prefixed = vec![
            stack_connector(prefix.to_string()),
            stack_connector(if is_last { "└─ " } else { "├─ " }),
        ];
        prefixed.append(&mut spans);
        spans = prefixed;
    }
    rows.push(InspectRow::Stack {
        key: RowKey::Section(id),
        spans,
        actions: Vec::new(),
    });
    baseline
}

/// Push a continuation row for a branch point: `→ node`, so the branches
/// below read as belonging to that node rather than to the start of the row.
fn push_arrow_row(
    rows: &mut Vec<InspectRow>,
    id: SectionId,
    prefix: &str,
    chain: &[&StackTreeNode],
    inherited_size: Option<&str>,
) -> Option<String> {
    let entries: Vec<&StackEntry> = chain.iter().map(|node| &node.entry).collect();
    let (spans, baseline) = chain_spans(&entries, inherited_size);
    let mut row = vec![stack_connector(format!("{prefix}→ "))];
    row.extend(spans);
    rows.push(InspectRow::Stack {
        key: RowKey::Section(id),
        spans: row,
        actions: Vec::new(),
    });
    baseline
}

fn stack_connector(text: impl Into<String>) -> StackSpan {
    StackSpan {
        text: text.into(),
        role: StackRole::Connector,
    }
}

/// Render a chain and return the last known size, inherited when the chain
/// has no sized layer of its own.
fn chain_spans(
    entries: &[&StackEntry],
    inherited_size: Option<&str>,
) -> (Vec<StackSpan>, Option<String>) {
    let mut spans = Vec::new();
    let mut parent_size: Option<String> = inherited_size.map(str::to_string);
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            spans.push(stack_connector(" → ".to_string()));
        }
        push_entry_spans(&mut spans, entry, parent_size.as_deref());
        if entry.size.is_some() {
            parent_size = entry.size.clone();
        }
    }
    (spans, parent_size)
}

fn push_entry_spans(out: &mut Vec<StackSpan>, entry: &StackEntry, parent_size: Option<&str>) {
    if let Some(glyph) = stack_glyph(entry.kind) {
        out.push(StackSpan {
            text: format!("{glyph} "),
            role: StackRole::Layer(entry.kind),
        });
    }
    let name_role = if entry.label.is_some() {
        match entry.kind {
            // A filesystem's "name" is its type, i.e. a format like LUKS2.
            StackKind::Filesystem => StackRole::Detail,
            _ => StackRole::Name,
        }
    } else {
        StackRole::Layer(entry.kind)
    };
    let mut parts: Vec<(&str, StackRole)> = Vec::new();
    if let Some(label) = entry.label.as_deref() {
        parts.push((label, StackRole::Layer(entry.kind)));
    }
    // The mapper name is a runtime alias of the LUKS layer, not a second
    // identity: show it only when no header label names the layer.
    let labelled_crypt = entry.kind == StackKind::Crypt && entry.label.is_some();
    if !entry.name.is_empty() && !labelled_crypt {
        parts.push((&entry.name, name_role));
    }
    if let Some(detail) = entry.detail.as_deref() {
        parts.push((detail, StackRole::Detail));
    }
    if let Some(size) = &entry.size {
        if size_is_significant(parent_size, size) {
            parts.push((size, StackRole::Size));
        }
    }
    for (index, (text, role)) in parts.into_iter().enumerate() {
        if index > 0 {
            out.push(stack_connector(" · "));
        }
        out.push(StackSpan {
            text: text.to_string(),
            role,
        });
    }
}

fn stack_glyph(kind: StackKind) -> Option<&'static str> {
    match kind {
        StackKind::Disk => Some("▣"),
        StackKind::Partition => Some("▤"),
        StackKind::Loop => Some(crate::render::glyphs::LOOP),
        StackKind::Md => Some("▥"),
        StackKind::Lvm => Some(crate::render::glyphs::LVM),
        StackKind::Crypt => Some(crate::render::glyphs::LUKS),
        StackKind::Mpath => Some("▧"),
        StackKind::File => Some(crate::render::glyphs::FILE),
        StackKind::Filesystem => Some("▩"),
        StackKind::Subvolume => Some("◇"),
        StackKind::Other => None,
    }
}

/// A size is shown only when the layer changes capacity meaningfully from
/// its parent: partitions and thin LVs yes, a LUKS header or a filesystem on
/// the same block device no.
fn size_is_significant(parent: Option<&str>, current: &str) -> bool {
    const THRESHOLD_PERCENT: u128 = 1;
    let Some(parent) = parent else {
        return true;
    };
    let (Some(parent), Some(current)) = (parse_size_bytes(parent), parse_size_bytes(current))
    else {
        return true;
    };
    if parent == 0 {
        return current > 0;
    }
    let difference = parent.abs_diff(current) as u128;
    difference * 100 > parent as u128 * THRESHOLD_PERCENT
}

/// Parse an lsblk/df human size (`824.8G`, `1.8T`, `512M`, `0B`) into bytes.
fn parse_size_bytes(text: &str) -> Option<u64> {
    let text = text.trim();
    let split = text
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: f64 = number.parse().ok()?;
    let multiplier = match unit.trim().chars().next().map(|ch| ch.to_ascii_uppercase()) {
        None | Some('B') => 1.0,
        Some('K') => 1024.0,
        Some('M') => 1024.0_f64.powi(2),
        Some('G') => 1024.0_f64.powi(3),
        Some('T') => 1024.0_f64.powi(4),
        Some('P') => 1024.0_f64.powi(5),
        Some('E') => 1024.0_f64.powi(6),
        _ => return None,
    };
    Some((value * multiplier) as u64)
}

fn crypttab_section(report: &InspectReport, volume_actions: &[ActionItem]) -> InspectSection {
    let id = SectionId::Crypttab;
    let device = &report.device;
    let mut rows: Vec<InspectRow> = Vec::new();

    if let Some(entry) = &device.crypttab {
        rows.push(field_row(id, "name", "Name", &entry.name));
        rows.push(field_row(id, "device", "Device", &entry.device));
        let options = if entry.options.is_empty() {
            "(none)".to_string()
        } else {
            entry.options.join(",")
        };
        rows.push(field_row(id, "options", "Options", options));
        if let Some(keyfile) = &report.keyfile {
            rows.push(field_row(
                id,
                "keyfile",
                "Keyfile",
                keyfile_detail_value(keyfile),
            ));
        }
    } else if let Some(keyfile) = &report.keyfile {
        rows.push(field_row(
            id,
            "keyfile",
            "Keyfile",
            keyfile_detail_value(keyfile),
        ));
    } else {
        rows.push(InspectRow::Item {
            key: RowKey::Section(id),
            glyph: Glyph::Bullet,
            text: "no entry".to_string(),
            actions: Vec::new(),
        });
    }

    let summary = match &device.crypttab {
        Some(entry) => {
            let mut parts = vec![entry.name.clone(), entry.device.clone()];
            if !entry.options.is_empty() {
                parts.push(entry.options.join(","));
            }
            parts.join(" · ")
        }
        None => "not in crypttab".to_string(),
    };
    let mut actions = volume_actions_filtered(volume_actions, &[ActionItem::EditCrypttab]);
    if device.crypttab.is_none() {
        for action in &mut actions {
            if matches!(
                action.action,
                InspectAction::Volume(ActionItem::EditCrypttab)
            ) {
                action.label = "create crypttab entry";
                action.key = KeyCode::Char('c');
                action.alias = Some(KeyCode::Char('e'));
            }
        }
    }
    section(id, Some(summary), None, rows, actions)
}

/// Worst (least-free) mounted filesystem as `(free_percent, target, size)`.
/// The chapter preview shows the worst filesystem, never an average: an
/// average would hide one full partition behind an empty one.
fn worst_free_percent(groups: &[CapacityGroup]) -> Option<(u8, String, String)> {
    let mut worst: Option<(u8, String, String)> = None;
    for group in groups {
        let Some(df) = group.df.as_ref() else {
            continue;
        };
        let Some(used) = parse_df_percent(&df.percent) else {
            continue;
        };
        let free = 100 - used;
        let target = group
            .mounts
            .first()
            .map(|mount| mount.target.clone())
            .unwrap_or_default();
        let better = match &worst {
            None => true,
            Some((worst_free, _, _)) => free < *worst_free,
        };
        if better {
            worst = Some((free, target, df.size.clone()));
        }
    }
    worst
}

fn capacity_summary(groups: &[CapacityGroup], total: usize) -> String {
    match worst_free_percent(groups) {
        None => format!("{total} mount{}", if total == 1 { "" } else { "s" }),
        Some((free, _target, size)) if groups.len() == 1 => {
            if size.is_empty() {
                format!("{free}% free")
            } else {
                format!("{size} · {free}% free")
            }
        }
        Some((free, target, size)) => {
            if size.is_empty() {
                format!("worst {free}% free · {target}")
            } else {
                format!("worst {free}% free · {target} ({size})")
            }
        }
    }
}

fn source_variants(source: &str) -> Vec<String> {
    let mut variants = vec![source.to_string()];
    if let Some(name) = source.strip_prefix("/dev/mapper/") {
        variants.push(name.to_string());
    } else if let Some(rest) = source.strip_prefix("/dev/") {
        if let Some((vg, lv)) = rest.split_once('/') {
            if !lv.contains('/') {
                variants.push(format!(
                    "/dev/mapper/{}",
                    crate::backend::lvm::dm_name(vg, lv)
                ));
            }
        }
    }
    variants
}

fn fstab_entry_for<'a>(
    report: &'a InspectReport,
    available: &AvailableMount,
) -> Option<(&'a FstabRef, bool)> {
    let variants = source_variants(&available.source);
    report.fstab.iter().find_map(|entry| {
        let direct = variants.contains(&entry.spec)
            || match &available.uuid {
                Some(uuid) => {
                    entry.spec == format!("UUID={uuid}")
                        || entry.spec == format!("/dev/disk/by-uuid/{uuid}")
                }
                None => false,
            };
        if direct {
            return Some((entry, false));
        }
        let label_match = match &available.label {
            Some(label) => entry.spec == format!("LABEL={label}"),
            None => false,
        };
        if label_match {
            Some((entry, true))
        } else {
            None
        }
    })
}

fn mount_row_action(action: InspectAction) -> RowAction {
    row_action(KeyCode::Enter, "mount", action, false, true)
}

/// Capacity rows for everything mountable that is not currently mounted:
/// available filesystems (matched to an fstab target when one exists,
/// otherwise mounted via a target picker). Fstab-only targets are added
/// when `include_fstab_only` is set (opened volumes); a closed volume keeps
/// them in the fstab section instead.
fn available_capacity_rows(report: &InspectReport, include_fstab_only: bool) -> Vec<InspectRow> {
    let mounted_targets: BTreeSet<&str> = report
        .device
        .mounts
        .iter()
        .map(|mount| mount.target.as_str())
        .collect();
    let mut rows = Vec::new();
    let mut matched_targets: BTreeSet<&str> = BTreeSet::new();
    for available in &report.available {
        let mounted = report.device.mounts.iter().any(|mount| {
            let source = crate::backend::findmnt_df::strip_btrfs_subvol_suffix(&mount.source);
            source_variants(&available.source).contains(&source)
        });
        if mounted {
            continue;
        }
        let entry = fstab_entry_for(report, available)
            .filter(|(entry, _)| !mounted_targets.contains(entry.target.as_str()));
        if let Some((entry, _)) = entry {
            matched_targets.insert(entry.target.as_str());
        }
        let mut parts = vec![available.source.clone()];
        if let Some(fstype) = &available.fstype {
            parts.push(fstype.clone());
        }
        if let Some(uuid) = &available.uuid {
            if !uuid.is_empty() {
                parts.push(format!("UUID={uuid}"));
            }
        }
        if let Some(label) = &available.label {
            if !label.is_empty() {
                parts.push(format!("LABEL={label}"));
            }
        }
        if let Some(size) = &available.size {
            if !size.is_empty() {
                parts.push(size.clone());
            }
        }
        parts.push("not mounted".to_string());
        let action = match entry {
            Some((entry, label_only)) => {
                parts.push(format!("fstab {}", entry.target));
                if label_only {
                    // Label-only match is ambiguous (labels are not unique): do not
                    // mount by target implicitly; require an explicit target.
                    InspectAction::MountPicker {
                        source: available.source.clone(),
                    }
                } else {
                    InspectAction::Mount {
                        target: entry.target.clone(),
                    }
                }
            }
            None => InspectAction::MountPicker {
                source: available.source.clone(),
            },
        };
        rows.push(InspectRow::Item {
            key: RowKey::Available {
                source: available.source.clone(),
            },
            glyph: Glyph::Bullet,
            text: parts.join(" · "),
            actions: vec![mount_row_action(action)],
        });
    }
    let mut claimed: BTreeSet<&str> = mounted_targets.clone();
    claimed.extend(matched_targets.iter().copied());
    if include_fstab_only {
        for entry in &report.fstab {
            if !claimed.insert(entry.target.as_str()) {
                continue;
            }
            let text = format!(
                "{} · {} · {} · not mounted",
                entry.target, entry.spec, entry.fstype
            );
            rows.push(InspectRow::Item {
                key: RowKey::Available {
                    source: format!("{}:{}", entry.spec, entry.target),
                },
                glyph: Glyph::Bullet,
                text,
                actions: vec![mount_row_action(InspectAction::Mount {
                    target: entry.target.clone(),
                })],
            });
        }
    }
    rows
}

fn capacity_section(report: &InspectReport) -> Option<InspectSection> {
    let id = SectionId::Filesystem;
    let opened = report.device.open == OpenState::Opened;
    let closed = report.device.open == OpenState::Closed;
    let groups = if opened {
        capacity_groups(&report.device.mounts)
    } else {
        Vec::new()
    };
    // A closed volume's contents cannot be probed. LVs outside the closed
    // payload are still known and mountable, so list those; fstab targets
    // stay in the fstab section (a closed LUKS target cannot be mounted
    // without opening the volume first). Offline volumes are omitted
    // entirely: their devices do not exist, so nothing there can be mounted.
    let available_rows = available_capacity_rows(report, opened);
    if !opened && (!closed || available_rows.is_empty()) {
        return None;
    }
    if groups.is_empty() {
        let available_count = available_rows.len();
        let mut rows = Vec::new();
        if available_rows.is_empty() {
            rows.push(item_row(
                RowKey::Section(id),
                Glyph::None,
                "nothing mounted",
            ));
        } else {
            rows.extend(available_rows);
        }
        let summary = if available_count == 0 {
            "no mounts".to_string()
        } else if opened {
            format!("no mounts · {available_count} mountable")
        } else {
            format!("not opened · {available_count} mountable")
        };
        return Some(section(id, Some(summary), None, rows, Vec::new()));
    }
    let total: usize = groups.iter().map(|g| g.mounts.len()).sum();
    let mut rows = Vec::new();
    for group in &groups {
        let (percent, percent_label, used, free, total_size) = gauge_data(group.df.as_ref());
        if group.mounts.len() == 1 {
            let mount = &group.mounts[0];
            rows.push(InspectRow::Gauge {
                key: RowKey::Mount {
                    target: mount.target.clone(),
                },
                percent,
                percent_label,
                used,
                free,
                total: total_size,
                actions: mount_actions(&mount.target),
            });
        } else {
            rows.push(InspectRow::Gauge {
                key: RowKey::CapacityGroup {
                    key: group.key.clone(),
                },
                percent,
                percent_label,
                used,
                free,
                total: total_size,
                actions: Vec::new(),
            });
            for mount in &group.mounts {
                let detail = subvol_detail(mount)
                    .map(|d| format!("  {d}"))
                    .unwrap_or_default();
                rows.push(InspectRow::Item {
                    key: RowKey::Mount {
                        target: mount.target.clone(),
                    },
                    glyph: Glyph::Bullet,
                    text: format!("{}{detail}", mount.target),
                    actions: mount_actions(&mount.target),
                });
            }
        }
    }
    let available_count = available_rows.len();
    rows.extend(available_rows);
    let mut summary = capacity_summary(&groups, total);
    if available_count > 0 {
        summary.push_str(&format!(" · {available_count} mountable"));
    }
    Some(section(
        id,
        Some(summary),
        dim_badge(total.to_string()),
        rows,
        Vec::new(),
    ))
}

fn findings_section(report: &InspectReport) -> InspectSection {
    let id = SectionId::Findings;
    let device = &report.device;
    if device.warnings.is_empty() {
        let (glyph, text, summary) = match device.warning_indicator() {
            WarningIndicator::NotAssessed => (Glyph::None, "not assessed", "not assessed"),
            WarningIndicator::Assessed(_) => (Glyph::Ok, "no findings", "no findings"),
        };
        let mut section = section(
            id,
            Some(summary.to_string()),
            None,
            vec![item_row(RowKey::Section(id), glyph, text)],
            Vec::new(),
        );
        section.default_open = false;
        return section;
    }
    let worst = device.warning_severity();
    let error_count = device
        .warnings
        .iter()
        .filter(|w| w.severity == Severity::Error)
        .count();
    let warn_count = device
        .warnings
        .iter()
        .filter(|w| w.severity == Severity::Warn)
        .count();
    let info_count = device
        .warnings
        .iter()
        .filter(|w| w.severity == Severity::Info)
        .count();
    let mut seen_codes: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let rows = device
        .warnings
        .iter()
        .map(|warning| {
            let ordinal = {
                let entry = seen_codes.entry(warning.code.clone()).or_insert(0);
                let n = *entry;
                *entry += 1;
                n
            };
            let glyph = match warning.severity {
                Severity::Ok => Glyph::Ok,
                Severity::Info => Glyph::Bullet,
                Severity::Warn | Severity::Error => Glyph::Warn,
            };
            let mut row = item_row(
                RowKey::Finding {
                    code: warning.code.clone(),
                    ordinal,
                },
                glyph,
                format!(
                    "{} [{}] {}",
                    warning.severity.label(),
                    warning.code,
                    warning.message
                ),
            );
            if warning.code == "invalid-header" && device.luks_capable() {
                row.push_action(volume_row_action(ActionItem::RestoreHeader));
                row.push_action(volume_row_action(ActionItem::RepairHeader));
            }
            row
        })
        .collect();
    let (badge_text, badge_severity) = if error_count > 0 {
        let mut text = format!("ERROR {error_count}");
        if warn_count > 0 {
            text.push_str(&format!(" · WARN {warn_count}"));
        }
        if info_count > 0 {
            text.push_str(&format!(" · INFO {info_count}"));
        }
        (text, Some(Severity::Error))
    } else if warn_count > 0 {
        let mut text = format!("WARN {warn_count}");
        if info_count > 0 {
            text.push_str(&format!(" · INFO {info_count}"));
        }
        (text, Some(Severity::Warn))
    } else {
        (format!("INFO {info_count}"), Some(Severity::Info))
    };
    let mut section = section(
        id,
        None,
        Some(Badge {
            text: badge_text,
            severity: badge_severity,
        }),
        rows,
        Vec::new(),
    );
    section.default_open = worst >= Severity::Warn;
    section
}

fn header_backup_value(check: &crate::model::HeaderBackupCheck) -> String {
    let verdict = match check.verdict {
        crate::model::HeaderBackupVerdict::Missing => "missing",
        crate::model::HeaderBackupVerdict::Unreadable => "unreadable",
        crate::model::HeaderBackupVerdict::Invalid => "invalid",
        crate::model::HeaderBackupVerdict::Stale => "stale",
        crate::model::HeaderBackupVerdict::Match => "match",
    };
    let age = check.age_secs.map(|secs| {
        if secs >= 86_400 {
            format!("{}d old", secs / 86_400)
        } else if secs >= 3_600 {
            format!("{}h old", secs / 3_600)
        } else {
            format!("{secs}s old")
        }
    });
    match age {
        Some(age) => format!("{} ({verdict}, {age})", check.path.display()),
        None => format!("{} ({verdict})", check.path.display()),
    }
}

fn option_value<'a>(options: &'a [String], key: &str) -> Option<&'a str> {
    options.iter().find_map(|option| option.strip_prefix(key))
}

fn yes_no_or_unknown(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "1" | "true" => "yes",
        "no" | "0" | "false" => "no",
        _ => "?",
    }
}

fn container_section(report: &InspectReport) -> InspectSection {
    let id = SectionId::Container;
    let device = &report.device;
    let mut rows: Vec<InspectRow> = Vec::new();

    if let Some(entry) = &device.crypttab {
        if let Some(header_path) = entry.header_path() {
            if let Some(data) = &device.device_path {
                rows.push(field_row(id, "data_device", "Data device", data));
            }
            rows.push(field_row(id, "header_file", "Header file", header_path));
        }
    }

    if let Some(file) = &report.container_file {
        let value = match &file.resolved {
            Some(resolved) if resolved != &file.path => format!("{} → {resolved}", file.path),
            _ => file.path.clone(),
        };
        rows.push(field_row(id, "file", "File", value));
    } else if let Some(path) = &device.device_path {
        rows.push(field_row(id, "device", "Device", path.clone()));
    }

    if let Some(model) = device.backing.as_ref().and_then(|b| b.model.as_ref()) {
        rows.push(field_row(id, "model", "Model", model));
    }
    if let Some(partname) = device.backing.as_ref().and_then(|b| b.partname.as_ref()) {
        if !partname.is_empty() {
            rows.push(field_row(id, "partname", "Partition name", partname));
        }
    }
    if let Some(partlabel) = device.backing.as_ref().and_then(|b| b.partlabel.as_ref()) {
        if !partlabel.is_empty() {
            rows.push(field_row(id, "partlabel", "GPT label", partlabel));
        }
    }
    let size = device
        .backing
        .as_ref()
        .and_then(|b| b.size.as_deref())
        .or_else(|| {
            report
                .container_file
                .as_ref()
                .and_then(|file| file.size.as_deref())
        });
    if let Some(size) = size {
        rows.push(field_row(id, "size", "Size", size));
    }

    if let Some(file) = &report.container_file {
        let mut parts = Vec::new();
        if let Some(mode) = &file.mode {
            parts.push(mode.clone());
        }
        if let Some(uid) = file.uid {
            parts.push(format!("owner uid {uid}"));
        }
        if file.has_acl {
            parts.push("ACL".to_string());
        }
        if !parts.is_empty() {
            rows.push(field_row(
                id,
                "permissions",
                "Permissions",
                parts.join(" · "),
            ));
        }
    }

    if report.container_file.is_some() {
        if let Some(loop_device) = report.open_mode.as_ref().and_then(|m| m.device.as_ref()) {
            if loop_device.starts_with("/dev/loop") {
                rows.push(field_row(id, "loop_device", "Loop device", loop_device));
            }
        }
        if let Some(loop_backing) = report
            .open_mode
            .as_ref()
            .and_then(|m| m.loop_backing.as_ref())
        {
            let file_path = report.container_file.as_ref().map(|f| f.path.as_str());
            if Some(loop_backing.as_str()) != file_path {
                rows.push(field_row(id, "loop_backing", "Loop backing", loop_backing));
            }
        }
    }

    // Folded backing-device details (6.4).
    if let Some(backing) = &device.backing {
        if let Some(sec) = backing.logical_sector {
            rows.push(field_row(
                id,
                "logical_sector",
                "Logical sector",
                format!("{sec} B"),
            ));
        }
        if let Some(sec) = backing.physical_sector {
            rows.push(field_row(
                id,
                "physical_sector",
                "Physical sector",
                format!("{sec} B"),
            ));
        }
        if backing.read_only {
            rows.push(field_row(id, "read_only", "Read-only", "yes"));
        }
        if let Some(serial) = &backing.serial {
            rows.push(field_row(id, "serial", "Serial", serial));
        }
        if let Some(wwn) = &backing.wwn {
            rows.push(field_row(id, "wwn", "WWN", wwn));
        }
    }

    let path = report
        .container_file
        .as_ref()
        .map(|f| f.path.as_str())
        .or(device.device_path.as_deref())
        .or(device.container.as_deref())
        .unwrap_or(&device.key);
    let mut parts = Vec::new();
    if let Some(model) = device.backing.as_ref().and_then(|b| b.model.as_deref()) {
        let model = model.trim();
        if !model.is_empty() {
            parts.push(crate::render::table::truncate_end(model, 50));
        }
    }
    if let Some(size) = size.filter(|size| !size.is_empty()) {
        parts.push(size.to_string());
    }
    parts.push(path.to_string());
    section(id, Some(parts.join(" · ")), None, rows, Vec::new())
}

fn hardware_sources_section(report: &InspectReport) -> Option<InspectSection> {
    let id = SectionId::HardwareSources;
    let mut rows: Vec<InspectRow> = Vec::new();
    let options = report
        .device
        .crypttab
        .as_ref()
        .map(|e| e.options.as_slice())
        .unwrap_or(&[]);

    if let Some(device) = option_value(options, "fido2-device=") {
        if !device.is_empty() {
            let mut parts = vec![device.to_string()];
            if let Some(v) = option_value(options, "fido2-pin=") {
                parts.push(format!("client PIN {}", yes_no_or_unknown(v)));
            }
            if let Some(v) = option_value(options, "fido2-up=") {
                parts.push(format!("user presence {}", yes_no_or_unknown(v)));
            }
            if let Some(v) = option_value(options, "fido2-uv=") {
                parts.push(format!("user verification {}", yes_no_or_unknown(v)));
            }
            rows.push(field_row(id, "fido2", "FIDO2", parts.join(" · ")));
        }
    }

    if let Some(device) = option_value(options, "tpm2-device=") {
        if !device.is_empty() {
            let mut parts = vec![device.to_string()];
            if let Some(v) = option_value(options, "tpm2-pcrs=") {
                if !v.is_empty() {
                    parts.push(format!("PCRs {v}"));
                }
            }
            if let Some(v) = option_value(options, "tpm2-pin=") {
                parts.push(format!("PIN {}", yes_no_or_unknown(v)));
            }
            rows.push(field_row(id, "tpm2", "TPM2", parts.join(" · ")));
        }
    }

    let pkcs11 = option_value(options, "pkcs11-uri=")
        .filter(|v| !v.is_empty())
        .or_else(|| option_value(options, "pkcs11-token-uri=").filter(|v| !v.is_empty()));
    if let Some(uri) = pkcs11 {
        let mut value = uri.to_string();
        if option_value(options, "pkcs11-pin=").is_some_and(|v| !v.is_empty()) {
            value.push_str(" · PIN set");
        }
        rows.push(field_row(id, "pkcs11", "PKCS#11", value));
    }

    if let Some(script) = option_value(options, "keyscript=") {
        if !script.is_empty() {
            rows.push(field_row(id, "keyscript", "Keyscript", script));
        }
    }

    if let Some(keyfile) = &report.keyfile {
        match keyfile.kind {
            crate::model::KeyfileKind::BlockDevice => {
                rows.push(field_row(
                    id,
                    "key_device",
                    "Key device",
                    format!("{} (block device)", keyfile.path),
                ));
            }
            crate::model::KeyfileKind::Keyscript
                if option_value(options, "keyscript=").is_none() =>
            {
                rows.push(field_row(
                    id,
                    "keyscript",
                    "Keyscript",
                    keyfile.path.clone(),
                ));
            }
            _ => {}
        }
    }

    if rows.is_empty() {
        return None;
    }
    let summary = rows
        .iter()
        .filter_map(|row| match row {
            InspectRow::Field { label, .. } => Some(label.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" · ");
    Some(section(id, Some(summary), None, rows, Vec::new()))
}

fn volume_header_section(report: &InspectReport, volume_actions: &[ActionItem]) -> InspectSection {
    let device = &report.device;
    let id = SectionId::VolumeHeader;
    let mut rows: Vec<InspectRow> = Vec::new();
    rows.push(field_row(
        id,
        "type",
        "Type",
        device.volume_format().label(),
    ));
    let summary: String;
    match &device.header {
        HeaderProbe::Valid(header) => {
            let parts: Vec<String> = [
                Some(device.volume_format().label().to_string()),
                header.cipher.clone(),
                header.key_size.clone(),
            ]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .collect();
            summary = if parts.is_empty() {
                "VALID".to_string()
            } else {
                parts.join(" · ")
            };
            rows.push(field_row(id, "header", "Header", "VALID"));
            rows.push(field_row(
                id,
                "version",
                "Version",
                header.version.to_string(),
            ));
            // LUKS1 has no label field; only LUKS2 carries one.
            if header.version == 2 {
                if let Some(label) = &header.label {
                    if !label.is_empty() {
                        rows.push(field_row(id, "label", "Label", label));
                    }
                }
            }
            if !header.uuid.is_empty() {
                rows.push(field_row(id, "uuid", "UUID", header.uuid.clone()));
            }
            if let Some(cipher) = &header.cipher {
                rows.push(field_row(id, "cipher", "Cipher", cipher));
            }
            if let Some(key_size) = &header.key_size {
                rows.push(field_row(id, "key_size", "Key size", key_size));
            }
            if let Some(pbkdf) = &header.pbkdf {
                rows.push(field_row(id, "pbkdf", "PBKDF", pbkdf));
            }
            if header.version == 2 {
                if let Some(subsystem) = &header.subsystem {
                    if !subsystem.is_empty() {
                        rows.push(field_row(id, "subsystem", "Subsystem", subsystem));
                    }
                }
                if !header.requirements.is_empty() {
                    rows.push(field_row(
                        id,
                        "requirements",
                        "Requirements",
                        header.requirements.join(", "),
                    ));
                }
            }
        }
        HeaderProbe::Bitlk(header) => {
            summary = "BITLK".to_string();
            rows.push(field_row(id, "header", "Header", "BITLK"));
            if let Some(version) = &header.version {
                rows.push(field_row(id, "version", "Version", version));
            }
            if let Some(guid) = &header.guid {
                rows.push(field_row(id, "guid", "GUID", guid));
            }
            if let Some(description) = &header.description {
                rows.push(field_row(id, "description", "Description", description));
            }
            if let Some(cipher) = &header.cipher {
                rows.push(field_row(id, "cipher", "Cipher", cipher));
            }
            if let Some(key_size) = &header.key_size {
                rows.push(field_row(id, "key_size", "Key size", key_size));
            }
            if let Some(created) = &header.created {
                rows.push(field_row(id, "created", "Created", created));
            }
            for slot in &header.keyslots {
                rows.push(item_row(
                    RowKey::Section(id),
                    Glyph::Bullet,
                    format!(
                        "Key slot {}: {}",
                        slot.id,
                        slot.protection.as_deref().unwrap_or("(unknown protection)")
                    ),
                ));
            }
        }
        HeaderProbe::Tcrypt(header) => {
            summary = "TCRYPT".to_string();
            let declared = header.cipher.is_none()
                && header.key_size.is_none()
                && !header.veracrypt
                && !header.hidden
                && !header.system;
            if declared {
                rows.push(field_row(
                    id,
                    "header",
                    "Header",
                    "TCRYPT (declared; passphrase required to dump)",
                ));
            } else {
                rows.push(field_row(id, "header", "Header", "TCRYPT"));
                if let Some(cipher) = &header.cipher {
                    rows.push(field_row(id, "cipher", "Cipher", cipher));
                }
                if let Some(key_size) = &header.key_size {
                    rows.push(field_row(id, "key_size", "Key size", key_size));
                }
            }
            if header.veracrypt {
                rows.push(field_row(id, "veracrypt", "VeraCrypt", "yes"));
            }
            if header.hidden {
                rows.push(field_row(id, "hidden", "Hidden header", "yes"));
            }
            if header.system {
                rows.push(field_row(id, "system", "System volume", "yes"));
            }
        }
        HeaderProbe::Plain => {
            summary = "PLAIN".to_string();
            rows.push(field_row(
                id,
                "header",
                "Header",
                "PLAIN (no on-disk header)",
            ));
            if let Some(entry) = &device.crypttab {
                let cipher = entry.options.iter().find_map(|o| o.strip_prefix("cipher="));
                let size = entry.options.iter().find_map(|o| o.strip_prefix("size="));
                if let Some(cipher) = cipher {
                    rows.push(field_row(id, "cipher", "Cipher", cipher));
                }
                if let Some(size) = size {
                    rows.push(field_row(id, "key_size", "Key size", size));
                }
            }
        }
        HeaderProbe::Invalid => {
            summary = "INVALID".to_string();
            rows.push(field_row(id, "header", "Header", "INVALID"));
        }
        HeaderProbe::Na => {
            summary = "N/A".to_string();
            rows.push(field_row(id, "header", "Header", "N/A"));
        }
    }
    // Live mapping parameters fill gaps in the on-disk header; a value the
    // header already shows is not repeated. Active rows get their own row key:
    // reusing the header's key would duplicate a selectable row.
    if let Some(mode) = &report.open_mode {
        for (header_id, active_id, label, active) in [
            (
                "cipher",
                "cipher_active",
                "Cipher (active)",
                mode.cipher.as_deref(),
            ),
            (
                "key_size",
                "key_size_active",
                "Key size (active)",
                mode.key_size.as_deref(),
            ),
            (
                "type",
                "type_active",
                "Type (active)",
                mode.r#type.as_deref(),
            ),
        ] {
            let Some(active) = active.filter(|value| !value.is_empty()) else {
                continue;
            };
            let already_shown = rows.iter().any(|row| {
                matches!(
                    row,
                    InspectRow::Field {
                        key: RowKey::Field(SectionId::VolumeHeader, id),
                        value,
                        ..
                    } if *id == header_id && value.text() == active
                )
            });
            if !already_shown {
                rows.push(field_row(id, active_id, label, active));
            }
        }
    }
    if let Some(check) = &report.header_backup {
        let mut row = field_row(
            id,
            "header_backup",
            "Header backup",
            header_backup_value(check),
        );
        row.push_action(row_action(
            KeyCode::Char('v'),
            "verify",
            InspectAction::VerifyHeaderBackup {
                device: device.key.clone(),
            },
            false,
            false,
        ));
        rows.push(row);
    }
    let mut actions = volume_actions_filtered(
        volume_actions,
        &[
            ActionItem::BackupHeader,
            ActionItem::EditLabel,
            ActionItem::RestoreHeader,
            ActionItem::RepairHeader,
            ActionItem::ConvertToLuks2,
        ],
    );
    if device.luks_capable() {
        actions.push(row_action(
            KeyCode::Char('v'),
            "verify",
            InspectAction::VerifyHeaderBackup {
                device: device.key.clone(),
            },
            false,
            false,
        ));
    }
    section(id, Some(summary), None, rows, actions)
}

fn keyslots_section(
    report: &InspectReport,
    volume_actions: &[ActionItem],
) -> Option<InspectSection> {
    let header = report.device.header.header()?;
    let slots = header.enabled_slots();
    if slots.is_empty() {
        return None;
    }

    struct SlotCols {
        slot: String,
        kind: String,
        pbkdf: String,
        iterations: String,
        memory: String,
        threads: String,
        token: String,
    }

    let rows_data: Vec<SlotCols> = slots
        .iter()
        .map(|slot| {
            let toks: Vec<String> = header
                .tokens
                .iter()
                .filter(|t| t.keyslots.contains(&slot.id))
                .map(|t| {
                    let short = t.kind.strip_prefix("systemd-").unwrap_or(&t.kind);
                    format!("{short} #{}", t.id)
                })
                .collect();
            SlotCols {
                slot: slot.id.to_string(),
                kind: slot.kind.clone(),
                pbkdf: slot.pbkdf.clone().unwrap_or_else(|| "--".to_string()),
                iterations: slot
                    .iterations
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "--".to_string()),
                memory: slot
                    .memory_kib
                    .map(|v| format!("{v} KiB"))
                    .unwrap_or_else(|| "--".to_string()),
                threads: slot
                    .threads
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "--".to_string()),
                token: if toks.is_empty() {
                    "--".to_string()
                } else {
                    toks.join(",")
                },
            }
        })
        .collect();

    let headers = [
        "Slot",
        "Kind",
        "PBKDF",
        "Iterations",
        "Memory",
        "Threads",
        "Token",
    ];
    let mut widths = headers.map(UnicodeWidthStr::width);
    for row in &rows_data {
        widths[0] = widths[0].max(UnicodeWidthStr::width(row.slot.as_str()));
        widths[1] = widths[1].max(UnicodeWidthStr::width(row.kind.as_str()));
        widths[2] = widths[2].max(UnicodeWidthStr::width(row.pbkdf.as_str()));
        widths[3] = widths[3].max(UnicodeWidthStr::width(row.iterations.as_str()));
        widths[4] = widths[4].max(UnicodeWidthStr::width(row.memory.as_str()));
        widths[5] = widths[5].max(UnicodeWidthStr::width(row.threads.as_str()));
        widths[6] = widths[6].max(UnicodeWidthStr::width(row.token.as_str()));
    }

    let format_row = |cols: [&str; 7]| -> String {
        // Right-align numeric-ish columns: Iterations, Memory, Threads.
        [
            pad_cell(cols[0], widths[0], Align::Left),
            pad_cell(cols[1], widths[1], Align::Left),
            pad_cell(cols[2], widths[2], Align::Left),
            pad_cell(cols[3], widths[3], Align::Right),
            pad_cell(cols[4], widths[4], Align::Right),
            pad_cell(cols[5], widths[5], Align::Right),
            pad_cell(cols[6], widths[6], Align::Left),
        ]
        .join("  ")
    };

    let mut rows = Vec::new();
    rows.push(InspectRow::Item {
        key: RowKey::Section(SectionId::KeySlots),
        glyph: Glyph::None,
        text: format_row(headers),
        actions: Vec::new(),
    });
    for (slot, cols) in slots.iter().zip(rows_data.iter()) {
        let slot_tokens: Vec<_> = header
            .tokens
            .iter()
            .filter(|t| t.keyslots.contains(&slot.id))
            .collect();
        let actions = if let Some(tok) = slot_tokens.first() {
            vec![
                row_action(
                    KeyCode::Enter,
                    "show token",
                    InspectAction::ShowToken {
                        device: report.device.key.clone(),
                        token_id: tok.id,
                    },
                    false,
                    true,
                ),
                row_action(
                    KeyCode::Char('r'),
                    "remove",
                    InspectAction::RemoveKey {
                        device: report.device.key.clone(),
                        slot: slot.id,
                    },
                    true,
                    false,
                ),
            ]
        } else {
            vec![
                row_action(
                    KeyCode::Enter,
                    "edit",
                    InspectAction::EditKey {
                        device: report.device.key.clone(),
                        slot: slot.id,
                    },
                    false,
                    true,
                ),
                row_action(
                    KeyCode::Char('r'),
                    "remove",
                    InspectAction::RemoveKey {
                        device: report.device.key.clone(),
                        slot: slot.id,
                    },
                    true,
                    false,
                ),
                row_action(
                    KeyCode::Char('d'),
                    "re-derive",
                    InspectAction::ConvertKey {
                        device: report.device.key.clone(),
                        slot: slot.id,
                    },
                    false,
                    false,
                ),
            ]
        };
        rows.push(InspectRow::Item {
            key: RowKey::KeySlot(slot.id),
            glyph: Glyph::Bullet,
            text: format_row([
                cols.slot.as_str(),
                cols.kind.as_str(),
                cols.pbkdf.as_str(),
                cols.iterations.as_str(),
                cols.memory.as_str(),
                cols.threads.as_str(),
                cols.token.as_str(),
            ]),
            actions,
        });
    }
    let mut actions = vec![row_action(
        KeyCode::Char('c'),
        "create",
        InspectAction::CreateKey {
            device: report.device.key.clone(),
        },
        false,
        false,
    )];
    actions.extend(volume_actions_filtered(volume_actions, &[ActionItem::Keys]));
    let token_bound = slots
        .iter()
        .filter(|slot| header.tokens.iter().any(|t| t.keyslots.contains(&slot.id)))
        .count();
    let summary = if token_bound > 0 {
        format!("{} enabled · {token_bound} token-bound", slots.len())
    } else {
        format!("{} enabled", slots.len())
    };
    Some(section(
        SectionId::KeySlots,
        Some(summary),
        None,
        rows,
        actions,
    ))
}

fn strip_subvol_suffix(source: &str) -> &str {
    if source.ends_with(']') {
        if let Some(bracket) = source.rfind('[') {
            if bracket > 0 {
                return &source[..bracket];
            }
        }
    }
    source
}

pub(crate) fn lv_matches_source(lv: &crate::model::LvInfo, source: &str) -> bool {
    let source = strip_subvol_suffix(source);
    lv.path == source
        || source
            == format!(
                "/dev/mapper/{}",
                crate::backend::lvm::dm_name(&lv.vg, &lv.name)
            )
        || source == format!("/dev/{}/{}", lv.vg, lv.name)
}

/// Attach thin-pool references (from `LvmReport.pools`) to capacity groups.
pub fn fill_capacity_pools(groups: &mut [CapacityGroup], report: &InspectReport) {
    let Some(lvm) = &report.lvm else { return };
    for group in groups.iter_mut() {
        if group.pool.is_some() {
            continue;
        }
        for mount in &group.mounts {
            let matched = lvm
                .lvs
                .iter()
                .find(|lv| lv_matches_source(lv, &mount.source));
            let pool_ref = matched.and_then(|lv| {
                let pool_name = lv.pool.clone().or_else(|| {
                    lvm.pools
                        .iter()
                        .find(|p| p.vg == lv.vg && p.name == lv.name)
                        .map(|p| p.name.clone())
                })?;
                lvm.pools
                    .iter()
                    .find(|p| p.vg == lv.vg && p.name == pool_name)
                    .map(|p| ThinPoolRef {
                        vg: p.vg.clone(),
                        name: p.name.clone(),
                        data_percent: p.data_percent,
                        metadata_percent: p.metadata_percent,
                    })
            });
            if pool_ref.is_some() {
                group.pool = pool_ref;
                break;
            }
        }
    }
}

fn lvm_section(report: &InspectReport) -> Option<InspectSection> {
    let lvm = report.lvm.as_ref()?;
    if lvm.vgs.is_empty() && lvm.lvs.is_empty() && lvm.pools.is_empty() {
        return None;
    }
    let id = SectionId::Lvm;
    let mut rows = Vec::new();
    for vg in &lvm.vgs {
        rows.push(item_row(
            RowKey::LvmVg {
                name: vg.name.clone(),
            },
            Glyph::None,
            format!(
                "VG {} · {} · {} free · {} LVs",
                vg.name, vg.size, vg.free, vg.lv_count
            ),
        ));
        for lv in lvm
            .lvs
            .iter()
            .filter(|lv| lv.vg == vg.name && !lv.attr.starts_with('t'))
        {
            let mut text = format!("{}  {}", lv.name, lv.size);
            let mounts: Vec<&MountPoint> = report
                .device
                .mounts
                .iter()
                .filter(|mount| lv_matches_source(lv, &mount.source))
                .collect();
            if let Some(first) = mounts.first() {
                if let Some(fstype) = &first.fstype {
                    text.push_str(&format!("  {fstype}"));
                }
                let targets: Vec<&str> = mounts.iter().map(|m| m.target.as_str()).collect();
                text.push_str(&format!("  {}", targets.join(" ")));
            }
            rows.push(item_row(
                RowKey::LvmLv {
                    path: lv.path.clone(),
                },
                Glyph::Bullet,
                text,
            ));
        }
        for pool in lvm.pools.iter().filter(|pool| pool.vg == vg.name) {
            let worst = [pool.data_percent, pool.metadata_percent]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(0);
            let text = format!(
                "Thin pool {}/{}  {}  data {} · metadata {}",
                pool.vg,
                pool.name,
                pool.size,
                pool.data_percent
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| "--%".into()),
                pool.metadata_percent
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| "--%".into())
            );
            rows.push(item_row(
                RowKey::ThinPool {
                    vg: pool.vg.clone(),
                    name: pool.name.clone(),
                },
                if worst >= 90 {
                    Glyph::Warn
                } else {
                    Glyph::Bullet
                },
                text,
            ));
        }
    }
    let summary = lvm
        .vgs
        .iter()
        .map(|vg| vg.name.clone())
        .collect::<Vec<_>>()
        .join(", ");
    Some(section(
        id,
        Some(summary),
        dim_badge(format!("{} LVs", lvm.lvs.len())),
        rows,
        Vec::new(),
    ))
}

fn fstab_section(report: &InspectReport) -> Option<InspectSection> {
    if report.fstab.is_empty() {
        return None;
    }
    let id = SectionId::Fstab;
    // RowKey::Fstab is keyed by target, so duplicate targets collapse to the
    // first entry (matching mount semantics: one target, one mount).
    let mut seen_targets = std::collections::BTreeSet::new();
    let entries: Vec<&crate::model::FstabRef> = report
        .fstab
        .iter()
        .filter(|entry| seen_targets.insert(entry.target.clone()))
        .collect();
    let headers = ["Target", "Spec", "Type", "Options"];
    let data: Vec<[&str; 4]> = entries
        .iter()
        .map(|entry| {
            [
                entry.target.as_str(),
                entry.spec.as_str(),
                entry.fstype.as_str(),
                entry.options.as_str(),
            ]
        })
        .collect();
    let mut widths = headers.map(UnicodeWidthStr::width);
    for row in &data {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(UnicodeWidthStr::width(*cell));
        }
    }
    let format_row = |cells: [&str; 4]| {
        format!(
            "{}  {}  {}  {}",
            pad_cell(cells[0], widths[0], Align::Left),
            pad_cell(cells[1], widths[1], Align::Left),
            pad_cell(cells[2], widths[2], Align::Left),
            cells[3],
        )
    };
    let mut rows = vec![InspectRow::Item {
        key: RowKey::Section(id),
        glyph: Glyph::None,
        text: format_row(headers),
        actions: Vec::new(),
    }];
    for (entry, cells) in entries.iter().zip(data.iter()) {
        let mounted = report
            .device
            .mounts
            .iter()
            .any(|mount| mount.target == entry.target);
        // Browsing is offered by the Filesystem section; fstab rows only
        // keep the mount action when the target is not mounted.
        let actions = if mounted {
            Vec::new()
        } else {
            vec![row_action(
                KeyCode::Enter,
                "mount",
                InspectAction::Mount {
                    target: entry.target.clone(),
                },
                false,
                true,
            )]
        };
        rows.push(InspectRow::Item {
            key: RowKey::Fstab {
                target: entry.target.clone(),
            },
            glyph: if mounted { Glyph::Ok } else { Glyph::Bullet },
            text: format_row(*cells),
            actions,
        });
    }
    Some(section(
        id,
        None,
        dim_badge(entries.len().to_string()),
        rows,
        Vec::new(),
    ))
}

/// Pure section builder: the only place that decides order, empty-section
/// omission and default expansion.
fn tokens_section(report: &InspectReport) -> Option<InspectSection> {
    let header = match &report.device.header {
        crate::model::HeaderProbe::Valid(h) => h,
        _ => return None,
    };
    if header.tokens.is_empty() {
        return None;
    }
    let id = SectionId::Tokens;
    let device = report.device.key.clone();
    let enabled: std::collections::BTreeSet<u32> =
        header.enabled_slots().iter().map(|s| s.id).collect();

    let detail_for = |t: &crate::model::LuksToken| -> String {
        let m = &t.metadata;
        let mut parts: Vec<String> = Vec::new();
        if t.kind == "systemd-fido2" {
            if let Some(rp) = m.get("fido2-rp") {
                parts.push(format!("rp {rp}"));
            }
            if let Some(v) = m.get("fido2-clientPin-required") {
                parts.push(format!("pin {v}"));
            }
            if let Some(v) = m.get("fido2-up-required") {
                parts.push(format!("up {v}"));
            }
            if let Some(v) = m.get("fido2-uv-required") {
                parts.push(format!("uv {v}"));
            }
        } else if t.kind == "systemd-tpm2" {
            let pcrs = m.get("tpm2-pcrs");
            let bank = m.get("tpm2-pcr-bank");
            match (bank, pcrs) {
                (Some(bank), Some(pcrs)) => parts.push(format!("pcr {bank}:{pcrs}")),
                (None, Some(pcrs)) => parts.push(format!("pcr {pcrs}")),
                // A bank without a PCR list is not a `pcr bank:mask` value.
                (Some(bank), None) => parts.push(format!("bank {bank}")),
                (None, None) => {}
            }
            let has_policy = pcrs.is_some()
                || bank.is_some()
                || m.contains_key("tpm2-pin")
                || m.contains_key("tpm2_pcrlock")
                || m.contains_key("tpm2-pcrlock");
            if let Some(v) = m.get("tpm2-pin") {
                parts.push(format!("pin {v}"));
            } else if has_policy {
                parts.push("pin no".into());
            }
            if let Some(v) = m.get("tpm2-pcrlock").or_else(|| m.get("tpm2_pcrlock")) {
                parts.push(format!("pcrlock {v}"));
            }
        } else if t.kind == "systemd-pkcs11" {
            if let Some(uri) = m.get("pkcs11-uri") {
                parts.push(uri.clone());
            }
        } else {
            for (k, v) in m.iter().take(2) {
                parts.push(format!("{k}={v}"));
            }
        }
        let s = if parts.is_empty() {
            if m.is_empty() {
                "--".to_string()
            } else {
                m.iter()
                    .take(2)
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" · ")
            }
        } else {
            parts.join(" · ")
        };
        if s.chars().count() > 72 {
            let mut out: String = s.chars().take(71).collect();
            out.push('…');
            out
        } else {
            s
        }
    };

    let headers = ["Token", "Type", "Slot", "Detail"];
    let mut widths = headers.map(UnicodeWidthStr::width);
    let row_data: Vec<(String, String, String, String)> = header
        .tokens
        .iter()
        .map(|t| {
            let slot = if t.keyslots.is_empty() {
                "--".to_string()
            } else {
                t.keyslots
                    .iter()
                    .map(|s| {
                        if enabled.contains(s) {
                            s.to_string()
                        } else {
                            format!("{s} (missing)")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            };
            (t.id.to_string(), t.kind.clone(), slot, detail_for(t))
        })
        .collect();
    for (a, b, c, _d) in &row_data {
        widths[0] = widths[0].max(UnicodeWidthStr::width(a.as_str()));
        widths[1] = widths[1].max(UnicodeWidthStr::width(b.as_str()));
        widths[2] = widths[2].max(UnicodeWidthStr::width(c.as_str()));
        // don't stretch for detail; it's the last/truncatable column
    }
    let format_row = |cols: [&str; 4]| -> String {
        format!(
            "{}  {}  {}  {}",
            pad_cell(cols[0], widths[0], Align::Left),
            pad_cell(cols[1], widths[1], Align::Left),
            pad_cell(cols[2], widths[2], Align::Left),
            cols[3],
        )
    };

    let mut rows: Vec<InspectRow> = Vec::new();
    rows.push(InspectRow::Item {
        key: RowKey::Section(id),
        glyph: Glyph::None,
        text: format_row(headers),
        actions: Vec::new(),
    });
    for (token, (tok, kind, slot, detail)) in header.tokens.iter().zip(row_data.iter()) {
        let token_id = token.id;
        rows.push(InspectRow::Item {
            key: RowKey::Token(token_id),
            glyph: Glyph::Bullet,
            text: format_row([tok.as_str(), kind.as_str(), slot.as_str(), detail.as_str()]),
            actions: vec![
                row_action(
                    KeyCode::Enter,
                    "show",
                    InspectAction::ShowToken {
                        device: device.clone(),
                        token_id,
                    },
                    false,
                    true,
                ),
                row_action(
                    KeyCode::Char('x'),
                    "export",
                    InspectAction::ExportToken {
                        device: device.clone(),
                        token_id,
                    },
                    false,
                    false,
                ),
                row_action(
                    KeyCode::Char('d'),
                    "remove",
                    InspectAction::RemoveToken {
                        device: device.clone(),
                        token_id,
                    },
                    true,
                    false,
                ),
            ],
        });
    }
    let header_actions = vec![row_action(
        KeyCode::Char('i'),
        "import",
        InspectAction::ImportToken { device },
        false,
        false,
    )];
    let summary = header
        .tokens
        .iter()
        .map(|t| {
            if t.keyslots.is_empty() {
                t.kind.clone()
            } else {
                format!(
                    "{} → slot {}",
                    t.kind,
                    t.keyslots
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            }
        })
        .collect::<Vec<_>>()
        .join(" · ");
    Some(section(
        id,
        Some(summary),
        dim_badge(format!("{}", header.tokens.len())),
        rows,
        header_actions,
    ))
}

pub fn build_sections(
    report: &InspectReport,
    volume_actions: &[ActionItem],
) -> Vec<InspectSection> {
    let mut by_id: std::collections::HashMap<SectionId, InspectSection> =
        std::collections::HashMap::new();
    let mut put = |section: InspectSection| {
        by_id.insert(section.id, section);
    };
    put(overview_section(report, volume_actions));
    if let Some(s) = stack_section(report) {
        put(s);
    }
    put(container_section(report));
    if let Some(s) = capacity_section(report) {
        put(s);
    }
    put(findings_section(report));
    put(volume_header_section(report, volume_actions));
    if let Some(s) = keyslots_section(report, volume_actions) {
        put(s);
    }
    if let Some(s) = tokens_section(report) {
        put(s);
    }
    if let Some(s) = hardware_sources_section(report) {
        put(s);
    }
    put(crypttab_section(report, volume_actions));
    if let Some(s) = lvm_section(report) {
        put(s);
    }
    if let Some(s) = fstab_section(report) {
        put(s);
    }
    let mut sections: Vec<InspectSection> = SECTION_ORDER
        .iter()
        .filter_map(|id| by_id.remove(id))
        .collect();
    if report.device.reencrypting() {
        restrict_to_resume(&mut sections);
    }
    sections
}

/// A LUKS2 reencryption is in progress: suppress every mutating inspect
/// action and keep only the resume handoff (Overview header and the
/// reencryption finding row). `Enter` on the finding starts the handoff.
fn restrict_to_resume(sections: &mut [InspectSection]) {
    for section in sections.iter_mut() {
        section.actions.clear();
        for row in section.rows.iter_mut() {
            let is_reencryption_finding = matches!(
                row.key(),
                RowKey::Finding { code, .. } if code == "reencryption-in-progress"
            );
            row.clear_actions();
            if is_reencryption_finding {
                let mut resume = volume_row_action(ActionItem::ResumeReencrypt);
                resume.primary = true;
                row.push_action(resume);
            }
        }
        if section.id == SectionId::Overview {
            section
                .actions
                .push(volume_row_action(ActionItem::ResumeReencrypt));
        }
    }
}

pub fn default_collapsed(sections: &[InspectSection]) -> BTreeSet<SectionId> {
    sections
        .iter()
        .filter(|section| !section.default_open)
        .map(|section| section.id)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleRow {
    pub key: RowKey,
    pub section: SectionId,
    pub header: bool,
}

/// Flattened visible rows: headers always, body rows only when expanded.
pub fn visible_rows(
    sections: &[InspectSection],
    collapsed: &BTreeSet<SectionId>,
) -> Vec<VisibleRow> {
    let mut out = Vec::new();
    for section in sections {
        out.push(VisibleRow {
            key: RowKey::Section(section.id),
            section: section.id,
            header: true,
        });
        if !collapsed.contains(&section.id) {
            for row in &section.rows {
                if row.is_selectable() {
                    out.push(VisibleRow {
                        key: row.key().clone(),
                        section: section.id,
                        header: false,
                    });
                }
            }
        }
    }
    out
}

pub fn reconcile_collapsed(
    old_sections: &[InspectSection],
    new_sections: &[InspectSection],
    mut collapsed: BTreeSet<SectionId>,
) -> BTreeSet<SectionId> {
    let old_ids: BTreeSet<SectionId> = old_sections.iter().map(|section| section.id).collect();
    for section in new_sections {
        if !old_ids.contains(&section.id) && !section.default_open {
            collapsed.insert(section.id);
        }
    }
    collapsed
}

pub fn selectable_keys(
    sections: &[InspectSection],
    collapsed: &BTreeSet<SectionId>,
) -> Vec<RowKey> {
    visible_rows(sections, collapsed)
        .into_iter()
        .map(|row| row.key)
        .collect()
}

/// Keep `selected` if it is still visible, else fall back to the Overview header.
pub fn normalize_selection(
    sections: &[InspectSection],
    collapsed: &BTreeSet<SectionId>,
    selected: &RowKey,
) -> RowKey {
    let keys = selectable_keys(sections, collapsed);
    if keys.iter().any(|key| key == selected) {
        return selected.clone();
    }
    let overview = RowKey::Section(SectionId::Overview);
    if keys.contains(&overview) {
        return overview;
    }
    keys.into_iter().next().unwrap_or(overview)
}

pub fn actions_for_key(sections: &[InspectSection], key: &RowKey) -> Vec<RowAction> {
    for section in sections {
        if *key == RowKey::Section(section.id) {
            return section.actions.clone();
        }
        for row in &section.rows {
            if row.key() == key {
                return row.actions().to_vec();
            }
        }
    }
    Vec::new()
}

pub fn primary_action(actions: &[RowAction]) -> Option<&RowAction> {
    actions.iter().find(|action| action.primary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CrypttabEntry, Device, DeviceSource, FileIdentity, FsInfo, HeaderBackupCheck,
        HeaderBackupVerdict, HeaderProbe, KeySlot, LsblkInfo, LuksHeader, OpenMode, Severity,
        Warning,
    };

    fn mount(target: &str, key: Option<&str>, df_percent: Option<(&str, &str)>) -> MountPoint {
        MountPoint {
            target: target.into(),
            source: "/dev/mapper/cryptroot".into(),
            fstype: Some("btrfs".into()),
            options: Some("rw,subvol=/@x".into()),
            label: None,
            uuid: None,
            df: df_percent.map(|(used, percent)| DfUsage {
                size: "100G".into(),
                used: used.into(),
                avail: "60G".into(),
                percent: percent.into(),
                estimated: false,
            }),
            capacity_key: key.map(str::to_string),
            fsroot: Some("/@x".into()),
            stack: vec!["sda2".into(), "cryptroot".into()],
            stack_nodes: Vec::new(),
        }
    }

    fn report() -> InspectReport {
        InspectReport {
            device: Device {
                stack: Vec::new(),
                key: "cryptroot".into(),
                name: "cryptroot".into(),
                display: None,
                source: DeviceSource::Crypttab("cryptroot".into()),
                container: Some("/dev/sda2".into()),
                device_path: Some("/dev/sda2".into()),
                crypttab: Some(CrypttabEntry {
                    name: "cryptroot".into(),
                    device: "/dev/sda2".into(),
                    keyfile: "-".into(),
                    options: vec!["luks".into()],
                }),
                mapper: Some("cryptroot".into()),
                open: OpenState::Opened,
                header: HeaderProbe::Valid(LuksHeader {
                    version: 2,
                    uuid: "uuid-1".into(),
                    label: None,
                    subsystem: None,
                    cipher: Some("aes-xts-plain64".into()),
                    key_size: Some("512 bits".into()),
                    pbkdf: Some("argon2id".into()),
                    keyslots: vec![KeySlot {
                        id: 0,
                        kind: "luks2".into(),
                        enabled: true,
                        pbkdf: Some("argon2id".into()),
                        iterations: Some(1000),
                        memory_kib: None,
                        threads: None,
                    }],
                    tokens: Vec::new(),
                    requirements: Vec::new(),
                }),
                format: crate::model::VolumeFormat::Luks2,
                uid: Some("uuid-1".into()),
                backing: Some(LsblkInfo {
                    model: Some("SSD".into()),
                    ..Default::default()
                }),
                fs: Some(FsInfo {
                    fstype: "ext4".into(),
                    uuid: None,
                    label: None,
                }),
                mounts: Vec::new(),
                lvm: crate::model::LvmInfo::None,
                warnings: Vec::new(),
            },
            keyfile: None,
            open_mode: None,
            fstab: vec![crate::model::FstabRef {
                spec: "UUID=fs-1".into(),
                target: "/data".into(),
                fstype: "ext4".into(),
                options: "defaults".into(),
            }],
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }
    }

    #[test]
    fn collapsed_section_headers_do_not_repeat_gist() {
        let mut report = report();
        report.device.mounts = vec![mount("/data", Some("fs:8:2"), Some(("40G", "40%")))];
        report.device.warnings = vec![Warning {
            code: "x".into(),
            severity: Severity::Warn,
            message: "x".into(),
        }];
        let sections = build_sections(&report, &[]);
        let section = |id: SectionId| sections.iter().find(|s| s.id == id).unwrap();

        let fs = section(SectionId::Filesystem);
        assert_eq!(fs.summary.as_deref(), Some("100G · 60% free"));
        assert_eq!(fs.badge.as_ref().map(|b| b.text.as_str()), Some("1"));

        let slots = section(SectionId::KeySlots);
        assert_eq!(slots.summary.as_deref(), Some("1 enabled"));
        assert_eq!(slots.badge, None);

        let findings = section(SectionId::Findings);
        assert_eq!(
            findings.badge.as_ref().map(|b| b.text.as_str()),
            Some("WARN 1")
        );
        assert_eq!(findings.summary, None);

        let fstab = section(SectionId::Fstab);
        assert_eq!(fstab.badge.as_ref().map(|b| b.text.as_str()), Some("1"));
        assert_eq!(fstab.summary, None);

        let header = section(SectionId::VolumeHeader);
        assert_eq!(
            header.summary.as_deref(),
            Some("LUKS2 · aes-xts-plain64 · 512 bits")
        );

        // These keep different facts in badge and summary.
        let overview = section(SectionId::Overview);
        assert!(overview.badge.is_some());
        assert!(overview.summary.is_some());
        let capacity = section(SectionId::Filesystem);
        assert!(capacity.badge.is_some());
        assert!(capacity.summary.is_some());
    }

    #[test]
    fn empty_optional_sections_omitted_always_present() {
        let sections = build_sections(&report(), &[]);
        let ids: Vec<SectionId> = sections.iter().map(|s| s.id).collect();
        assert_eq!(ids.first().copied(), Some(SectionId::Overview), "{ids:?}");
        assert!(ids.contains(&SectionId::Container));
        assert!(ids.contains(&SectionId::Filesystem)); // opened report
        assert!(ids.contains(&SectionId::Findings));
        assert!(ids.contains(&SectionId::Crypttab));
        assert!(!ids.contains(&SectionId::Tokens));
        assert!(!ids.contains(&SectionId::HardwareSources));
        assert!(!ids.contains(&SectionId::Stack)); // no mounts, no stack
        assert!(ids.contains(&SectionId::Filesystem));
        assert!(ids.contains(&SectionId::Fstab));
        // order follows SECTION_ORDER
        let positions: Vec<usize> = ids
            .iter()
            .map(|id| SECTION_ORDER.iter().position(|s| s == id).unwrap())
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{positions:?}");

        let mut closed = report();
        closed.device.open = OpenState::Closed;
        closed.device.mounts.clear();
        closed.device.fs = None;
        closed.fstab.clear();
        let closed_ids: Vec<SectionId> =
            build_sections(&closed, &[]).iter().map(|s| s.id).collect();
        assert!(!closed_ids.contains(&SectionId::Filesystem));
    }

    fn stack_lines(report: &InspectReport) -> Vec<String> {
        let sections = build_sections(report, &[]);
        let stack = sections
            .iter()
            .find(|s| s.id == SectionId::Stack)
            .expect("stack section");
        stack
            .rows
            .iter()
            .filter_map(|row| match row {
                InspectRow::Item { text, .. } => Some(text.clone()),
                InspectRow::Stack { spans, .. } => Some(
                    spans
                        .iter()
                        .map(|span| span.text.as_str())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn stack_section_merges_shared_layers_and_branches_subvolumes() {
        let mut report = report();
        report.device.mounts = vec![
            mount("/home", Some("fs:8:2"), None),
            mount("/var", Some("fs:8:2"), None),
            mount("/data", Some("fs:8:3"), None),
        ];
        report.device.mounts[1].fsroot = Some("/@var".into());
        report.device.mounts[2].stack = vec!["sda3".into(), "cryptroot".into()];
        assert_eq!(
            stack_lines(&report),
            [
                "sda2 → ⚿ cryptroot · LUKS2",
                " → ▩ btrfs",
                "   ├─ ◇ @var → /var",
                "   └─ ◇ @x → /home",
                "sda3 → ⚿ cryptroot · LUKS2 → ▩ btrfs → ◇ @x → /data",
            ]
        );
    }

    #[test]
    fn stack_section_shows_a_size_only_when_it_changes_meaningfully() {
        use crate::model::StackNode;
        let mut report = report();
        let mut mount = mount("/data", Some("fs:8:2"), Some(("100G", "50%")));
        mount.fstype = None;
        mount.fsroot = None;
        mount.stack_nodes = vec![
            StackNode {
                name: "nvme0n1".into(),
                kind: StackKind::Disk,
                size: Some("1.8T".into()),
            },
            StackNode {
                name: "nvme0n1p6".into(),
                kind: StackKind::Partition,
                size: Some("825G".into()),
            },
            StackNode {
                name: "shared".into(),
                kind: StackKind::Crypt,
                size: Some("824.8G".into()),
            },
        ];
        report.device.mounts = vec![mount];
        let lines = stack_lines(&report);
        assert_eq!(
            lines,
            ["▣ SSD · nvme0n1 · 1.8T → ▤ nvme0n1p6 · 825G → ⚿ shared · LUKS2 → /data"]
        );
    }

    #[test]
    fn stack_section_renders_a_locked_volume_and_stops_at_the_boundary() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.open = OpenState::Closed;
        report.device.mapper = None;
        report.device.fs = None;
        report.device.mounts.clear();
        report.device.stack = vec![
            StackNode {
                name: "nvme0n1".into(),
                kind: StackKind::Disk,
                size: Some("1.8T".into()),
            },
            StackNode {
                name: "nvme0n1p6".into(),
                kind: StackKind::Partition,
                size: Some("825G".into()),
            },
        ];
        report.device.backing = Some(LsblkInfo {
            model: Some("ADATA SX8200PNP".into()),
            partlabel: Some("root".into()),
            pkname: Some("nvme0n1".into()),
            ..Default::default()
        });
        let mut header = report.device.header.header().cloned().unwrap();
        header.label = Some("root-enc".into());
        report.device.header = HeaderProbe::Valid(header);

        let lines = stack_lines(&report);
        assert_eq!(
            lines,
            ["▣ ADATA SX8200PNP · nvme0n1 · 1.8T → ▤ root · nvme0n1p6 · 825G → ⚿ root-enc · LUKS2"]
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains('▩') || line.contains('◇')),
            "closed payload leaked into the stack: {lines:?}"
        );
    }

    #[test]
    fn stack_section_renders_a_locked_file_container() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.open = OpenState::Closed;
        report.device.mapper = None;
        report.device.fs = None;
        report.device.mounts.clear();
        report.device.stack = vec![StackNode {
            name: "/home/u/vault.img".into(),
            kind: StackKind::File,
            size: Some("10G".into()),
        }];

        let sections = build_sections(&report, &[]);
        let stack = sections
            .iter()
            .find(|section| section.id == SectionId::Stack)
            .expect("stack section");
        let InspectRow::Stack { spans, .. } = &stack.rows[0] else {
            panic!("stack row");
        };
        let text: String = spans.iter().map(|span| span.text.as_str()).collect();
        assert_eq!(text, "▭ vault.img · 10G → ⚿ LUKS2");
        assert!(spans
            .iter()
            .any(|span| matches!(span.role, StackRole::Layer(StackKind::File))));
        assert!(spans.iter().any(|span| span.role == StackRole::Size));
    }

    #[test]
    fn stack_section_renders_an_opened_unmounted_file_container_chain() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.open = OpenState::Opened;
        report.device.mapper = Some("crypttest".into());
        report.device.mounts.clear();
        report.device.stack = vec![
            StackNode {
                name: "/home/u/vault.img".into(),
                kind: StackKind::File,
                size: Some("10G".into()),
            },
            StackNode {
                name: "loop0".into(),
                kind: StackKind::Loop,
                size: Some("10G".into()),
            },
            StackNode {
                name: "crypttest".into(),
                kind: StackKind::Crypt,
                size: Some("10G".into()),
            },
        ];
        if let HeaderProbe::Valid(header) = &mut report.device.header {
            header.label = None;
        }

        let sections = build_sections(&report, &[]);
        let stack = sections
            .iter()
            .find(|section| section.id == SectionId::Stack)
            .expect("stack section");
        let InspectRow::Stack { spans, .. } = &stack.rows[0] else {
            panic!("stack row");
        };
        let text: String = spans.iter().map(|span| span.text.as_str()).collect();
        assert_eq!(text, "▭ vault.img · 10G → ◎ loop0 → ⚿ crypttest · LUKS2");
        assert!(spans
            .iter()
            .any(|span| matches!(span.role, StackRole::Layer(StackKind::File))));
        assert!(spans
            .iter()
            .any(|span| matches!(span.role, StackRole::Layer(StackKind::Loop))));
        assert!(spans
            .iter()
            .any(|span| matches!(span.role, StackRole::Layer(StackKind::Crypt))));
    }

    #[test]
    fn stack_section_renders_the_full_chain_with_subvolume_branches() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.backing = Some(LsblkInfo {
            model: Some("ADATA SX8200PNP".into()),
            size: Some("824.8G".into()),
            partlabel: Some("shared".into()),
            pkname: Some("nvme0n1".into()),
            ..Default::default()
        });
        let mut header = report.device.header.header().cloned().unwrap();
        header.label = Some("shared-enc".into());
        report.device.header = HeaderProbe::Valid(header);
        report.device.mounts = ["llm_models", "sd_models", "user_data"]
            .iter()
            .map(|subvol| {
                let mut mount = mount("/mnt/shared", Some("fs:8:2"), Some(("693G", "85%")));
                mount.fstype = Some("btrfs".into());
                mount.label = Some("btrfs-shared".into());
                mount.fsroot = Some(format!("/{subvol}"));
                mount.df = Some(DfUsage {
                    size: "825G".into(),
                    used: "693G".into(),
                    avail: "131G".into(),
                    percent: "85%".into(),
                    estimated: false,
                });
                mount.stack = vec!["shared".into()];
                mount.stack_nodes = vec![
                    StackNode {
                        name: "nvme0n1".into(),
                        kind: StackKind::Disk,
                        size: Some("1.8T".into()),
                    },
                    StackNode {
                        name: "nvme0n1p6".into(),
                        kind: StackKind::Partition,
                        size: Some("824.8G".into()),
                    },
                    StackNode {
                        name: "shared".into(),
                        kind: StackKind::Crypt,
                        size: Some("824.8G".into()),
                    },
                ];
                mount
            })
            .collect();
        assert_eq!(
            stack_lines(&report),
            [
                "▣ ADATA SX8200PNP · nvme0n1 · 1.8T → ▤ shared · nvme0n1p6 · 824.8G → ⚿ shared-enc · LUKS2",
                " → ▩ btrfs-shared · btrfs",
                "   ├─ ◇ llm_models → /mnt/shared",
                "   ├─ ◇ sd_models → /mnt/shared",
                "   └─ ◇ user_data → /mnt/shared",
            ]
        );
    }

    #[test]
    fn stack_section_nests_lvm_branches_under_the_crypt_layer() {
        use crate::model::StackNode;
        let mut report = report();
        let lv_mount = |target: &str, lv: &str| {
            let mut mount = mount(target, Some("fs:8:2"), None);
            mount.fstype = Some("ext4".into());
            mount.fsroot = None;
            mount.options = None;
            mount.stack_nodes = vec![
                StackNode {
                    name: "sda2".into(),
                    kind: StackKind::Partition,
                    size: Some("500G".into()),
                },
                StackNode {
                    name: "cryptroot".into(),
                    kind: StackKind::Crypt,
                    size: Some("500G".into()),
                },
                StackNode {
                    name: lv.into(),
                    kind: StackKind::Lvm,
                    size: Some("250G".into()),
                },
            ];
            mount
        };
        report.device.mounts = vec![lv_mount("/a", "vg0-root"), lv_mount("/b", "vg0-home")];
        assert_eq!(
            stack_lines(&report),
            [
                "▤ sda2 · 500G",
                " → ⚿ cryptroot · LUKS2",
                "   ├─ ⬡ vg0-home · 250G → ▩ ext4 → /b",
                "   └─ ⬡ vg0-root · 250G → ▩ ext4 → /a",
            ]
        );
    }

    #[test]
    fn stack_section_sorts_roots_by_name() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.backing = None;
        let mount_with_disk = |disk: &str| {
            let mut mount = mount("/data", Some("fs:8:2"), None);
            mount.fstype = None;
            mount.fsroot = None;
            mount.stack = vec![disk.into()];
            mount.stack_nodes = vec![StackNode {
                name: disk.into(),
                kind: StackKind::Disk,
                size: Some("1T".into()),
            }];
            mount
        };
        report.device.mounts = vec![mount_with_disk("sdb"), mount_with_disk("sda")];
        let lines = stack_lines(&report);
        assert_eq!(lines, ["▣ sda · 1T → /data", "▣ sdb · 1T → /data"]);
    }

    #[test]
    fn stack_section_annotates_the_matching_mapper_crypt() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.mapper = Some("outer".into());
        if let HeaderProbe::Valid(header) = &mut report.device.header {
            header.label = Some("outer-label".into());
        }
        let mut mount = mount("/data", Some("fs:8:2"), None);
        mount.fstype = None;
        mount.fsroot = None;
        mount.stack = vec![
            "nvme0n1".into(),
            "nvme0n1p1".into(),
            "inner".into(),
            "vg-lv".into(),
            "outer".into(),
        ];
        mount.stack_nodes = vec![
            StackNode {
                name: "nvme0n1".into(),
                kind: StackKind::Disk,
                size: Some("1T".into()),
            },
            StackNode {
                name: "nvme0n1p1".into(),
                kind: StackKind::Partition,
                size: Some("1T".into()),
            },
            StackNode {
                name: "inner".into(),
                kind: StackKind::Crypt,
                size: Some("1T".into()),
            },
            StackNode {
                name: "vg-lv".into(),
                kind: StackKind::Lvm,
                size: Some("1T".into()),
            },
            StackNode {
                name: "outer".into(),
                kind: StackKind::Crypt,
                size: Some("1T".into()),
            },
        ];
        report.device.mounts = vec![mount];
        let lines = stack_lines(&report);
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(
            line.contains("⚿ inner →"),
            "inner crypt should stay unlabeled: {line}"
        );
        assert!(
            line.contains("⚿ outer-label · LUKS2"),
            "outer crypt should get the report's LUKS detail: {line}"
        );
    }

    #[test]
    fn stack_section_uses_header_format_when_device_format_is_unknown() {
        use crate::model::StackNode;
        let mut report = report();
        report.device.format = crate::model::VolumeFormat::Unknown;
        let mut mount = mount("/data", Some("fs:8:2"), None);
        mount.fstype = None;
        mount.fsroot = None;
        mount.stack = vec!["cryptroot".into()];
        mount.stack_nodes = vec![StackNode {
            name: "cryptroot".into(),
            kind: StackKind::Crypt,
            size: None,
        }];
        report.device.mounts = vec![mount];
        let lines = stack_lines(&report);
        assert_eq!(lines, ["⚿ cryptroot · LUKS2 → /data"]);
    }

    #[test]
    fn stack_section_normalizes_byte_sized_df_values() {
        use crate::model::StackNode;
        let mut report = report();
        let mut mount = mount("/data", Some("fs:8:2"), None);
        mount.fsroot = None;
        mount.stack = vec!["cryptroot".into()];
        mount.stack_nodes = vec![StackNode {
            name: "cryptroot".into(),
            kind: StackKind::Crypt,
            size: Some("100G".into()),
        }];
        mount.df = Some(DfUsage {
            size: "1073741824".into(),
            used: "536870912".into(),
            avail: "536870912".into(),
            percent: "50%".into(),
            estimated: false,
        });
        report.device.mounts = vec![mount];
        let lines = stack_lines(&report);
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(line.contains("▩ btrfs · 1G"), "{line}");
        assert!(!line.contains("1073741824"), "{line}");
    }

    #[test]
    fn stack_glyphs_are_single_cell() {
        use unicode_width::UnicodeWidthStr;
        for kind in [
            StackKind::Disk,
            StackKind::Partition,
            StackKind::Loop,
            StackKind::Md,
            StackKind::Lvm,
            StackKind::Crypt,
            StackKind::Mpath,
            StackKind::File,
            StackKind::Filesystem,
            StackKind::Subvolume,
            StackKind::Other,
        ] {
            if let Some(glyph) = stack_glyph(kind) {
                assert_eq!(UnicodeWidthStr::width(glyph), 1, "{kind:?} {glyph:?}");
            }
        }
    }

    #[test]
    fn stack_tone_maps_every_kind() {
        assert_eq!(StackTone::from_kind(StackKind::Disk), StackTone::Physical);
        assert_eq!(
            StackTone::from_kind(StackKind::Partition),
            StackTone::Physical
        );
        assert_eq!(StackTone::from_kind(StackKind::Mpath), StackTone::Physical);
        assert_eq!(StackTone::from_kind(StackKind::Md), StackTone::Aggregate);
        assert_eq!(StackTone::from_kind(StackKind::Lvm), StackTone::Virtual);
        assert_eq!(StackTone::from_kind(StackKind::Loop), StackTone::Virtual);
        assert_eq!(
            StackTone::from_kind(StackKind::Crypt),
            StackTone::Encryption
        );
        assert_eq!(StackTone::from_kind(StackKind::File), StackTone::File);
        assert_eq!(
            StackTone::from_kind(StackKind::Filesystem),
            StackTone::Storage
        );
        assert_eq!(
            StackTone::from_kind(StackKind::Subvolume),
            StackTone::Storage
        );
        assert_eq!(StackTone::from_kind(StackKind::Other), StackTone::Muted);
        assert_eq!(StackRole::Size.tone(), StackTone::Aggregate);
        assert_eq!(StackRole::Name.tone(), StackTone::Muted);
        assert_eq!(StackRole::Detail.tone(), StackTone::Muted);
        assert_eq!(StackRole::Connector.tone(), StackTone::Muted);
    }

    #[test]
    fn size_significance_uses_a_one_percent_threshold() {
        assert!(size_is_significant(None, "825G"));
        assert!(!size_is_significant(Some("824.8G"), "825G"));
        assert!(!size_is_significant(Some("825G"), "824.8G"));
        assert!(size_is_significant(Some("1.8T"), "825G"));
        assert!(!size_is_significant(Some("100G"), "101G"));
        assert!(size_is_significant(Some("100G"), "102G"));
        assert!(size_is_significant(Some("unknown"), "1G"));
    }

    #[test]
    fn parses_lsblk_human_sizes() {
        assert_eq!(parse_size_bytes("0B"), Some(0));
        assert_eq!(parse_size_bytes("512M"), Some(512 * 1024 * 1024));
        assert_eq!(
            parse_size_bytes("1.8T"),
            Some((1.8 * 1024f64.powi(4)) as u64)
        );
        assert_eq!(
            parse_size_bytes("824.8G"),
            Some((824.8 * 1024f64.powi(3)) as u64)
        );
        assert_eq!(parse_size_bytes(""), None);
        assert_eq!(parse_size_bytes("12Q"), None);
    }

    #[test]
    fn volume_header_shows_active_open_mode_values_missing_from_the_header() {
        let mut report = report();
        report.device.header = HeaderProbe::Plain;
        report.device.format = crate::model::VolumeFormat::Plain;
        report.open_mode = Some(OpenMode {
            cipher: Some("aes-cbc-essiv:sha256".into()),
            key_size: Some("256 bits".into()),
            r#type: Some("PLAIN".into()),
            ..Default::default()
        });
        let sections = build_sections(&report, &[]);
        let header = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .expect("volume header");
        let field = |id: &str| {
            header.rows.iter().find_map(|row| match row {
                InspectRow::Field {
                    key: RowKey::Field(SectionId::VolumeHeader, field),
                    value,
                    ..
                } if *field == id => Some(value.text().to_string()),
                _ => None,
            })
        };
        let count = |id: &str| {
            header
                .rows
                .iter()
                .filter(|row| {
                    matches!(
                        row,
                        InspectRow::Field {
                            key: RowKey::Field(SectionId::VolumeHeader, field),
                            ..
                        } if *field == id
                    )
                })
                .count()
        };
        assert_eq!(
            field("cipher_active").as_deref(),
            Some("aes-cbc-essiv:sha256")
        );
        assert_eq!(field("key_size_active").as_deref(), Some("256 bits"));
        // Type is already the format row; the active type is not repeated.
        assert_eq!(field("type").as_deref(), Some("PLAIN"));
        assert_eq!(count("type"), 1);
        assert_eq!(count("type_active"), 0);
    }

    #[test]
    fn volume_header_active_rows_do_not_duplicate_selectable_keys() {
        let mut report = report();
        report.open_mode = Some(OpenMode {
            cipher: Some("aes-cbc-essiv:sha256".into()),
            key_size: Some("256 bits".into()),
            r#type: Some("LUKS1".into()),
            ..Default::default()
        });
        let sections = build_sections(&report, &[]);
        let keys = selectable_keys(&sections, &BTreeSet::new());
        let unique: std::collections::HashSet<&RowKey> = keys.iter().collect();
        assert_eq!(
            unique.len(),
            keys.len(),
            "duplicate selectable keys: {keys:#?}"
        );
        let header = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .expect("volume header");
        let has = |id: &str| {
            header.rows.iter().any(|row| {
                matches!(
                    row,
                    InspectRow::Field {
                        key: RowKey::Field(SectionId::VolumeHeader, field),
                        ..
                    } if *field == id
                )
            })
        };
        for id in ["cipher", "cipher_active", "key_size", "key_size_active"] {
            assert!(has(id), "missing {id}: {:#?}", header.rows);
        }
    }

    #[test]
    fn volume_header_does_not_repeat_active_values_it_already_shows() {
        let mut report = report();
        report.open_mode = Some(OpenMode {
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some("512 bits".into()),
            r#type: Some("LUKS2".into()),
            ..Default::default()
        });
        let sections = build_sections(&report, &[]);
        let header = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .expect("volume header");
        for id in [
            "cipher",
            "key_size",
            "type",
            "cipher_active",
            "key_size_active",
            "type_active",
        ] {
            let count = header
                .rows
                .iter()
                .filter(|row| {
                    matches!(
                        row,
                        InspectRow::Field {
                            key: RowKey::Field(SectionId::VolumeHeader, field),
                            ..
                        } if *field == id
                    )
                })
                .count();
            let expected = if id.ends_with("_active") { 0 } else { 1 };
            assert_eq!(count, expected, "{id} repeated: {:#?}", header.rows);
        }
    }

    #[test]
    fn container_size_falls_back_to_the_container_file_size() {
        let mut report = report();
        report.device.backing = None;
        report.container_file = Some(FileIdentity {
            path: "/tmp/vault.img".into(),
            resolved: None,
            size: Some("32M".into()),
            mode: None,
            uid: None,
            has_acl: false,
            is_symlink: false,
        });
        let sections = build_sections(&report, &[]);
        let container = sections
            .iter()
            .find(|s| s.id == SectionId::Container)
            .expect("container section");
        assert!(
            container.rows.iter().any(|row| matches!(
                row,
                InspectRow::Field {
                    key: RowKey::Field(SectionId::Container, "size"),
                    value,
                    ..
                } if value.text() == "32M"
            )),
            "{:#?}",
            container.rows
        );
        assert!(
            container.summary.as_deref().unwrap_or("").contains("32M"),
            "{:?}",
            container.summary
        );
    }

    #[test]
    fn reencrypting_report_offers_only_the_resume_handoff() {
        let mut report = report();
        if let HeaderProbe::Valid(header) = &mut report.device.header {
            header.requirements = vec!["online-reencrypt".into()];
        }
        report.device.warnings = vec![Warning {
            code: "reencryption-in-progress".into(),
            severity: Severity::Error,
            message: "reencryption is in progress; resume it before any other operation".into(),
        }];
        let sections = build_sections(&report, &[ActionItem::ResumeReencrypt]);
        let all_actions: Vec<&RowAction> = sections
            .iter()
            .flat_map(|section| {
                section
                    .actions
                    .iter()
                    .chain(section.rows.iter().flat_map(|row| row.actions()))
            })
            .collect();
        assert_eq!(all_actions.len(), 2, "{all_actions:?}");
        assert!(
            all_actions.iter().all(|action| matches!(
                &action.action,
                InspectAction::Volume(ActionItem::ResumeReencrypt)
            )),
            "{all_actions:?}"
        );
        let overview = sections
            .iter()
            .find(|section| section.id == SectionId::Overview)
            .unwrap();
        assert_eq!(overview.actions.len(), 1);
        let findings = sections
            .iter()
            .find(|section| section.id == SectionId::Findings)
            .unwrap();
        let finding = findings
            .rows
            .iter()
            .find(|row| {
                matches!(row.key(), RowKey::Finding { code, .. } if code == "reencryption-in-progress")
            })
            .unwrap();
        assert!(
            primary_action(finding.actions()).is_some_and(|action| matches!(
                &action.action,
                InspectAction::Volume(ActionItem::ResumeReencrypt)
            ))
        );
    }

    #[test]
    fn invalid_header_finding_carries_restore_and_repair_actions() {
        let mut report = report();
        report.device.header = HeaderProbe::Invalid;
        report.device.warnings = vec![Warning {
            code: "invalid-header".into(),
            severity: Severity::Error,
            message: "no supported encryption header was found".into(),
        }];
        let sections = build_sections(&report, &[]);
        let findings = sections
            .iter()
            .find(|section| section.id == SectionId::Findings)
            .expect("Findings section");
        let row = findings
            .rows
            .iter()
            .find(|row| {
                matches!(
                    row.key(),
                    RowKey::Finding {
                        code,
                        ..
                    } if code == "invalid-header"
                )
            })
            .expect("invalid-header finding row");
        let labels: Vec<&str> = row.actions().iter().map(|action| action.label).collect();
        assert_eq!(labels, ["restore", "repair"], "{labels:?}");
        assert!(
            row.actions().iter().all(|action| !action.primary),
            "recovery actions must never be the Enter primary: {:?}",
            row.actions()
        );
        assert!(row.actions().iter().all(|action| action.destructive));
    }

    #[test]
    fn volume_header_shows_the_backup_check_with_a_verify_action() {
        let mut report = report();
        report.header_backup = Some(HeaderBackupCheck {
            path: "/var/backups/volcrypt/headers/cryptroot.bak".into(),
            exists: true,
            size: 1,
            age_secs: Some(2 * 86_400),
            backup_header: None,
            live_header: None,
            uuid_match: Some(true),
            version_match: Some(true),
            metadata_limited: false,
            differences: Vec::new(),
            verdict: HeaderBackupVerdict::Stale,
            permission_warning: None,
            error: None,
        });
        let sections = build_sections(&report, &[]);
        let volume_header = sections
            .iter()
            .find(|section| section.id == SectionId::VolumeHeader)
            .expect("VolumeHeader section");
        let row = volume_header
            .rows
            .iter()
            .find(|row| {
                matches!(
                    row.key(),
                    RowKey::Field(SectionId::VolumeHeader, "header_backup")
                )
            })
            .expect("header backup field row");
        let InspectRow::Field { label, value, .. } = row else {
            panic!("expected a field row, got {row:?}");
        };
        assert_eq!(label, "Header backup");
        let rendered = format!("{value:?}");
        assert!(rendered.contains("stale"), "{rendered}");
        assert!(rendered.contains("2d old"), "{rendered}");
        assert!(
            row.actions()
                .iter()
                .any(|action| matches!(&action.action, InspectAction::VerifyHeaderBackup { .. })),
            "field row lacks the verify action: {:?}",
            row.actions()
        );
        assert!(
            volume_header
                .actions
                .iter()
                .any(|action| matches!(&action.action, InspectAction::VerifyHeaderBackup { .. })),
            "section header lacks the verify action: {:?}",
            volume_header.actions
        );
    }

    #[test]
    fn default_open_only_overview_capacity_findings() {
        let sections = build_sections(&report(), &[]);
        for section in &sections {
            match section.id {
                SectionId::Overview | SectionId::Filesystem => assert!(section.default_open),
                SectionId::Findings => assert!(
                    !section.default_open,
                    "findings should start collapsed when empty"
                ),
                _ => assert!(
                    !section.default_open,
                    "{:?} should not default open",
                    section.id
                ),
            }
        }
        let collapsed = default_collapsed(&sections);
        assert!(collapsed.contains(&SectionId::Findings));
        assert!(!collapsed.contains(&SectionId::Overview));
        assert!(!collapsed.contains(&SectionId::Filesystem));

        let mut with_warnings = report();
        with_warnings.device.warnings = vec![Warning {
            code: "x".into(),
            severity: Severity::Warn,
            message: "x".into(),
        }];
        let sections = build_sections(&with_warnings, &[]);
        let findings = sections
            .iter()
            .find(|s| s.id == SectionId::Findings)
            .unwrap();
        assert!(findings.default_open);
        assert!(!default_collapsed(&sections).contains(&SectionId::Findings));

        let mut not_assessed = report();
        not_assessed.device.header = HeaderProbe::Na;
        let sections = build_sections(&not_assessed, &[]);
        let findings = sections
            .iter()
            .find(|s| s.id == SectionId::Findings)
            .unwrap();
        assert!(!findings.default_open);
        assert!(default_collapsed(&sections).contains(&SectionId::Findings));
    }

    #[test]
    fn collapsed_sections_carry_summary_or_badge() {
        for section in build_sections(&report(), &[]) {
            if !section.default_open {
                assert!(
                    section.summary.is_some() || section.badge.is_some(),
                    "{:?} carries neither",
                    section.id
                );
            }
        }
    }

    #[test]
    fn capacity_grouping_strict_by_key_and_sorted() {
        let mounts = vec![
            mount("/var/log", Some("fs:8:2"), Some(("40G", "40%"))),
            mount("/home", Some("fs:8:2"), Some(("40G", "40%"))),
            mount("/data", Some("fs:8:3"), Some(("40G", "40%"))),
        ];
        let groups = capacity_groups(&mounts);
        assert_eq!(groups.len(), 2);
        // sorted by first target: /data group first
        assert_eq!(groups[0].mounts[0].target, "/data");
        assert_eq!(groups[1].mounts.len(), 2);
        assert_eq!(groups[1].mounts[0].target, "/home");
        assert_eq!(groups[1].mounts[1].target, "/var/log");
    }

    #[test]
    fn capacity_rows_gauge_per_group_plus_mount_items() {
        let mut report = report();
        report.device.mounts = vec![
            mount("/home", Some("fs:8:2"), Some(("40G", "105%"))),
            mount("/var/log", Some("fs:8:2"), Some(("40G", "105%"))),
        ];
        let sections = build_sections(&report, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        // One group gauge + one item per mount, plus the fixture's
        // unmounted fstab target (/data) as an available row.
        assert_eq!(capacity.rows.len(), 4);
        assert!(matches!(capacity.rows[3].key(), RowKey::Available { .. }));
        match &capacity.rows[0] {
            InspectRow::Gauge {
                key,
                percent,
                percent_label,
                ..
            } => {
                assert!(matches!(key, RowKey::CapacityGroup { .. }));
                assert_eq!(*percent, Some(100));
                assert_eq!(percent_label.as_deref(), Some("105%"));
            }
            other => panic!("expected gauge, got {other:?}"),
        }
        let collapsed = BTreeSet::new();
        let keys = selectable_keys(&sections, &collapsed);
        // capacity-group gauge is not selectable
        assert!(!keys
            .iter()
            .any(|k| matches!(k, RowKey::CapacityGroup { .. })));
        assert!(keys.iter().any(|k| matches!(
            k,
            RowKey::Mount { target } if target == "/home"
        )));
    }

    #[test]
    fn single_mount_gauge_is_the_mount_row() {
        let mut report = report();
        report.device.mounts = vec![mount("/data", Some("fs:8:2"), None)];
        let sections = build_sections(&report, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        match &capacity.rows[0] {
            InspectRow::Gauge { key, percent, .. } => {
                assert_eq!(
                    key,
                    &RowKey::Mount {
                        target: "/data".into()
                    }
                );
                assert_eq!(*percent, None);
            }
            other => panic!("expected gauge, got {other:?}"),
        }
    }

    #[test]
    fn findings_badge_and_summary_strip() {
        let mut report = report();
        report.device.warnings = vec![Warning {
            code: "thin-pool-nearly-full".into(),
            severity: Severity::Warn,
            message: "pool nearly full".into(),
        }];
        report.device.mounts = vec![mount("/data", Some("fs:8:2"), None)];
        let sections = build_sections(&report, &[]);
        let findings = sections
            .iter()
            .find(|s| s.id == SectionId::Findings)
            .unwrap();
        assert_eq!(
            findings.badge.as_ref().map(|b| b.text.as_str()),
            Some("WARN 1")
        );
        assert_eq!(
            findings.badge.as_ref().unwrap().severity,
            Some(Severity::Warn)
        );
        let strip = summary_strip(&report);
        assert!(strip.starts_with("cryptroot · "), "{strip}");
        assert!(strip.contains("mounted /data"), "{strip}");
        assert!(!strip.contains("LUKS2"), "{strip}");
        assert!(!strip.contains("ext4"), "{strip}");
    }

    #[test]
    fn findings_badge_counts_each_severity_at_its_own_level() {
        let mut report = report();
        report.device.warnings = vec![
            Warning {
                code: "e".into(),
                severity: Severity::Error,
                message: "e".into(),
            },
            Warning {
                code: "w".into(),
                severity: Severity::Warn,
                message: "w".into(),
            },
            Warning {
                code: "i1".into(),
                severity: Severity::Info,
                message: "i".into(),
            },
            Warning {
                code: "i2".into(),
                severity: Severity::Info,
                message: "i".into(),
            },
        ];
        let sections = build_sections(&report, &[]);
        let findings = sections
            .iter()
            .find(|s| s.id == SectionId::Findings)
            .unwrap();
        assert_eq!(
            findings.badge.as_ref().map(|b| b.text.as_str()),
            Some("ERROR 1 · WARN 1 · INFO 2")
        );
        assert_eq!(
            findings.badge.as_ref().unwrap().severity,
            Some(Severity::Error)
        );
        assert!(findings.default_open);

        // A warn + info device keeps the warn badge and still auto-opens.
        report.device.warnings = vec![
            Warning {
                code: "w".into(),
                severity: Severity::Warn,
                message: "w".into(),
            },
            Warning {
                code: "i".into(),
                severity: Severity::Info,
                message: "i".into(),
            },
        ];
        let sections = build_sections(&report, &[]);
        let findings = sections
            .iter()
            .find(|s| s.id == SectionId::Findings)
            .unwrap();
        assert_eq!(
            findings.badge.as_ref().map(|b| b.text.as_str()),
            Some("WARN 1 · INFO 1")
        );
        assert!(findings.default_open);

        // Info alone is badged but stays collapsed.
        report.device.warnings = vec![Warning {
            code: "i".into(),
            severity: Severity::Info,
            message: "i".into(),
        }];
        let sections = build_sections(&report, &[]);
        let findings = sections
            .iter()
            .find(|s| s.id == SectionId::Findings)
            .unwrap();
        assert_eq!(
            findings.badge.as_ref().map(|b| b.text.as_str()),
            Some("INFO 1")
        );
        assert_eq!(
            findings.badge.as_ref().unwrap().severity,
            Some(Severity::Info)
        );
        assert!(!findings.default_open);
    }

    #[test]
    fn summary_strip_identity_fallback_and_mount_forms() {
        let mut report = report();
        // Crypttab name wins over a LUKS label (shared naming ladder).
        if let HeaderProbe::Valid(header) = &mut report.device.header {
            header.label = Some("mylabel".into());
        }
        report.device.mapper = Some("mappername".into());
        report.device.mounts = vec![mount("/home", Some("fs:8:2"), None)];
        let strip = summary_strip(&report);
        assert_eq!(strip, "cryptroot · mounted /home");

        // Whitespace-only label still uses the crypttab name.
        if let HeaderProbe::Valid(header) = &mut report.device.header {
            header.label = Some("   ".into());
        }
        assert_eq!(summary_strip(&report), "cryptroot · mounted /home");

        // Mapper absent does not change the crypttab name.
        report.device.mapper = None;
        assert_eq!(summary_strip(&report), "cryptroot · mounted /home");

        // Multi-mount shows complete mount state.
        report.device.mounts = vec![
            mount("/", Some("fs:8:2"), None),
            mount("/home", Some("fs:8:2"), None),
            mount("/var/log", Some("fs:8:2"), None),
        ];
        assert_eq!(summary_strip(&report), "cryptroot · mounted / (and 2 more)");

        // Not mounted, with warnings suffix.
        report.device.mounts.clear();
        report.device.warnings = vec![Warning {
            code: "x".into(),
            severity: Severity::Warn,
            message: "x".into(),
        }];
        assert_eq!(summary_strip(&report), "cryptroot · not mounted");

        // Standalone: label is the display name, not the key.
        let mut standalone = report.clone();
        standalone.device.source = DeviceSource::Standalone;
        standalone.device.key = "/dev/sda1".into();
        standalone.device.name = "-".into();
        standalone.device.mapper = None;
        standalone.device.container = Some("/dev/sda1".into());
        standalone.device.display = None;
        if let HeaderProbe::Valid(header) = &mut standalone.device.header {
            header.label = Some("mylabel".into());
        }
        assert_eq!(summary_strip(&standalone), "mylabel · not mounted");

        // Explicit display overrides both.
        assert_eq!(
            summary_strip_with_display(&standalone, Some("picked")),
            "picked · not mounted"
        );
    }

    #[test]
    fn placeholder_rows_sharing_header_key_are_not_selectable() {
        // report() has no mounts and no warnings, so Filesystem renders
        // "nothing mounted" and Findings renders "no findings" placeholder
        // rows keyed by their section header. Those must not become
        // selectable rows, or j/k loops on the duplicated header key.
        let sections = build_sections(&report(), &[]);
        let collapsed: BTreeSet<SectionId> = BTreeSet::new();
        for row in visible_rows(&sections, &collapsed) {
            if !row.header {
                assert!(
                    !matches!(row.key, RowKey::Section(_)),
                    "placeholder row became selectable: {:?}",
                    row.key
                );
            }
        }
        let keys = selectable_keys(&sections, &collapsed);
        for id in [SectionId::Filesystem, SectionId::Findings] {
            assert_eq!(
                keys.iter().filter(|k| **k == RowKey::Section(id)).count(),
                1,
                "{id:?} header key must appear exactly once"
            );
        }
    }

    #[test]
    fn capacity_columns_ladder_at_boundary_widths() {
        for (width, form, total) in [
            (120, CapacityForm::Full, 8),
            (100, CapacityForm::Full, 8),
            (99, CapacityForm::NoTotal, 0),
            (85, CapacityForm::NoTotal, 0),
            (84, CapacityForm::Detail, 0),
            (70, CapacityForm::Detail, 0),
            (69, CapacityForm::TwoLine, 0),
            (60, CapacityForm::TwoLine, 0),
        ] {
            let cols = CapacityColumns::for_width(width, 24);
            assert_eq!(cols.form, form, "width {width}");
            assert_eq!(cols.total, total, "width {width}");
            assert!((12..=30).contains(&cols.bar), "width {width}: {}", cols.bar);
        }
    }

    #[test]
    fn capacity_columns_fit_the_width_budget_with_long_targets() {
        for width in [60u16, 70, 80, 84, 100] {
            let cols = CapacityColumns::for_width(width, 30);
            let before = (ROW_INDENT + MARKER_W) as u16;
            match cols.form {
                CapacityForm::Full => {
                    let rest = 1
                        + cols.fs
                        + 1
                        + cols.bar
                        + 1
                        + cols.percent
                        + 1
                        + cols.used
                        + 1
                        + cols.free
                        + 1
                        + cols.total;
                    assert!(before + cols.target + rest <= width, "width {width}");
                }
                CapacityForm::NoTotal => {
                    let rest = 1
                        + cols.fs
                        + 1
                        + cols.bar
                        + 1
                        + cols.percent
                        + 1
                        + cols.used
                        + 1
                        + cols.free;
                    assert!(before + cols.target + rest <= width, "width {width}");
                }
                CapacityForm::Detail => {
                    // 20 cells are reserved for the detail text, plus its
                    // two-space separator.
                    let rest = 1 + cols.fs + 1 + cols.bar + 1 + cols.percent + 2 + 20;
                    assert!(before + cols.target + rest <= width, "width {width}");
                }
                CapacityForm::TwoLine => {
                    assert!(
                        before + cols.target + 2 + cols.fs + 2 + cols.source <= width,
                        "width {width}"
                    );
                }
            }
            assert!(cols.target >= 8, "width {width}");
        }
    }

    #[test]
    fn capacity_columns_fit_budget_at_narrow_widths() {
        let before = (ROW_INDENT + MARKER_W) as u16;
        for width in [20u16, 24, 30, 36, 40, 60, 70, 84, 100] {
            let cols = CapacityColumns::for_width(width, 60);
            let fs_cost = if cols.fs > 0 { 1 + cols.fs } else { 0 };
            match cols.form {
                CapacityForm::Full => {
                    let sizes = 1 + cols.used + 1 + cols.free + 1 + cols.total;
                    let fixed = before + fs_cost + 1 + cols.bar + 1 + cols.percent + sizes;
                    assert!(
                        fixed + cols.target <= width,
                        "width {width}: {cols:?} fixed={fixed}"
                    );
                }
                CapacityForm::NoTotal => {
                    let sizes = 1 + cols.used + 1 + cols.free;
                    let fixed = before + fs_cost + 1 + cols.bar + 1 + cols.percent + sizes;
                    assert!(
                        fixed + cols.target <= width,
                        "width {width}: {cols:?} fixed={fixed}"
                    );
                }
                CapacityForm::Detail => {
                    let fixed = before + fs_cost + 1 + cols.bar + 1 + cols.percent + 2 + 20;
                    assert!(
                        fixed + cols.target <= width,
                        "width {width}: {cols:?} fixed={fixed}"
                    );
                }
                CapacityForm::TwoLine => {
                    let line1_fs = if cols.fs > 0 { 2 + cols.fs } else { 0 };
                    let line1_source = if cols.source > 0 { 2 + cols.source } else { 0 };
                    let line1 = before + cols.target + line1_fs + line1_source;
                    let line2_min = before + cols.bar + 1 + cols.percent + 2 + 1;
                    assert!(line1 <= width, "width {width} line1={line1}: {cols:?}");
                    assert!(
                        line2_min <= width,
                        "width {width} line2_min={line2_min}: {cols:?}"
                    );
                }
            }
            assert!(cols.target >= 1, "width {width}: {cols:?}");
        }
    }

    #[test]
    fn reconcile_collapsed_preserves_user_folds_and_new_section_defaults() {
        let base = report();
        let old_sections = build_sections(&base, &[]);

        let mut new = report();
        new.device.warnings.push(Warning {
            code: "thin-pool-nearly-full".into(),
            severity: Severity::Warn,
            message: "pool nearly full".into(),
        });
        new.lvm = Some(crate::model::LvmReport {
            vgs: vec![crate::model::VgInfo {
                name: "vg0".into(),
                size: "10G".into(),
                free: "1G".into(),
                lv_count: 1,
            }],
            lvs: vec![],
            pools: vec![],
        });
        let new_sections = build_sections(&new, &[]);

        let old_ids: std::collections::BTreeSet<SectionId> =
            old_sections.iter().map(|s| s.id).collect();
        let new_ids: std::collections::BTreeSet<SectionId> =
            new_sections.iter().map(|s| s.id).collect();
        assert!(old_ids.contains(&SectionId::Overview));
        assert!(new_ids.contains(&SectionId::Lvm));
        assert!(new_ids.contains(&SectionId::Findings));

        let mut previous = std::collections::BTreeSet::new();
        previous.insert(SectionId::Overview);

        let reconciled = reconcile_collapsed(&old_sections, &new_sections, previous);
        assert!(
            reconciled.contains(&SectionId::Overview),
            "user-collapsed stays collapsed"
        );
        assert!(
            reconciled.contains(&SectionId::Lvm),
            "new default-closed section starts collapsed"
        );
        assert!(
            !reconciled.contains(&SectionId::Findings),
            "new default-open findings stays expanded"
        );
    }

    #[test]
    fn selectable_keys_are_unique_in_a_rich_report() {
        let mut report = report();
        report.device.warnings = vec![
            Warning {
                code: "thin-pool-nearly-full".into(),
                severity: Severity::Warn,
                message: "pool a is 92% full".into(),
            },
            Warning {
                code: "thin-pool-nearly-full".into(),
                severity: Severity::Warn,
                message: "pool b is 94% full".into(),
            },
            Warning {
                code: "missing-keyfile".into(),
                severity: Severity::Error,
                message: "key missing".into(),
            },
        ];
        report.device.mounts = vec![
            mount("/a", Some("fs:1"), Some(("40G", "40%"))),
            mount("/b", Some("fs:1"), Some(("40G", "40%"))),
            mount("/c", Some("fs:2"), None),
        ];
        // A duplicate fstab target: RowKey::Fstab is keyed by target only.
        report.fstab.push(crate::model::FstabRef {
            spec: "UUID=dup".into(),
            target: "/data".into(),
            fstype: "ext4".into(),
            options: "defaults".into(),
        });
        // Two identical fstab lines (same spec and target) must not produce
        // duplicate Available rows.
        report.fstab.push(crate::model::FstabRef {
            spec: "UUID=dup2".into(),
            target: "/srv".into(),
            fstype: "xfs".into(),
            options: "defaults".into(),
        });
        report.fstab.push(crate::model::FstabRef {
            spec: "UUID=dup2".into(),
            target: "/srv".into(),
            fstype: "xfs".into(),
            options: "defaults".into(),
        });
        report.available = vec![crate::model::AvailableMount {
            source: "/dev/vg0/free".into(),
            fstype: Some("ext4".into()),
            uuid: None,
            label: None,
            size: Some("10G".into()),
        }];
        report.lvm = Some(crate::model::LvmReport {
            vgs: vec![crate::model::VgInfo {
                name: "vg0".into(),
                size: "100g".into(),
                free: "10g".into(),
                lv_count: 2,
            }],
            lvs: vec![crate::model::LvInfo {
                path: "/dev/vg0/home".into(),
                vg: "vg0".into(),
                name: "home".into(),
                size: "10g".into(),
                pool: Some("pool".into()),
                attr: "Vwi-ao----".into(),
            }],
            pools: vec![crate::model::ThinPoolInfo {
                vg: "vg0".into(),
                name: "pool".into(),
                size: "90g".into(),
                data_percent: Some(92),
                metadata_percent: Some(40),
            }],
        });
        let collapsed = BTreeSet::new();
        let sections = build_sections(&report, &[]);
        let keys = selectable_keys(&sections, &collapsed);
        let unique: std::collections::HashSet<&RowKey> = keys.iter().collect();
        assert_eq!(
            unique.len(),
            keys.len(),
            "duplicate selectable keys: {keys:?}"
        );
        let available_srv = keys
            .iter()
            .filter(|k| matches!(k, RowKey::Available { source } if source == "UUID=dup2:/srv"))
            .count();
        assert_eq!(
            available_srv, 1,
            "duplicate fstab lines must produce one Available row: {keys:?}"
        );

        let fstab = sections
            .iter()
            .find(|section| section.id == SectionId::Fstab)
            .expect("fstab section");
        assert_eq!(
            fstab.rows.len(),
            3,
            "expected header + /data + /srv: {:?}",
            fstab.rows
        );
        assert_eq!(fstab.badge.as_ref().map(|b| b.text.as_str()), Some("2"));
        let data_rows = fstab
            .rows
            .iter()
            .filter(|r| matches!(r.key(), RowKey::Fstab { target } if target == "/data"))
            .count();
        assert_eq!(data_rows, 1, "duplicate /data target was not collapsed");
        assert_eq!(fstab.summary, None);
    }

    #[test]
    fn bar_string_fill_placeholder_and_percent_cell() {
        assert_eq!(bar_string(Some(42), 20), "████████░░░░░░░░░░░░");
        assert_eq!(bar_string(Some(100), 4), "████");
        assert_eq!(bar_string(Some(0), 3), "░░░");
        assert_eq!(bar_string(None, 3), "░░░");
        assert_eq!(bar_filled(42, 20), 8);
        assert_eq!(percent_cell(Some("42%")), " 42%");
        assert_eq!(percent_cell(Some("0%")), "  0%");
        assert_eq!(percent_cell(Some("100%")), "100%");
        assert_eq!(percent_cell(Some("105%")), "105%");
        assert_eq!(percent_cell(None), " --%");
    }

    #[test]
    fn lvm_section_lists_vg_lvs_pools_and_pool_fill() {
        let mut report = report();
        report.lvm = Some(crate::model::LvmReport {
            vgs: vec![crate::model::VgInfo {
                name: "vg0".into(),
                size: "100g".into(),
                free: "20g".into(),
                lv_count: 2,
            }],
            lvs: vec![crate::model::LvInfo {
                path: "/dev/vg0/thin1".into(),
                vg: "vg0".into(),
                name: "thin1".into(),
                size: "10g".into(),
                pool: Some("pool".into()),
                attr: "Vwi-ao----".into(),
            }],
            pools: vec![crate::model::ThinPoolInfo {
                vg: "vg0".into(),
                name: "pool".into(),
                size: "900g".into(),
                data_percent: Some(92),
                metadata_percent: Some(40),
            }],
        });
        report.device.mounts = vec![MountPoint {
            target: "/data".into(),
            source: "/dev/vg0/thin1".into(),
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df: None,
            capacity_key: Some("fs:8:9".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        }];
        let sections = build_sections(&report, &[]);
        let lvm = sections.iter().find(|s| s.id == SectionId::Lvm).unwrap();
        assert!(lvm.rows.iter().any(|r| matches!(
            r.key(),
            RowKey::LvmVg { name } if name == "vg0"
        )));
        assert!(lvm.rows.iter().any(|r| matches!(
            r.key(),
            RowKey::LvmLv { path } if path == "/dev/vg0/thin1"
        )));
        assert!(lvm.rows.iter().any(|r| matches!(
            r.key(),
            RowKey::ThinPool { vg, name } if vg == "vg0" && name == "pool"
        )));
        let mut groups = capacity_groups(&report.device.mounts);
        fill_capacity_pools(&mut groups, &report);
        assert_eq!(groups[0].pool.as_ref().unwrap().data_percent, Some(92));
    }

    #[test]
    fn no_lvm_report_omits_lvm_section() {
        let sections = build_sections(&report(), &[]);
        assert!(!sections.iter().any(|s| s.id == SectionId::Lvm));
    }

    #[test]
    fn capacity_preview_shows_worst_free_percent_not_average() {
        fn sized_mount(target: &str, key: &str, size: &str, percent: &str) -> MountPoint {
            let mut mount = mount(target, Some(key), Some(("1G", percent)));
            mount.df = Some(DfUsage {
                size: size.into(),
                used: "1G".into(),
                avail: "1G".into(),
                percent: percent.into(),
                estimated: false,
            });
            mount
        }
        let mut multi = report();
        multi.device.mounts = vec![
            sized_mount("/data", "fs:8:2", "100G", "40%"),
            sized_mount("/var", "fs:8:3", "20G", "95%"),
        ];
        let sections = build_sections(&multi, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        let summary = capacity.summary.as_deref().unwrap_or("");
        assert_eq!(summary, "worst 5% free · /var (20G)", "{summary}");

        // Single filesystem: plain "size · free%" preview.
        let mut single = report();
        single.device.mounts = vec![sized_mount("/data", "fs:8:2", "100G", "40%")];
        let sections = build_sections(&single, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        assert_eq!(capacity.summary.as_deref(), Some("100G · 60% free"));
    }

    #[test]
    fn container_summary_includes_backing_size() {
        let mut report = report();
        report.device.backing = Some(crate::model::LsblkInfo {
            model: Some("SSD".into()),
            size: Some("500G".into()),
            ..Default::default()
        });
        let sections = build_sections(&report, &[]);
        let container = sections
            .iter()
            .find(|s| s.id == SectionId::Container)
            .unwrap();
        assert!(
            container.summary.as_deref().unwrap_or("").contains("500G"),
            "{:?}",
            container.summary
        );
    }

    #[test]
    fn capacity_lists_available_filesystems_and_fstab_targets() {
        use crate::model::AvailableMount;
        let mut report = report();
        // report() has one fstab entry: UUID=fs-1 -> /data (not mounted).
        report.available = vec![AvailableMount {
            source: "/dev/vg0/home".into(),
            fstype: Some("ext4".into()),
            uuid: Some("fs-1".into()),
            label: None,
            size: Some("50G".into()),
        }];
        let sections = build_sections(&report, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        assert_eq!(capacity.summary.as_deref(), Some("no mounts · 1 mountable"));
        // The available LV matched the fstab entry by UUID: it mounts via
        // fstab, as a single row (no separate fstab-only row for /data).
        assert_eq!(capacity.rows.len(), 1, "{:?}", capacity.rows);
        let actions = capacity.rows[0].actions();
        let primary = primary_action(actions).expect("primary action");
        assert!(!primary.destructive);
        assert!(
            matches!(&primary.action, InspectAction::Mount { target } if target == "/data"),
            "{:?}",
            primary.action
        );

        // Without a matching fstab entry the LV mounts via the picker,
        // and the fstab target appears as its own row.
        report.available[0].uuid = None;
        let sections = build_sections(&report, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        assert_eq!(capacity.rows.len(), 2, "{:?}", capacity.rows);
        let picker_row = capacity
            .rows
            .iter()
            .find(|row| matches!(row.key(), RowKey::Available { source } if source == "/dev/vg0/home"))
            .expect("available LV row");
        let primary = primary_action(picker_row.actions()).expect("primary action");
        assert!(
            matches!(&primary.action, InspectAction::MountPicker { source } if source == "/dev/vg0/home"),
            "{:?}",
            primary.action
        );
        assert!(
            capacity.rows.iter().any(|row| matches!(
                row.actions().first().map(|a| &a.action),
                Some(InspectAction::Mount { target }) if target == "/data"
            )),
            "fstab-only row mounts via fstab: {:?}",
            capacity.rows
        );
    }

    #[test]
    fn keyslot_row_primary_opens_edit_form_and_is_not_destructive() {
        let sections = build_sections(&report(), &[ActionItem::Keys]);
        let key = RowKey::KeySlot(0);
        let actions = actions_for_key(&sections, &key);
        let primary = primary_action(&actions).expect("primary action");
        assert!(!primary.destructive);
        assert!(matches!(
            &primary.action,
            InspectAction::EditKey { device, slot: 0 } if device == "cryptroot"
        ));
        assert_eq!(actions.len(), 3);
        let remove = &actions[1];
        assert!(remove.destructive);
        assert!(!remove.primary);
        assert_eq!(remove.key, crossterm::event::KeyCode::Char('r'));
        assert!(matches!(
            &remove.action,
            InspectAction::RemoveKey { device, slot: 0 } if device == "cryptroot"
        ));
        let convert = &actions[2];
        assert!(!convert.destructive);
        assert!(!convert.primary);
        assert_eq!(convert.key, crossterm::event::KeyCode::Char('d'));
        assert!(matches!(
            &convert.action,
            InspectAction::ConvertKey { device, slot: 0 } if device == "cryptroot"
        ));
    }

    #[test]
    fn keyslots_section_has_aligned_grid_header_and_placeholders() {
        let mut r = report();
        if let HeaderProbe::Valid(ref mut h) = r.device.header {
            h.keyslots = vec![
                crate::model::KeySlot {
                    id: 0,
                    kind: "luks2".into(),
                    enabled: true,
                    pbkdf: Some("argon2id".into()),
                    iterations: Some(1000),
                    memory_kib: Some(1024),
                    threads: Some(2),
                },
                crate::model::KeySlot {
                    id: 7,
                    kind: "luks1".into(),
                    enabled: true,
                    pbkdf: Some("pbkdf2".into()),
                    iterations: Some(20000),
                    memory_kib: None,
                    threads: None,
                },
            ];
        }
        let sections = build_sections(&r, &[ActionItem::Keys]);
        let ks = sections
            .iter()
            .find(|s| s.id == SectionId::KeySlots)
            .unwrap();

        // Header row is first, keyed Section(KeySlots), non-selectable.
        match &ks.rows[0] {
            InspectRow::Item {
                key, glyph, text, ..
            } => {
                assert_eq!(key, &RowKey::Section(SectionId::KeySlots));
                assert_eq!(*glyph, Glyph::None);
                assert!(text.contains("Slot"));
                assert!(text.contains("Iterations"));
            }
            other => panic!("expected header item row, got {other:?}"),
        }
        assert!(!ks.rows[0].is_selectable());

        // Section header key still appears exactly once (the real section header);
        // the grid header row must not make it selectable/duplicate.
        let visible = visible_rows(std::slice::from_ref(ks), &std::collections::BTreeSet::new());
        let section_key_rows: Vec<_> = visible
            .iter()
            .filter(|r| r.key == RowKey::Section(SectionId::KeySlots))
            .collect();
        assert_eq!(section_key_rows.len(), 1);
        assert!(section_key_rows[0].header);
        let selectable: Vec<_> = visible
            .iter()
            .filter(|r| !r.header)
            .map(|r| r.key.clone())
            .collect();
        assert_eq!(selectable, vec![RowKey::KeySlot(0), RowKey::KeySlot(7)]);

        let header_text = match &ks.rows[0] {
            InspectRow::Item { text, .. } => text.as_str(),
            _ => unreachable!(),
        };
        let row_texts: Vec<&str> = ks
            .rows
            .iter()
            .filter_map(|r| match r {
                InspectRow::Item {
                    key: RowKey::KeySlot(_),
                    text,
                    ..
                } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(row_texts.len(), 2);

        // Aligned columns: same total width and same column starts as header.
        assert_eq!(row_texts[0].chars().count(), header_text.chars().count());
        assert_eq!(row_texts[1].chars().count(), header_text.chars().count());
        for label in ["Slot", "Kind", "PBKDF", "Iterations", "Memory", "Threads"] {
            let pos = header_text.find(label).unwrap();
            // the column field starts at the same offset in each row
            // (numeric columns are right-aligned, so value may start later within the field)
            assert!(row_texts[0].len() > pos);
            assert!(row_texts[1].len() > pos);
        }
        let pbkdf_pos = header_text.find("PBKDF").unwrap();
        assert!(row_texts[0][pbkdf_pos..].starts_with("argon2id"));
        assert!(row_texts[1][pbkdf_pos..].starts_with("pbkdf2"));
        // Missing values show -- without shifting other columns.
        let mem_pos = header_text.find("Memory").unwrap();
        let thr_pos = header_text.find("Threads").unwrap();
        let mem_col_1: String = row_texts[1][mem_pos..thr_pos].chars().collect();
        assert!(mem_col_1.contains("--"), "memory col: {mem_col_1:?}");
        let thr_col_1: String = row_texts[1][thr_pos..].chars().collect();
        assert!(thr_col_1.contains("--"), "threads col: {thr_col_1:?}");
        let iter_pos = header_text.find("Iterations").unwrap();
        let iter_col_1: String = row_texts[1][iter_pos..mem_pos].chars().collect();
        assert!(iter_col_1.contains("20000"), "iter col: {iter_col_1:?}");
        // Present values still render.
        assert!(row_texts[0].contains("1000"));
        assert!(row_texts[0].contains("1024 KiB"));
        assert!(row_texts[0].contains("2"));
    }

    #[test]
    fn keyslots_section_aligns_columns_by_display_width() {
        use unicode_width::UnicodeWidthStr;
        let mut r = report();
        if let HeaderProbe::Valid(ref mut h) = r.device.header {
            h.keyslots = vec![
                crate::model::KeySlot {
                    id: 0,
                    kind: "漢字kind".into(), // includes wide chars
                    enabled: true,
                    pbkdf: Some("argon2id".into()),
                    iterations: Some(1000),
                    memory_kib: Some(1024),
                    threads: Some(2),
                },
                crate::model::KeySlot {
                    id: 1,
                    kind: "luks2".into(),
                    enabled: true,
                    pbkdf: Some("漢".into()),
                    iterations: Some(20000),
                    memory_kib: None,
                    threads: None,
                },
            ];
        }
        let sections = build_sections(&r, &[ActionItem::Keys]);
        let ks = sections
            .iter()
            .find(|s| s.id == SectionId::KeySlots)
            .unwrap();
        let header_text = match &ks.rows[0] {
            InspectRow::Item { text, .. } => text.as_str(),
            _ => unreachable!(),
        };
        let row_texts: Vec<&str> = ks
            .rows
            .iter()
            .filter_map(|r| match r {
                InspectRow::Item {
                    key: RowKey::KeySlot(_),
                    text,
                    ..
                } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(row_texts.len(), 2);
        for label in ["Slot", "Kind", "PBKDF", "Iterations", "Memory", "Threads"] {
            let byte_pos = header_text.find(label).unwrap();
            let col_display = UnicodeWidthStr::width(&header_text[..byte_pos]);
            for row in &row_texts {
                let mut w = 0usize;
                let mut boundary = row.len();
                for (i, ch) in row.char_indices() {
                    if w == col_display {
                        boundary = i;
                        break;
                    }
                    w += UnicodeWidthStr::width(ch.to_string().as_str());
                    if w > col_display {
                        boundary = i;
                        break;
                    }
                }
                if w < col_display {
                    boundary = row.len();
                }
                assert_eq!(
                    UnicodeWidthStr::width(&row[..boundary]),
                    col_display,
                    "column {label} shifted by display width in {row:?}"
                );
            }
        }
        assert!(row_texts[0].contains("漢字kind"));
        assert!(row_texts[1].contains("漢"));
    }

    #[test]
    fn keyslots_header_actions_are_create_then_keys_only() {
        let sections = build_sections(&report(), &[ActionItem::Keys, ActionItem::BackupHeader]);
        let ks = sections
            .iter()
            .find(|s| s.id == SectionId::KeySlots)
            .unwrap();
        assert_eq!(ks.actions.len(), 2);
        assert_eq!(ks.actions[0].key, crossterm::event::KeyCode::Char('c'));
        assert_eq!(ks.actions[0].label, "create");
        assert!(!ks.actions[0].destructive);
        assert!(matches!(
            &ks.actions[0].action,
            InspectAction::CreateKey { device } if device == "cryptroot"
        ));
        assert_eq!(ks.actions[1].key, crossterm::event::KeyCode::Char('K'));
        assert_eq!(ks.actions[1].label, "keys");
        assert!(matches!(
            &ks.actions[1].action,
            InspectAction::Volume(ActionItem::Keys)
        ));
        // b backup must not be on this header.
        assert!(ks
            .actions
            .iter()
            .all(|a| a.key != crossterm::event::KeyCode::Char('b')));
    }

    #[test]
    fn overview_header_actions_are_lifecycle_only() {
        let all = [
            ActionItem::Unlock,
            ActionItem::UnlockDialog,
            ActionItem::Lock,
            ActionItem::Keys,
            ActionItem::ChangePassphrase,
            ActionItem::BackupHeader,
            ActionItem::EditLabel,
            ActionItem::RestoreHeader,
            ActionItem::Wipe,
            ActionItem::EditCrypttab,
        ];
        let sections = build_sections(&report(), &all);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        let got: Vec<ActionItem> = overview
            .actions
            .iter()
            .map(|a| match a.action {
                InspectAction::Volume(item) => item,
                ref other => panic!("unexpected action: {other:?}"),
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ActionItem::Unlock,
                ActionItem::UnlockDialog,
                ActionItem::Lock,
                ActionItem::Keys,
                ActionItem::ChangePassphrase,
                ActionItem::EditLabel,
            ]
        );
    }

    #[test]
    fn unlock_dialog_alone_also_answers_to_plain_u() {
        let sections = build_sections(&report(), &[ActionItem::UnlockDialog]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        let dialog = overview
            .actions
            .iter()
            .find(|a| matches!(a.action, InspectAction::Volume(ActionItem::UnlockDialog)))
            .expect("unlock dialog action");
        assert_eq!(dialog.key, KeyCode::Char('U'));
        assert_eq!(dialog.alias, Some(KeyCode::Char('u')));

        // With the quick unlock available, `u` unlocks and `U` opens options.
        let sections = build_sections(&report(), &[ActionItem::Unlock, ActionItem::UnlockDialog]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        let unlock = overview
            .actions
            .iter()
            .find(|a| matches!(a.action, InspectAction::Volume(ActionItem::Unlock)))
            .expect("unlock action");
        assert_eq!(unlock.key, KeyCode::Char('u'));
        assert_eq!(unlock.alias, None);
        let dialog = overview
            .actions
            .iter()
            .find(|a| matches!(a.action, InspectAction::Volume(ActionItem::UnlockDialog)))
            .expect("unlock dialog action");
        assert_eq!(dialog.key, KeyCode::Char('U'));
        assert_eq!(dialog.alias, None);
    }

    fn row_value(section: &InspectSection, field: &'static str) -> Option<String> {
        section.rows.iter().find_map(|row| match row {
            InspectRow::Field {
                key: RowKey::Field(_, name),
                value,
                ..
            } if *name == field => Some(value.text().to_string()),
            _ => None,
        })
    }

    #[test]
    fn overview_in_crypttab_row_shows_status_gist() {
        let mut r = report();
        r.device.source = DeviceSource::Standalone;
        r.device.crypttab = None;
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        assert_eq!(row_value(overview, "in_crypttab").as_deref(), Some("NO"));
        assert!(row_value(overview, "options").is_none());
        assert!(row_value(overview, "keyfile").is_none());

        let mut r = report();
        r.device.crypttab = Some(CrypttabEntry {
            name: "cryptroot".into(),
            device: "/dev/sda2".into(),
            keyfile: "-".into(),
            options: vec!["luks".into()],
        });
        r.keyfile = None;
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        assert_eq!(
            row_value(overview, "in_crypttab").as_deref(),
            Some("YES · passphrase")
        );

        let mut r = report();
        r.keyfile = Some(crate::model::KeyfileInfo {
            path: "/etc/volume-keys/cryptroot.key".into(),
            exists: false,
            mode: None,
            perms: None,
            insecure: false,
            kind: crate::model::KeyfileKind::File,
            secret_name: None,
        });
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        assert_eq!(
            row_value(overview, "in_crypttab").as_deref(),
            Some("YES · cryptroot.key")
        );
    }

    #[test]
    fn crypttab_section_present_in_order() {
        let sections = build_sections(&report(), &[]);
        let ids: Vec<SectionId> = sections.iter().map(|s| s.id).collect();
        assert!(ids.contains(&SectionId::Crypttab));
        let crypttab = ids
            .iter()
            .position(|id| *id == SectionId::Crypttab)
            .unwrap();
        let lvm = ids.iter().position(|id| *id == SectionId::Lvm);
        if let Some(lvm) = lvm {
            assert!(crypttab < lvm);
        } else {
            let fs = ids
                .iter()
                .position(|id| *id == SectionId::Filesystem)
                .unwrap();
            assert!(crypttab < fs);
        }
        let section = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        assert_eq!(section.group, Group::Encryption);
        assert!(!section.default_open);
    }

    #[test]
    fn crypttab_section_rows_and_summary() {
        let mut r = report();
        r.device.crypttab = Some(CrypttabEntry {
            name: "cryptroot".into(),
            device: "UUID=abc".into(),
            keyfile: "-".into(),
            options: vec!["luks".into(), "discard".into()],
        });
        r.keyfile = Some(crate::model::KeyfileInfo {
            path: "/etc/volume-keys/cryptroot.key".into(),
            exists: true,
            mode: Some("0600".into()),
            perms: Some("rw-------".into()),
            insecure: false,
            kind: crate::model::KeyfileKind::File,
            secret_name: None,
        });
        let sections = build_sections(&r, &[]);
        let section = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        assert_eq!(
            section.summary.as_deref(),
            Some("cryptroot · UUID=abc · luks,discard")
        );
        assert_eq!(row_value(section, "name").as_deref(), Some("cryptroot"));
        assert_eq!(row_value(section, "device").as_deref(), Some("UUID=abc"));
        assert_eq!(
            row_value(section, "options").as_deref(),
            Some("luks,discard")
        );
        assert_eq!(
            row_value(section, "keyfile").as_deref(),
            Some("/etc/volume-keys/cryptroot.key · rw-------")
        );

        // no options -> device only summary
        r.device.crypttab.as_mut().unwrap().options.clear();
        let sections = build_sections(&r, &[]);
        let section = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        assert_eq!(section.summary.as_deref(), Some("cryptroot · UUID=abc"));
        assert_eq!(row_value(section, "options").as_deref(), Some("(none)"));

        // no entry
        r.device.crypttab = None;
        r.keyfile = None;
        let sections = build_sections(&r, &[]);
        let section = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        assert_eq!(section.summary.as_deref(), Some("not in crypttab"));
        assert_eq!(section.rows.len(), 1);
        match &section.rows[0] {
            InspectRow::Item { key, text, .. } => {
                assert_eq!(key, &RowKey::Section(SectionId::Crypttab));
                assert_eq!(text, "no entry");
                assert!(!section.rows[0].is_selectable());
            }
            other => panic!("expected placeholder item, got {other:?}"),
        }
    }

    #[test]
    fn crypttab_placeholder_excluded_from_visible_rows() {
        let mut r = report();
        r.device.crypttab = None;
        r.keyfile = None;
        let sections = build_sections(&r, &[ActionItem::EditCrypttab]);
        let collapsed = default_collapsed(&sections);
        // collapsed by default: only header visible
        let visible = visible_rows(&sections, &collapsed);
        let crypttab_keys: Vec<_> = visible
            .iter()
            .filter(|row| row.section == SectionId::Crypttab)
            .collect();
        assert_eq!(crypttab_keys.len(), 1);
        assert!(crypttab_keys[0].header);

        // expanded: placeholder is not selectable so still only header
        let mut expanded = collapsed.clone();
        expanded.remove(&SectionId::Crypttab);
        let visible = visible_rows(&sections, &expanded);
        let crypttab_keys: Vec<_> = visible
            .iter()
            .filter(|row| row.section == SectionId::Crypttab)
            .collect();
        assert_eq!(crypttab_keys.len(), 1);
        assert!(crypttab_keys[0].header);
    }

    #[test]
    fn crypttab_header_actions_only_when_available() {
        let sections = build_sections(&report(), &[ActionItem::EditCrypttab, ActionItem::Keys]);
        let section = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        let got: Vec<ActionItem> = section
            .actions
            .iter()
            .map(|a| match a.action {
                InspectAction::Volume(item) => item,
                ref other => panic!("unexpected action: {other:?}"),
            })
            .collect();
        assert_eq!(got, vec![ActionItem::EditCrypttab]);

        let sections = build_sections(&report(), &[]);
        let section = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        assert!(section.actions.is_empty());
    }

    #[test]
    fn mount_row_actions_browse_primary_unmount_secondary() {
        let mut r = report();
        r.device.mounts = vec![mount("/mnt/data", Some("fs:1"), Some(("40G", "40%")))];
        let sections = build_sections(&r, &[]);
        let capacity = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        let mount_row = capacity
            .rows
            .iter()
            .find(|row| matches!(row.key(), RowKey::Mount { target } if target == "/mnt/data"))
            .expect("mount row");
        let actions = mount_row.actions();
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].key, KeyCode::Enter);
        assert_eq!(actions[0].label, "browse");
        assert!(actions[0].primary);
        assert!(
            matches!(&actions[0].action, InspectAction::Browse { target } if target == "/mnt/data")
        );
        assert_eq!(actions[1].key, KeyCode::Char('u'));
        assert_eq!(actions[1].label, "unmount");
        assert!(!actions[1].primary);
        assert!(
            matches!(&actions[1].action, InspectAction::Unmount { target } if target == "/mnt/data")
        );
        assert!(actions.iter().all(|a| a.key != KeyCode::Char('o')));
    }

    #[test]
    fn fstab_rows_mount_when_not_mounted_and_offer_no_browse() {
        let mut r = report();
        // default report: fstab has /data, not mounted
        let sections = build_sections(&r, &[]);
        let fstab = sections.iter().find(|s| s.id == SectionId::Fstab).unwrap();
        assert_eq!(fstab.rows.len(), 2, "header + /data");
        let actions = fstab.rows[1].actions();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].key, KeyCode::Enter);
        assert_eq!(actions[0].label, "mount");
        assert!(matches!(&actions[0].action, InspectAction::Mount { target } if target == "/data"));

        r.device.mounts = vec![mount("/data", Some("fs:1"), Some(("40G", "40%")))];
        let sections = build_sections(&r, &[]);
        let fstab = sections.iter().find(|s| s.id == SectionId::Fstab).unwrap();
        assert!(
            fstab.rows[1].actions().is_empty(),
            "mounted fstab rows browse from the Filesystem section instead"
        );
    }

    #[test]
    fn overview_closed_volume_omits_mountpoint() {
        let mut r = report();
        r.device.open = OpenState::Closed;
        r.device.mounts.clear();
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        assert!(!overview
            .rows
            .iter()
            .any(|row| matches!(row, InspectRow::Field { label, .. } if label == "Mountpoint")));
    }

    #[test]
    fn overview_shows_mountpoint_when_opened() {
        let r = report();
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        assert!(overview
            .rows
            .iter()
            .any(|row| matches!(row, InspectRow::Field { label, .. } if label == "Mountpoint")));
    }

    #[test]
    fn overview_read_only_state() {
        let mut r = report();
        r.open_mode = Some(crate::model::OpenMode {
            read_only: true,
            cipher: None,
            key_size: None,
            device: None,
            loop_backing: None,
            r#type: None,
        });
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        let state = row_value(overview, "state").unwrap();
        assert!(state.contains("read-only"), "{state}");
        assert!(overview
            .summary
            .as_deref()
            .unwrap_or("")
            .contains("read-only"));
    }

    #[test]
    fn overview_has_no_device_row() {
        let r = report();
        let sections = build_sections(&r, &[]);
        let overview = sections
            .iter()
            .find(|s| s.id == SectionId::Overview)
            .unwrap();
        assert!(!overview
            .rows
            .iter()
            .any(|row| matches!(row, InspectRow::Field { label, .. } if label == "Device")));
        assert!(overview
            .rows
            .iter()
            .any(|row| matches!(row, InspectRow::Field { label, .. } if label == "Mapper")));
    }

    #[test]
    fn capacity_is_omitted_for_closed_volumes() {
        let mut r = report();
        r.device.open = OpenState::Closed;
        let sections = build_sections(&r, &[]);
        assert!(!sections.iter().any(|s| s.id == SectionId::Filesystem));
    }

    #[test]
    fn capacity_is_omitted_for_offline_volumes() {
        let mut r = report();
        r.device.open = OpenState::Offline;
        r.available = vec![crate::model::AvailableMount {
            source: "/dev/vg0/home".into(),
            fstype: Some("ext4".into()),
            uuid: None,
            label: None,
            size: None,
        }];
        let sections = build_sections(&r, &[]);
        assert!(!sections.iter().any(|s| s.id == SectionId::Filesystem));
    }

    #[test]
    fn capacity_lists_available_lvs_when_closed() {
        let mut r = report();
        r.device.open = OpenState::Closed;
        r.available = vec![crate::model::AvailableMount {
            source: "/dev/vg0/home".into(),
            fstype: Some("ext4".into()),
            uuid: None,
            label: None,
            size: Some("10G".into()),
        }];
        let sections = build_sections(&r, &[]);
        let cap = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .expect("filesystem section for a closed volume with an LV to mount");
        assert_eq!(cap.summary.as_deref(), Some("not opened · 1 mountable"));
        assert!(cap
            .rows
            .iter()
            .any(|row| matches!(row.key(), RowKey::Available { .. }) && !row.actions().is_empty()));
    }

    #[test]
    fn capacity_opened_unmounted_lists_available() {
        let mut r = report();
        r.device.mounts.clear();
        r.available = vec![crate::model::AvailableMount {
            source: "/dev/vg0/home".into(),
            fstype: Some("ext4".into()),
            uuid: None,
            label: None,
            size: Some("10G".into()),
        }];
        let sections = build_sections(&r, &[]);
        let cap = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        assert!(cap
            .rows
            .iter()
            .any(|row| matches!(row.key(), RowKey::Available { .. })));
        assert!(cap.summary.as_deref().unwrap_or("").contains("mountable"));
    }

    #[test]
    fn capacity_opened_unmounted_without_available() {
        let mut r = report();
        r.device.mounts.clear();
        r.available.clear();
        r.fstab.clear();
        let sections = build_sections(&r, &[]);
        let cap = sections
            .iter()
            .find(|s| s.id == SectionId::Filesystem)
            .unwrap();
        assert_eq!(cap.summary.as_deref(), Some("no mounts"));
        assert_eq!(cap.rows.len(), 1);
        assert!(!cap.rows[0].is_selectable());
    }

    #[test]
    fn volume_header_summary_is_informative() {
        let r = report();
        let sections = build_sections(&r, &[]);
        let vh = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .unwrap();
        let summary = vh.summary.as_deref().unwrap();
        assert!(summary.contains("LUKS2"));
        assert!(summary.contains("aes-xts-plain64"));
        assert_ne!(summary, "VALID");
    }

    #[test]
    fn volume_header_invalid_summary_stays_invalid() {
        let mut r = report();
        r.device.header = HeaderProbe::Invalid;
        let sections = build_sections(&r, &[]);
        let vh = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .unwrap();
        assert_eq!(vh.summary.as_deref(), Some("INVALID"));
    }

    #[test]
    fn volume_header_has_type_row() {
        let r = report();
        let sections = build_sections(&r, &[]);
        let vh = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .unwrap();
        assert_eq!(row_value(vh, "type").as_deref(), Some("LUKS2"));
    }

    #[test]
    fn volume_header_shows_requirements() {
        let mut r = report();
        if let HeaderProbe::Valid(h) = &mut r.device.header {
            h.requirements = vec!["online-reencrypt".into()];
        }
        let sections = build_sections(&r, &[]);
        let vh = sections
            .iter()
            .find(|s| s.id == SectionId::VolumeHeader)
            .unwrap();
        assert_eq!(
            row_value(vh, "requirements").as_deref(),
            Some("online-reencrypt")
        );
    }

    #[test]
    fn container_section_shows_identity_and_size() {
        let mut r = report();
        r.device.backing = Some(LsblkInfo {
            model: Some("Samsung".into()),
            size: Some("500G".into()),
            partname: Some("cryptroot".into()),
            partlabel: Some("rootfs".into()),
            ..Default::default()
        });
        let sections = build_sections(&r, &[]);
        let c = sections
            .iter()
            .find(|s| s.id == SectionId::Container)
            .unwrap();
        assert_eq!(c.summary.as_deref(), Some("Samsung · 500G · /dev/sda2"));
        let labels: Vec<&str> = c
            .rows
            .iter()
            .filter_map(|row| match row {
                InspectRow::Field { label, .. } => Some(label.as_str()),
                _ => None,
            })
            .collect();
        assert!(labels.contains(&"Device"));
        assert!(labels.contains(&"Model"));
        assert!(labels.contains(&"Partition name"));
        assert!(labels.contains(&"GPT label"));
        assert!(labels.contains(&"Size"));
        assert!(!labels.contains(&"UUID"));
        assert!(!labels.contains(&"Type"));
        assert!(!labels.contains(&"Parent device"));
        assert!(!labels.contains(&"Label"));
    }

    #[test]
    fn container_section_shows_file_permissions() {
        let mut r = report();
        r.container_file = Some(crate::model::FileIdentity {
            path: "/home/u/vault.img".into(),
            resolved: None,
            size: Some("1G".into()),
            mode: Some("0600".into()),
            uid: Some(1000),
            has_acl: false,
            is_symlink: false,
        });
        r.device.device_path = Some("/home/u/vault.img".into());
        let sections = build_sections(&r, &[]);
        let c = sections
            .iter()
            .find(|s| s.id == SectionId::Container)
            .unwrap();
        assert_eq!(
            row_value(c, "permissions").as_deref(),
            Some("0600 · owner uid 1000")
        );
    }

    #[test]
    fn hardware_sources_never_echoes_pin_values() {
        let mut r = report();
        r.device.crypttab.as_mut().unwrap().options = vec![
            "pkcs11-uri=pkcs11:token=x".into(),
            "pkcs11-pin=123456".into(),
            "tpm2-device=auto".into(),
            "tpm2-pin=yes".into(),
        ];
        let sections = build_sections(&r, &[]);
        let hs = sections
            .iter()
            .find(|s| s.id == SectionId::HardwareSources)
            .unwrap();
        let all = hs
            .rows
            .iter()
            .map(|row| match row {
                InspectRow::Field { label, value, .. } => format!("{label}: {}", value.text()),
                InspectRow::Item { text, .. } => text.clone(),
                _ => String::new(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!all.contains("123456"), "{all}");
        assert!(all.contains("PIN set"), "{all}");
        assert!(all.contains("TPM2"), "{all}");
        assert!(all.contains("PIN yes"), "{all}");

        // FIDO2 PIN value must never be rendered; unknown values render as '?'.
        let mut r_fido2 = report();
        r_fido2.device.crypttab.as_mut().unwrap().options =
            vec!["fido2-device=auto".into(), "fido2-pin=1234".into()];
        let sections = build_sections(&r_fido2, &[]);
        let hs = sections
            .iter()
            .find(|s| s.id == SectionId::HardwareSources)
            .unwrap();
        let all = hs
            .rows
            .iter()
            .map(|row| match row {
                InspectRow::Field { label, value, .. } => format!("{label}: {}", value.text()),
                InspectRow::Item { text, .. } => text.clone(),
                _ => String::new(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!all.contains("1234"), "{all}");
        assert!(all.contains("client PIN ?"), "{all}");

        // Empty pin value must not be reported as "PIN set".
        let mut r2 = report();
        r2.device.crypttab.as_mut().unwrap().options =
            vec!["pkcs11-uri=pkcs11:token=x".into(), "pkcs11-pin=".into()];
        let sections = build_sections(&r2, &[]);
        let hs = sections
            .iter()
            .find(|s| s.id == SectionId::HardwareSources)
            .unwrap();
        let all = hs
            .rows
            .iter()
            .map(|row| match row {
                InspectRow::Field { label, value, .. } => format!("{label}: {}", value.text()),
                InspectRow::Item { text, .. } => text.clone(),
                _ => String::new(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!all.contains("PIN set"), "{all}");
        assert!(all.contains("PKCS#11"), "{all}");
    }

    #[test]
    fn hardware_sources_omitted_when_absent() {
        let r = report();
        let sections = build_sections(&r, &[]);
        assert!(!sections.iter().any(|s| s.id == SectionId::HardwareSources));
    }

    #[test]
    fn hardware_sources_lists_fido2_and_tpm2() {
        let mut r = report();
        r.device.crypttab.as_mut().unwrap().options = vec![
            "fido2-device=auto".into(),
            "fido2-pin=yes".into(),
            "tpm2-device=/dev/tpmrm0".into(),
            "tpm2-pcrs=7".into(),
            "tpm2-pin=yes".into(),
        ];
        let sections = build_sections(&r, &[]);
        let hs = sections
            .iter()
            .find(|s| s.id == SectionId::HardwareSources)
            .unwrap();
        assert!(row_value(hs, "fido2").unwrap().contains("client PIN yes"));
        let tpm2 = row_value(hs, "tpm2").unwrap();
        assert!(tpm2.contains("PCRs 7"));
        assert!(tpm2.contains("PIN yes"));
    }

    #[test]
    fn hardware_sources_ignores_cli_flag_names() {
        let mut r = report();
        r.device.crypttab.as_mut().unwrap().options = vec![
            "tpm2-device=auto".into(),
            "tpm2-with-pin=yes".into(),
            "fido2-device=auto".into(),
            "fido2-with-client-pin=yes".into(),
            "fido2-with-user-presence=yes".into(),
            "fido2-with-user-verification=yes".into(),
        ];
        let sections = build_sections(&r, &[]);
        let hs = sections
            .iter()
            .find(|s| s.id == SectionId::HardwareSources)
            .unwrap();
        let tpm2 = row_value(hs, "tpm2").unwrap();
        assert!(!tpm2.contains("PIN"), "{tpm2}");
        let fido2 = row_value(hs, "fido2").unwrap();
        assert!(!fido2.contains("PIN"), "{fido2}");
        assert!(!fido2.contains("user presence"), "{fido2}");
        assert!(!fido2.contains("user verification"), "{fido2}");
    }

    #[test]
    fn crypttab_action_label_names_the_action() {
        let r = report();
        let sections = build_sections(&r, &[ActionItem::EditCrypttab]);
        let c = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        assert!(c.actions.iter().any(|a| a.label == "edit crypttab entry"));
    }

    #[test]
    fn crypttab_action_label_for_missing_entry() {
        let mut r = report();
        r.device.crypttab = None;
        let sections = build_sections(&r, &[ActionItem::EditCrypttab]);
        let c = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        let action = c
            .actions
            .iter()
            .find(|a| matches!(a.action, InspectAction::Volume(ActionItem::EditCrypttab)))
            .unwrap();
        assert_eq!(action.label, "create crypttab entry");
        assert_eq!(action.key, KeyCode::Char('c'));
        assert_eq!(action.alias, Some(KeyCode::Char('e')));
    }

    #[test]
    fn fstab_rows_show_target_spec_type_options() {
        let r = report();
        let sections = build_sections(&r, &[]);
        let f = sections.iter().find(|s| s.id == SectionId::Fstab).unwrap();
        let header = match &f.rows[0] {
            InspectRow::Item { text, .. } => text.clone(),
            _ => panic!("item"),
        };
        assert!(
            header.starts_with("Target") && header.contains("Spec") && header.contains("Options"),
            "{header}"
        );
        let text = match &f.rows[1] {
            InspectRow::Item { text, .. } => text.clone(),
            _ => panic!("item"),
        };
        assert!(
            text.contains("/data")
                && text.contains("UUID=fs-1")
                && text.contains("ext4")
                && text.contains("defaults"),
            "{text}"
        );
    }

    #[test]
    fn fstab_mounted_entry_uses_ok_glyph() {
        let mut r = report();
        r.device.mounts = vec![mount("/data", None, None)];
        let sections = build_sections(&r, &[]);
        let f = sections.iter().find(|s| s.id == SectionId::Fstab).unwrap();
        assert!(matches!(
            &f.rows[1],
            InspectRow::Item {
                glyph: Glyph::Ok,
                ..
            }
        ));
    }

    #[test]
    fn container_summary_truncates_model_to_50_cells() {
        let mut r = report();
        let model = "M".repeat(80);
        r.device.backing = Some(LsblkInfo {
            model: Some(model),
            size: Some("1T".into()),
            ..Default::default()
        });
        let sections = build_sections(&r, &[]);
        let c = sections
            .iter()
            .find(|s| s.id == SectionId::Container)
            .unwrap();
        let summary = c.summary.as_deref().unwrap();
        assert_eq!(summary, format!("{}… · 1T · /dev/sda2", "M".repeat(49)));
    }

    #[test]
    fn filesystem_group_identity_detail_lists_uuid_and_label() {
        let mut m = mount("/data", Some("fs:8:2"), Some(("40G", "40%")));
        m.uuid = Some("fs-uuid".into());
        m.label = Some("data".into());
        let groups = capacity_groups(&[m]);
        assert_eq!(
            groups[0].identity_detail().as_deref(),
            Some("UUID=fs-uuid · LABEL=data")
        );
    }

    #[test]
    fn keyfile_detail_omits_secret_name_already_in_the_path() {
        let mut keyfile = crate::model::KeyfileInfo {
            path: "/run/secrets/luks/ophion-shared-key".into(),
            exists: true,
            mode: Some("0400".into()),
            perms: Some("-r--------".into()),
            insecure: false,
            kind: crate::model::KeyfileKind::Sops,
            secret_name: Some("luks/ophion-shared-key".into()),
        };
        assert_eq!(
            keyfile_detail_value(&keyfile),
            "SOPS · /run/secrets/luks/ophion-shared-key · -r--------"
        );
        keyfile.secret_name = Some("other-secret".into());
        assert!(
            keyfile_detail_value(&keyfile).starts_with("SOPS other-secret · "),
            "{}",
            keyfile_detail_value(&keyfile)
        );

        keyfile.path = "/run/secrets/metadata".into();
        keyfile.secret_name = Some("data".into());
        assert!(
            keyfile_detail_value(&keyfile).starts_with("SOPS data · "),
            "{}",
            keyfile_detail_value(&keyfile)
        );
    }

    type TokenSpec<'a> = (u32, &'a str, &'a [u32], &'a [(&'a str, &'a str)]);

    fn token_report(slots: &[u32], tokens: &[TokenSpec<'_>]) -> InspectReport {
        let mut report = report();
        let mut header = report.device.header.header().cloned().unwrap();
        header.keyslots = slots
            .iter()
            .map(|id| KeySlot {
                id: *id,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: Some("argon2id".into()),
                iterations: None,
                memory_kib: None,
                threads: None,
            })
            .collect();
        header.tokens = tokens
            .iter()
            .map(|(id, kind, keyslots, metadata)| crate::model::LuksToken {
                id: *id,
                kind: (*kind).into(),
                keyslots: keyslots.to_vec(),
                metadata: metadata
                    .iter()
                    .map(|(key, value)| ((*key).into(), (*value).into()))
                    .collect(),
            })
            .collect();
        report.device.header = HeaderProbe::Valid(header);
        report
    }

    fn section(sections: &[InspectSection], id: SectionId) -> &InspectSection {
        sections
            .iter()
            .find(|section| section.id == id)
            .unwrap_or_else(|| panic!("missing section {id:?}"))
    }

    fn row_text(section: &InspectSection, key: &RowKey) -> String {
        section
            .rows
            .iter()
            .find_map(|row| match row {
                InspectRow::Item {
                    key: row_key, text, ..
                } if row_key == key => Some(text.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing row {key:?}: {:?}", section.rows))
    }

    fn row_action_keys(section: &InspectSection, key: &RowKey) -> Vec<(KeyCode, &'static str)> {
        section
            .rows
            .iter()
            .find_map(|row| match row {
                InspectRow::Item {
                    key: row_key,
                    actions,
                    ..
                } if row_key == key => Some(
                    actions
                        .iter()
                        .map(|action| (action.key, action.label))
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing row {key:?}: {:?}", section.rows))
    }

    #[test]
    fn keyslots_grid_marks_token_bound_rows_and_hides_edit_and_rerive() {
        let report = token_report(&[0, 1], &[(0, "systemd-fido2", &[1], &[])]);
        let sections = build_sections(&report, &[]);
        let keyslots = section(&sections, SectionId::KeySlots);

        assert_eq!(
            keyslots.summary.as_deref(),
            Some("2 enabled · 1 token-bound")
        );
        assert!(
            row_text(keyslots, &RowKey::Section(SectionId::KeySlots)).contains("Token"),
            "missing Token header"
        );
        assert!(row_text(keyslots, &RowKey::KeySlot(1)).contains("fido2 #0"));
        assert!(row_text(keyslots, &RowKey::KeySlot(0))
            .trim_end()
            .ends_with("--"));

        assert_eq!(
            row_action_keys(keyslots, &RowKey::KeySlot(1)),
            vec![
                (KeyCode::Enter, "show token"),
                (KeyCode::Char('r'), "remove")
            ]
        );
        assert_eq!(
            row_action_keys(keyslots, &RowKey::KeySlot(0)),
            vec![
                (KeyCode::Enter, "edit"),
                (KeyCode::Char('r'), "remove"),
                (KeyCode::Char('d'), "re-derive"),
            ]
        );
    }

    #[test]
    fn keyslots_grid_lists_every_token_on_a_slot() {
        let report = token_report(
            &[0, 1],
            &[
                (0, "systemd-fido2", &[1], &[]),
                (2, "systemd-tpm2", &[1], &[]),
            ],
        );
        let sections = build_sections(&report, &[]);
        let text = row_text(section(&sections, SectionId::KeySlots), &RowKey::KeySlot(1));
        assert!(text.contains("fido2 #0,tpm2 #2"), "{text}");
    }

    #[test]
    fn tokens_grid_lists_type_slot_and_type_aware_detail() {
        let report = token_report(
            &[0, 1, 2],
            &[
                (
                    0,
                    "systemd-fido2",
                    &[1],
                    &[
                        ("fido2-rp", "io.systemd.cryptsetup"),
                        ("fido2-clientPin-required", "no"),
                        ("fido2-up-required", "yes"),
                        ("fido2-uv-required", "no"),
                    ],
                ),
                (
                    1,
                    "systemd-tpm2",
                    &[2],
                    &[
                        ("tpm2-pcrs", "0, 7"),
                        ("tpm2-pcr-bank", "sha256"),
                        ("tpm2-pin", "yes"),
                        ("tpm2_pcrlock", "yes"),
                    ],
                ),
                (
                    2,
                    "systemd-pkcs11",
                    &[],
                    &[("pkcs11-uri", "pkcs11:token=disk")],
                ),
            ],
        );
        let sections = build_sections(&report, &[]);
        let tokens = section(&sections, SectionId::Tokens);

        assert_eq!(tokens.badge.as_ref().map(|b| b.text.as_str()), Some("3"));
        assert!(
            tokens
                .summary
                .as_deref()
                .unwrap_or_default()
                .contains("systemd-fido2 → slot 1"),
            "{:?}",
            tokens.summary
        );
        assert!(row_text(tokens, &RowKey::Token(0))
            .contains("rp io.systemd.cryptsetup · pin no · up yes · uv no"));
        assert!(
            row_text(tokens, &RowKey::Token(1)).contains("pcr sha256:0, 7 · pin yes · pcrlock yes")
        );
        assert!(row_text(tokens, &RowKey::Token(2)).contains("pkcs11:token=disk"));

        assert_eq!(
            row_action_keys(tokens, &RowKey::Token(0)),
            vec![
                (KeyCode::Enter, "show"),
                (KeyCode::Char('x'), "export"),
                (KeyCode::Char('d'), "remove"),
            ]
        );
        assert!(tokens
            .actions
            .iter()
            .any(|action| action.key == KeyCode::Char('i')));
    }

    #[test]
    fn tokens_grid_marks_missing_slot_links_and_empty_metadata() {
        let report = token_report(&[0], &[(0, "systemd-fido2", &[9], &[])]);
        let sections = build_sections(&report, &[]);
        let tokens = section(&sections, SectionId::Tokens);
        let text = row_text(tokens, &RowKey::Token(0));
        assert!(text.contains("9 (missing)"), "{text}");
        assert!(text.trim_end().ends_with("--"), "{text}");
    }

    #[test]
    fn tokens_grid_unknown_handler_shows_the_first_two_metadata_pairs() {
        let report = token_report(
            &[0],
            &[(
                0,
                "vendor-handler",
                &[],
                &[("a", "1"), ("b", "2"), ("c", "3")],
            )],
        );
        let sections = build_sections(&report, &[]);
        let detail = row_text(section(&sections, SectionId::Tokens), &RowKey::Token(0));
        assert!(detail.contains("a=1 · b=2"), "{detail}");
        assert!(!detail.contains("c=3"), "{detail}");
    }

    #[test]
    fn tpm2_detail_does_not_invent_pcrlock_and_labels_bank_only() {
        let bank_only = token_report(
            &[0],
            &[(0, "systemd-tpm2", &[], &[("tpm2-pcr-bank", "sha256")])],
        );
        let sections = build_sections(&bank_only, &[]);
        let detail = row_text(section(&sections, SectionId::Tokens), &RowKey::Token(0));
        assert!(detail.contains("bank sha256"), "{detail}");
        assert!(!detail.contains("pcr sha256"), "{detail}");
        assert!(!detail.contains("pcrlock"), "{detail}");

        let no_pin = token_report(&[0], &[(0, "systemd-tpm2", &[], &[("tpm2-pcrs", "0")])]);
        let sections = build_sections(&no_pin, &[]);
        let detail = row_text(section(&sections, SectionId::Tokens), &RowKey::Token(0));
        assert!(detail.contains("pcr 0 · pin no"), "{detail}");
    }

    #[test]
    fn token_detail_fallback_is_capped() {
        let long = "x".repeat(100);
        let report = token_report(
            &[0],
            &[(0, "vendor-handler", &[], &[("a", &long), ("b", &long)])],
        );
        let sections = build_sections(&report, &[]);
        let row = row_text(section(&sections, SectionId::Tokens), &RowKey::Token(0));
        let detail = row.split("  ").last().unwrap_or_default();
        assert!(detail.chars().count() <= 72, "{detail}");
        assert!(detail.ends_with('…'), "{detail}");
    }

    #[test]
    fn edit_crypttab_action_uses_e_with_c_alias() {
        let r = report();
        let sections = build_sections(&r, &[ActionItem::EditCrypttab]);
        let c = sections
            .iter()
            .find(|s| s.id == SectionId::Crypttab)
            .unwrap();
        let action = c
            .actions
            .iter()
            .find(|a| matches!(a.action, InspectAction::Volume(ActionItem::EditCrypttab)))
            .unwrap();
        assert_eq!(action.key, KeyCode::Char('e'));
        assert_eq!(action.alias, Some(KeyCode::Char('c')));
    }
}
