//! Typed model shared by the CLI (`--json`), the gather layer and the TUI.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Whether a crypttab keyfile field means "no keyfile".
pub fn is_disabled_keyfile(value: &str) -> bool {
    value.is_empty() || value == "-" || value.eq_ignore_ascii_case("none")
}

/// One `/etc/crypttab` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrypttabEntry {
    /// Mapping / volume name (field 1).
    pub name: String,
    /// Backing device specifier (field 2): path, `UUID=`, `LABEL=`, ...
    pub device: String,
    /// Key file (field 3): `-`/`none` or a path.
    pub keyfile: String,
    /// Parsed options (field 4, comma/whitespace separated).
    pub options: Vec<String>,
}

impl CrypttabEntry {
    pub fn has_keyfile(&self) -> bool {
        !is_disabled_keyfile(&self.keyfile)
    }

    /// Raw `header=` option value, if present.
    pub fn header_option(&self) -> Option<&str> {
        self.options
            .iter()
            .find_map(|option| option.strip_prefix("header="))
    }

    /// Validated detached-header path: absolute, non-empty, no control chars.
    /// Existence is not required (an offline USB header is a normal state).
    pub fn header_path(&self) -> Option<&str> {
        self.header_option().filter(|path| {
            !path.is_empty()
                && path.starts_with('/')
                && !path.chars().any(|ch| ch == '\0' || ch.is_control())
        })
    }
}

/// Where a listed row came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum DeviceSource {
    /// Managed by a crypttab entry with this mapping name.
    Crypttab(String),
    /// Discovered on disk without a crypttab entry.
    Standalone,
    /// Added manually for this session only; not persisted anywhere.
    Session,
}

impl DeviceSource {
    /// Ctab column label: `YES` (crypttab), `NO` (scanned/discovered),
    /// `TMP` (session-only).
    pub fn ctab_label(&self) -> &'static str {
        match self {
            DeviceSource::Crypttab(_) => "YES",
            DeviceSource::Standalone => "NO",
            DeviceSource::Session => "TMP",
        }
    }

    /// Sort rank for the Ctab column (`NO` < `TMP` < `YES`).
    pub fn ctab_rank(&self) -> u8 {
        match self {
            DeviceSource::Standalone => 0,
            DeviceSource::Session => 1,
            DeviceSource::Crypttab(_) => 2,
        }
    }

    pub fn is_session(&self) -> bool {
        matches!(self, DeviceSource::Session)
    }
}

/// Lifecycle state of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpenState {
    Opened,
    Closed,
    Offline,
}

impl OpenState {
    pub fn label(self) -> &'static str {
        match self {
            OpenState::Opened => "OPENED",
            OpenState::Closed => "CLOSED",
            OpenState::Offline => "OFFLINE",
        }
    }

    /// Lowercase label for the TUI table.
    pub fn short_label(self) -> &'static str {
        match self {
            OpenState::Opened => "open",
            OpenState::Closed => "closed",
            OpenState::Offline => "offline",
        }
    }
}

/// Finding severity for a device warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Error,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Error => "ERROR",
        }
    }

    /// Semantic sort rank; `ERROR > WARN > INFO > OK`.
    pub fn rank(self) -> u8 {
        match self {
            Severity::Ok => 0,
            Severity::Info => 1,
            Severity::Warn => 2,
            Severity::Error => 3,
        }
    }
}

/// One conservative integrity/security finding for a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    pub code: String,
    pub severity: Severity,
    pub message: String,
}

/// What the Warn column can say about a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningIndicator {
    /// There was nothing inspectable to assess (for example an offline volume).
    NotAssessed,
    /// Findings were evaluated; this is their worst severity.
    Assessed(Severity),
}

impl WarningIndicator {
    pub fn label(self) -> &'static str {
        match self {
            WarningIndicator::NotAssessed => "N/A",
            WarningIndicator::Assessed(Severity::Info) => "OK",
            WarningIndicator::Assessed(severity) => severity.label(),
        }
    }

    /// Sort rank; an unassessed device sorts with `OK` rather than claiming a
    /// warning or a clean bill of health. Info is also treated as OK.
    pub fn rank(self) -> u8 {
        match self {
            WarningIndicator::NotAssessed => Severity::Ok.rank(),
            WarningIndicator::Assessed(Severity::Info) => Severity::Ok.rank(),
            WarningIndicator::Assessed(severity) => severity.rank(),
        }
    }
}

/// One LUKS key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlot {
    pub id: u32,
    /// `luks1`/`luks2` for occupied LUKS2 slots, `ENABLED` for LUKS1.
    pub kind: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pbkdf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_kib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
}

/// One LUKS2 token from the JSON metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksToken {
    pub id: u32,
    /// Handler-defined type, e.g. `systemd-tpm2`; never an exhaustive enum.
    pub kind: String,
    /// Keyslots this token can unlock (many-to-many).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keyslots: Vec<u32>,
    /// Handler-defined fields; not serialized (may contain sensitive material).
    #[serde(skip)]
    pub metadata: std::collections::BTreeMap<String, String>,
}

/// On-disk/activation format of an encrypted volume.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeFormat {
    Luks1,
    Luks2,
    Bitlk,
    Tcrypt,
    Plain,
    #[default]
    Unknown,
}

impl VolumeFormat {
    pub fn label(self) -> &'static str {
        match self {
            VolumeFormat::Luks1 => "LUKS1",
            VolumeFormat::Luks2 => "LUKS2",
            VolumeFormat::Bitlk => "BITLK",
            VolumeFormat::Tcrypt => "TCRYPT",
            VolumeFormat::Plain => "PLAIN",
            VolumeFormat::Unknown => "N/A",
        }
    }

    pub fn is_luks(self) -> bool {
        matches!(self, VolumeFormat::Luks1 | VolumeFormat::Luks2)
    }

    /// Map a `cryptsetup status` type (`LUKS1`, `PLAIN`, `TCRYPT`, `BITLK`, ...).
    pub fn from_status_type(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "luks1" => VolumeFormat::Luks1,
            "luks2" => VolumeFormat::Luks2,
            "bitlk" => VolumeFormat::Bitlk,
            "tcrypt" => VolumeFormat::Tcrypt,
            "plain" => VolumeFormat::Plain,
            _ => VolumeFormat::Unknown,
        }
    }
}

/// Parsed LUKS header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksHeader {
    pub version: u8,
    pub uuid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subsystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pbkdf: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keyslots: Vec<KeySlot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<LuksToken>,
    /// LUKS2 requirements (e.g. online-reencrypt). Empty when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<String>,
}

impl LuksHeader {
    pub fn enabled_slots(&self) -> Vec<&KeySlot> {
        let mut slots: Vec<&KeySlot> = self.keyslots.iter().filter(|s| s.enabled).collect();
        slots.sort_by_key(|slot| slot.id);
        slots
    }

    /// Tokens that reference `slot` (may be zero, one, or many).
    pub fn tokens_for_slot(&self, slot: u32) -> Vec<&LuksToken> {
        self.tokens
            .iter()
            .filter(|token| token.keyslots.contains(&slot))
            .collect()
    }
}

/// One BitLocker key protector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitlkKeyslot {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection: Option<String>,
}

/// Parsed BitLocker (`bitlkDump`) metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitlkHeader {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keyslots: Vec<BitlkKeyslot>,
}

/// Parsed TrueCrypt/VeraCrypt (`tcryptDump`) metadata. Fields are empty when
/// the format was only identified from crypttab or an open mapping, because a
/// key is required to read the TCRYPT header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcryptHeader {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<String>,
    #[serde(default)]
    pub veracrypt: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub system: bool,
}

/// Result of probing a volume header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "header", rename_all = "snake_case")]
pub enum HeaderProbe {
    Valid(LuksHeader),
    Bitlk(BitlkHeader),
    Tcrypt(TcryptHeader),
    Plain,
    Invalid,
    Na,
}

impl HeaderProbe {
    pub fn label(&self) -> &'static str {
        self.format().label()
    }

    pub fn format(&self) -> VolumeFormat {
        match self {
            HeaderProbe::Valid(header) => {
                if header.version == 1 {
                    VolumeFormat::Luks1
                } else {
                    VolumeFormat::Luks2
                }
            }
            HeaderProbe::Bitlk(_) => VolumeFormat::Bitlk,
            HeaderProbe::Tcrypt(_) => VolumeFormat::Tcrypt,
            HeaderProbe::Plain => VolumeFormat::Plain,
            HeaderProbe::Invalid | HeaderProbe::Na => VolumeFormat::Unknown,
        }
    }

    pub fn header(&self) -> Option<&LuksHeader> {
        match self {
            HeaderProbe::Valid(h) => Some(h),
            _ => None,
        }
    }

    pub fn bitlk(&self) -> Option<&BitlkHeader> {
        match self {
            HeaderProbe::Bitlk(h) => Some(h),
            _ => None,
        }
    }

    pub fn tcrypt(&self) -> Option<&TcryptHeader> {
        match self {
            HeaderProbe::Tcrypt(h) => Some(h),
            _ => None,
        }
    }

    pub fn is_luks(&self) -> bool {
        matches!(self, HeaderProbe::Valid(_))
    }
}

/// `lsblk` attributes of the backing block device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsblkInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_sector: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_sector: Option<u64>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partlabel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wwn: Option<String>,
}

impl LsblkInfo {
    pub fn is_empty(&self) -> bool {
        self.model.is_none()
            && self.size.is_none()
            && self.logical_sector.is_none()
            && self.physical_sector.is_none()
            && !self.read_only
            && self.partname.is_none()
            && self.partlabel.is_none()
            && self.pkname.is_none()
            && self.serial.is_none()
            && self.wwn.is_none()
    }
}

/// Filesystem identity of a container or decrypted mapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsInfo {
    pub fstype: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// `df` usage for a mount point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DfUsage {
    pub size: String,
    pub used: String,
    pub avail: String,
    pub percent: String,
    /// True when values come from a `df` fallback estimate for Btrfs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub estimated: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// What one layer of a device stack is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackKind {
    Disk,
    Partition,
    Loop,
    Md,
    Lvm,
    Crypt,
    Mpath,
    File,
    Filesystem,
    Subvolume,
    #[default]
    Other,
}

impl StackKind {
    /// Map an `lsblk` TYPE onto a stack layer kind.
    pub fn from_lsblk(kind: &str) -> Self {
        match kind {
            "disk" => StackKind::Disk,
            "part" => StackKind::Partition,
            "loop" => StackKind::Loop,
            "lvm" => StackKind::Lvm,
            "crypt" => StackKind::Crypt,
            "mpath" => StackKind::Mpath,
            kind if kind == "md" || kind.starts_with("raid") => StackKind::Md,
            _ => StackKind::Other,
        }
    }
}

/// One structured layer of a mount's device stack, in container → source
/// order. `size` is the layer's own size when lsblk reported one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackNode {
    pub name: String,
    #[serde(default)]
    pub kind: StackKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
}

/// A mounted view of a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountPoint {
    pub target: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fstype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub df: Option<DfUsage>,
    /// Runtime filesystem identity: "fs:<MAJ:MIN>".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_key: Option<String>,
    /// `findmnt` FSROOT (btrfs subvolume path, bind-mount origin).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fsroot: Option<String>,
    /// Display names from the volume's container or loop device down to the
    /// mount source (container → source order). Falls back to the mapper when
    /// the container cannot be resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<String>,
    /// Structured companion to `stack`: layer kind and size per entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_nodes: Vec<StackNode>,
}

/// LUKS/LVM stacking context (display only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LvmInfo {
    #[default]
    None,
    /// The open mapper is an LVM PV; these volume groups sit on it.
    LuksOnLvm { vgs: Vec<String> },
    /// The LUKS container itself sits on an LVM logical volume.
    LvmOnLuks {
        lv_path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        vg: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        lv: Option<String>,
    },
}

/// One volume group in an inspect LVM report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VgInfo {
    pub name: String,
    pub size: String,
    pub free: String,
    pub lv_count: usize,
}

/// One logical volume in an inspect LVM report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LvInfo {
    /// `/dev/<vg>/<lv>` path.
    pub path: String,
    pub vg: String,
    pub name: String,
    pub size: String,
    /// Pool LV name when this LV is thin-provisioned (`pool_lv`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Raw `lv_attr`.
    pub attr: String,
}

/// One thin pool in an inspect LVM report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinPoolInfo {
    pub vg: String,
    pub name: String,
    pub size: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_percent: Option<u8>,
}

/// LVM detail restricted to the inspected volume's stack (additive JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LvmReport {
    pub vgs: Vec<VgInfo>,
    pub lvs: Vec<LvInfo>,
    pub pools: Vec<ThinPoolInfo>,
}

/// One row of the merged device list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Stable row key: mapper name or partition path.
    pub key: String,
    /// Mapping name, or `-` for a closed standalone device.
    pub name: String,
    /// Display name assigned by the naming pass. None means "not assigned"
    /// and display_name() keeps the legacy fallback.
    #[serde(
        default,
        rename = "display_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub display: Option<String>,
    pub source: DeviceSource,
    /// Encrypted-volume container (data) device, when known. The LUKS header
    /// normally lives here, but a crypttab `header=` detached header is
    /// tracked separately on the entry and is not stored in this field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Device path shown in the table (`-`/absent when offline).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypttab: Option<CrypttabEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapper: Option<String>,
    pub open: OpenState,
    pub header: HeaderProbe,
    /// Detected, declared or active volume format. Additive JSON field.
    #[serde(default)]
    pub format: VolumeFormat,
    /// UUID column: volume UUID, or the crypttab UUID= specifier when offline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backing: Option<LsblkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs: Option<FsInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountPoint>,
    /// Container device chain when no mount reports one (a locked volume, or
    /// an opened volume with nothing mounted): physical ancestor → container.
    /// A closed encrypted volume stops at its container; nothing inside the
    /// payload is probed for this chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<StackNode>,
    #[serde(default)]
    pub lvm: LvmInfo,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
}

impl Device {
    pub fn in_crypttab(&self) -> bool {
        matches!(self.source, DeviceSource::Crypttab(_))
    }

    pub fn is_session(&self) -> bool {
        self.source.is_session()
    }

    /// Ctab column label for this row (`YES`/`NO`/`TMP`).
    pub fn ctab_label(&self) -> &'static str {
        self.source.ctab_label()
    }

    pub fn header_label(&self) -> &'static str {
        self.header.label()
    }

    /// Format from the explicit field, falling back to the parsed header.
    pub fn volume_format(&self) -> VolumeFormat {
        if self.format != VolumeFormat::Unknown {
            self.format
        } else {
            self.header.format()
        }
    }

    /// LUKS2 label from a valid header. LUKS1 has no label field.
    pub fn luks_label(&self) -> Option<&str> {
        match &self.header {
            HeaderProbe::Valid(header) if header.version == 2 => header.label.as_deref(),
            _ => None,
        }
    }

    /// LUKS2 subsystem from a valid header. LUKS1 has no subsystem field.
    pub fn luks_subsystem(&self) -> Option<&str> {
        match &self.header {
            HeaderProbe::Valid(header) if header.version == 2 => header.subsystem.as_deref(),
            _ => None,
        }
    }

    /// A LUKS2 reencryption is in progress (online-reencrypt requirement).
    pub fn reencrypting(&self) -> bool {
        matches!(
            &self.header,
            HeaderProbe::Valid(header)
                if header
                    .requirements
                    .iter()
                    .any(|r| r.contains("online-reencrypt"))
        )
    }

    /// Text for the Name column: the assigned display name, else the legacy
    /// mapping/mapper fallback.
    ///
    /// The stable, human-facing name is computed by the naming pass; see
    /// `docs/naming.md`.
    pub fn display_name(&self) -> &str {
        if let Some(display) = self
            .display
            .as_deref()
            .map(str::trim)
            .filter(|display| !display.is_empty() && *display != "-")
        {
            return display;
        }
        if !self.name.is_empty() && self.name != "-" {
            return &self.name;
        }
        if let Some(mapper) = &self.mapper {
            return mapper;
        }
        "-"
    }

    /// Filesystem label of the decrypted mapper (only known while opened).
    pub fn fs_label(&self) -> Option<&str> {
        self.fs
            .as_ref()
            .and_then(|fs| fs.label.as_deref())
            .filter(|label| !label.is_empty())
    }

    /// Label column: filesystem label and header label, the header label in
    /// `[...]` when both exist and differ.
    pub fn label_text(&self) -> String {
        let header = self.luks_label().filter(|label| !label.is_empty());
        match (self.fs_label(), header) {
            (Some(fs), Some(header)) if fs == header => fs.to_string(),
            (Some(fs), Some(header)) => format!("{fs} [{header}]"),
            (Some(label), None) | (None, Some(label)) => label.to_string(),
            (None, None) => "-".to_string(),
        }
    }

    /// Whether `cryptsetup config` can edit the label on this row.
    ///
    /// Only a valid LUKS2 header is safe to edit; a damaged or unknown header
    /// would make the command fail anyway.
    pub fn editable_labels(&self) -> bool {
        match &self.header {
            HeaderProbe::Valid(header) => header.version == 2,
            HeaderProbe::Invalid => false,
            _ => self.volume_format() == VolumeFormat::Luks2 && self.container.is_some(),
        }
    }

    /// Whether LUKS-only operations (key slots, header backup/restore, wipe,
    /// passphrase change) make sense for this row.
    ///
    /// A damaged LUKS header still counts when crypttab declares a LUKS mode,
    /// so the recovery actions stay reachable.
    pub fn luks_capable(&self) -> bool {
        if matches!(self.header, HeaderProbe::Valid(_)) {
            return true;
        }
        let detected = self.volume_format();
        if detected.is_luks() {
            return true;
        }
        if matches!(
            detected,
            VolumeFormat::Bitlk | VolumeFormat::Tcrypt | VolumeFormat::Plain
        ) {
            return false;
        }
        match &self.crypttab {
            Some(entry) => !entry.options.iter().any(|option| {
                let option = option.as_str();
                option == "plain"
                    || option == "swap"
                    || option == "bitlk"
                    || option.starts_with("tmp=")
                    || option.starts_with("tcrypt")
                    || option.starts_with("veracrypt")
            }),
            None => false,
        }
    }

    pub fn warning_severity(&self) -> Severity {
        self.warnings
            .iter()
            .map(|warning| warning.severity)
            .max()
            .unwrap_or(Severity::Ok)
    }

    /// Warn-column indicator: `N/A` when nothing could be inspected, instead
    /// of claiming a clean `OK` result.
    pub fn warning_indicator(&self) -> WarningIndicator {
        if self.warnings.is_empty() && matches!(self.header, HeaderProbe::Na) {
            WarningIndicator::NotAssessed
        } else {
            WarningIndicator::Assessed(self.warning_severity())
        }
    }
}

/// Conservative findings derived from a gathered volume.
pub fn compute_warnings(device: &Device) -> Vec<Warning> {
    compute_warnings_with_keyfile(device, None)
}

/// [`compute_warnings`], plus an already-performed keyfile existence check.
///
/// `keyfile_missing == None` means no keyfile check was attempted.
pub fn compute_warnings_with_keyfile(
    device: &Device,
    keyfile_missing: Option<bool>,
) -> Vec<Warning> {
    compute_warnings_with_keyfile_status(device, keyfile_missing, None)
}

/// [`compute_warnings_with_keyfile`], plus keyfile permission status when checked.
pub fn compute_warnings_with_keyfile_status(
    device: &Device,
    keyfile_missing: Option<bool>,
    keyfile_insecure: Option<bool>,
) -> Vec<Warning> {
    let keyfile = keyfile_missing.map(|missing| KeyfileInfo {
        path: device
            .crypttab
            .as_ref()
            .map(|entry| entry.keyfile.clone())
            .unwrap_or_default(),
        exists: !missing,
        mode: None,
        perms: None,
        insecure: keyfile_insecure.unwrap_or(false),
        kind: KeyfileKind::File,
        secret_name: None,
    });
    compute_warnings_with_keyfile_source(device, keyfile.as_ref())
}

/// [`compute_warnings`], plus a gathered keyfile source/status.
pub fn compute_warnings_with_keyfile_source(
    device: &Device,
    keyfile: Option<&KeyfileInfo>,
) -> Vec<Warning> {
    let mut warnings = Vec::new();
    let in_crypttab = device.in_crypttab();

    if in_crypttab && matches!(device.header, HeaderProbe::Invalid) {
        warnings.push(Warning {
            code: "invalid-header".into(),
            severity: Severity::Error,
            message:
                "crypttab-managed device is present but no supported encryption header was found"
                    .into(),
        });
    }

    if let Some(header) = device.header.header() {
        if header
            .requirements
            .iter()
            .any(|r| r.contains("online-reencrypt"))
        {
            warnings.push(Warning {
                code: "reencryption-in-progress".into(),
                severity: Severity::Error,
                message: "reencryption is in progress; resume it before any other operation".into(),
            });
        }
    }

    if in_crypttab {
        if let Some(keyfile) = keyfile {
            let kind = keyfile.kind;
            let secret = keyfile.secret_name.as_deref();
            let label = match (kind, secret) {
                (KeyfileKind::Sops, Some(name)) => format!("sops secret {name}"),
                (KeyfileKind::Agenix, Some(name)) => format!("agenix secret {name}"),
                (KeyfileKind::SystemdCredential, Some(name)) => {
                    format!("systemd credential {name}")
                }
                _ => format!("keyfile {}", keyfile.path),
            };

            let mode_check_applies = matches!(
                kind,
                KeyfileKind::File
                    | KeyfileKind::Sops
                    | KeyfileKind::Agenix
                    | KeyfileKind::SystemdCredential
                    | KeyfileKind::Initrd
            );
            if mode_check_applies && keyfile.insecure {
                let message = match (kind, secret) {
                    (KeyfileKind::Sops, Some(name)) => format!(
                        "sops secret permissions are too broad; use 0400: {name} ({})",
                        keyfile.path
                    ),
                    (KeyfileKind::Agenix, Some(name)) => format!(
                        "agenix secret permissions are too broad; use 0400: {name} ({})",
                        keyfile.path
                    ),
                    (KeyfileKind::SystemdCredential, Some(name)) => format!(
                        "systemd credential permissions are too broad; use 0400: {name} ({})",
                        keyfile.path
                    ),
                    _ => format!(
                        "keyfile permissions are too broad; use 0600 or 0400: {}",
                        keyfile.path
                    ),
                };
                warnings.push(Warning {
                    code: "insecure-keyfile-mode".into(),
                    severity: Severity::Warn,
                    message,
                });
            }

            let missing_check_applies = matches!(
                kind,
                KeyfileKind::File
                    | KeyfileKind::Sops
                    | KeyfileKind::Agenix
                    | KeyfileKind::SystemdCredential
            );
            if missing_check_applies && !keyfile.exists {
                let message = match (kind, secret) {
                    (KeyfileKind::Sops, Some(name)) => format!(
                        "sops secret not materialized: {name} ({}); is sops-nix running?",
                        keyfile.path
                    ),
                    (KeyfileKind::Agenix, Some(name)) => format!(
                        "agenix secret not materialized: {name} ({}); is agenix running?",
                        keyfile.path
                    ),
                    (KeyfileKind::SystemdCredential, Some(name)) => format!(
                        "systemd credential not available: {name} ({})",
                        keyfile.path
                    ),
                    _ => {
                        if keyfile.path.is_empty() {
                            "crypttab keyfile is missing".into()
                        } else {
                            format!("keyfile not found: {}", keyfile.path)
                        }
                    }
                };
                let _ = label; // label computed for clarity; messages are explicit per kind.
                warnings.push(Warning {
                    code: "missing-keyfile".into(),
                    severity: Severity::Error,
                    message,
                });
            }
        }
    }

    if let Some(header) = device.header.header() {
        if header.version == 2 {
            // Token-bound slots use systemd's minimal PBKDF2 on purpose
            // (high-entropy token secret). If an old text dump lacks Keyslot:
            // lines we cannot prove the link and will still warn; inspect is
            // covered by JSON enrichment.
            let token_slots: std::collections::BTreeSet<u32> = header
                .tokens
                .iter()
                .flat_map(|token| token.keyslots.iter().copied())
                .collect();
            for slot in header.enabled_slots() {
                if token_slots.contains(&slot.id) {
                    continue;
                }
                if slot
                    .pbkdf
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().starts_with("pbkdf2"))
                {
                    warnings.push(Warning {
                        code: "keyslot-pbkdf2".into(),
                        severity: Severity::Warn,
                        message: format!(
                            "key slot {} uses pbkdf2; press d on the slot row to re-derive it with argon2id",
                            slot.id
                        ),
                    });
                }
            }

            if let Some(cipher) = &header.cipher {
                if legacy_or_non_xts_cipher(cipher) {
                    warnings.push(Warning {
                        code: "legacy-or-non-xts-cipher".into(),
                        severity: Severity::Warn,
                        message: format!("{cipher} is legacy or non-XTS; prefer aes-xts-plain64"),
                    });
                }
            }

            if let Some(bits) = header.key_size.as_deref().and_then(key_size_bits) {
                if bits < MIN_RECOMMENDED_KEY_BITS {
                    warnings.push(Warning {
                        code: "small-key-size".into(),
                        severity: Severity::Warn,
                        message: format!(
                            "key size {bits} bits; recommend at least {MIN_RECOMMENDED_KEY_BITS} bits"
                        ),
                    });
                }
            }
        }
        if header.version == 1 && device.open != OpenState::Opened && !device.reencrypting() {
            warnings.push(Warning {
                code: "luks1-header".into(),
                severity: Severity::Info,
                message: "LUKS1 header; LUKS2 adds labels, tokens and keyslot PBKDF re-derivation (X converts)".into(),
            });
        }
    }

    // Filesystem usage (inspect mounts carry df; main-list mounts do not).
    // One finding per filesystem instance, mirroring the thin-pool
    // thresholds, so a critical partition surfaces in Findings and the
    // summary strip even with the Filesystem section collapsed.
    let mut seen_groups: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for mount in &device.mounts {
        let Some(df) = &mount.df else { continue };
        let Some(percent) = df_percent_value(&df.percent) else {
            continue;
        };
        if percent < 90 {
            continue;
        }
        let group = mount
            .capacity_key
            .clone()
            .unwrap_or_else(|| mount.source.clone());
        if !seen_groups.insert(group) {
            continue;
        }
        let (severity, code, suffix) = if df.estimated {
            (
                Severity::Info,
                "filesystem-full-estimate",
                " (btrfs estimate; install btrfs-progs for exact usage)",
            )
        } else if percent >= 98 {
            (Severity::Error, "filesystem-full", "")
        } else {
            (Severity::Warn, "filesystem-nearly-full", "")
        };
        let space = if df.size.is_empty() {
            String::new()
        } else {
            format!(" ({} free of {})", df.avail, df.size)
        };
        warnings.push(Warning {
            code: code.into(),
            severity,
            message: format!("{} is {}% full{space}{suffix}", mount.target, percent),
        });
    }

    warnings
}

/// Parse a raw `df` percent (`"42%"`, `"105%"`) clamped to `0..=100`.
fn df_percent_value(raw: &str) -> Option<u8> {
    let value: f32 = raw.trim().trim_end_matches('%').trim().parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(value.round().clamp(0.0, 100.0) as u8)
}

/// Minimum explicitly recommended key size for LUKS2 AES-XTS volumes.
pub const MIN_RECOMMENDED_KEY_BITS: u32 = 256;

fn legacy_or_non_xts_cipher(cipher: &str) -> bool {
    let cipher = cipher.to_ascii_lowercase();
    if !cipher.contains("xts") {
        return true;
    }
    ["blowfish", "twofish", "serpent", "cast", "des", "3des"]
        .iter()
        .any(|legacy| cipher.starts_with(legacy))
}

fn key_size_bits(value: &str) -> Option<u32> {
    value.split_whitespace().next()?.parse().ok()
}

/// How the crypttab keyfile field is supplied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyfileKind {
    #[default]
    File,
    Sops,
    Agenix,
    SystemdCredential,
    Random,
    BlockDevice,
    Keyscript,
    Initrd,
}

/// Keyfile permission audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyfileInfo {
    pub path: String,
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perms: Option<String>,
    pub insecure: bool,
    #[serde(default)]
    pub kind: KeyfileKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_name: Option<String>,
}

/// Live parameters of an open mapping (`cryptsetup status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenMode {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Backing file when the mapper sits on a loop device (`loop:` line).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_backing: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// One `/etc/fstab` row related to the inspected volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FstabRef {
    pub spec: String,
    pub target: String,
    pub fstype: String,
    pub options: String,
}

/// A filesystem on this volume's stack that is not currently mounted:
/// an unmounted LV (or the opened mapper's own filesystem) with a known
/// filesystem, offered in Filesystem so it can be mounted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableMount {
    /// Mount source device path (`/dev/vg0/home` or `/dev/mapper/<name>`).
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fstype: Option<String>,
    /// Filesystem UUID, when probed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Device/LV size as reported by lsblk/LVM, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
}

/// Verdict for a header backup verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderBackupVerdict {
    Missing,
    Unreadable,
    Invalid,
    Stale,
    Match,
}

/// One structural difference between a live header and a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataDifference {
    /// "keyslot" | "token" | "digest" | "segment" | "config"
    pub section: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// "only_in_live" | "only_in_backup" | "changed"
    pub kind: String,
}

/// Read-only verification result for a header backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderBackupCheck {
    pub path: PathBuf,
    pub exists: bool,
    pub size: u64,
    /// Backup file age from mtime; `None` when the clock is unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_header: Option<LuksHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_header: Option<LuksHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_match: Option<bool>,
    /// True when the text dump had to be used instead of LUKS2 JSON.
    pub metadata_limited: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<MetadataDifference>,
    pub verdict: HeaderBackupVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Identity and permission facts for a file-backed container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_acl: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_symlink: bool,
}

/// Full inspect payload for one volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectReport {
    pub device: Device,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyfile: Option<KeyfileInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_mode: Option<OpenMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fstab: Vec<FstabRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lvm: Option<LvmReport>,
    /// Unmounted filesystems on this volume's stack that can be mounted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available: Vec<AvailableMount>,
    /// Header backup verification for the default backup path, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_backup: Option<HeaderBackupCheck>,
    /// File-container identity/permissions, when the container is a regular file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_file: Option<FileIdentity>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device_with(fs_label: Option<&str>, header_label: Option<&str>) -> Device {
        Device {
            stack: Vec::new(),
            key: "data".into(),
            name: "data".into(),
            display: None,
            source: DeviceSource::Crypttab("data".into()),
            container: None,
            device_path: None,
            crypttab: None,
            mapper: None,
            open: OpenState::Opened,
            header: HeaderProbe::Valid(LuksHeader {
                version: 2,
                uuid: "uuid".into(),
                label: header_label.map(str::to_string),
                subsystem: None,
                cipher: None,
                key_size: None,
                pbkdf: None,
                keyslots: Vec::new(),
                tokens: Vec::new(),
                requirements: Vec::new(),
            }),
            format: VolumeFormat::Luks2,
            uid: None,
            backing: None,
            fs: fs_label.map(|label| FsInfo {
                fstype: "ext4".into(),
                uuid: None,
                label: Some(label.to_string()),
            }),
            mounts: Vec::new(),
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn label_text_combines_fs_and_header_labels() {
        assert_eq!(device_with(Some("data"), None).label_text(), "data");
        assert_eq!(device_with(None, Some("backup")).label_text(), "backup");
        assert_eq!(device_with(Some("data"), Some("data")).label_text(), "data");
        assert_eq!(
            device_with(Some("data"), Some("backup")).label_text(),
            "data [backup]"
        );
        assert_eq!(device_with(None, None).label_text(), "-");
    }

    #[test]
    fn filesystem_full_warnings_dedupe_by_capacity_group() {
        fn mount(target: &str, key: &str, percent: &str) -> MountPoint {
            MountPoint {
                target: target.into(),
                source: "/dev/mapper/data".into(),
                fstype: Some("ext4".into()),
                options: None,
                label: None,
                uuid: None,
                df: Some(DfUsage {
                    size: "100G".into(),
                    used: "95G".into(),
                    avail: "5G".into(),
                    percent: percent.into(),
                    estimated: false,
                }),
                capacity_key: Some(key.into()),
                fsroot: None,
                stack: Vec::new(),
                stack_nodes: Vec::new(),
            }
        }
        let mut device = device_with(None, None);
        device.mounts = vec![
            mount("/home", "fs:8:2", "95%"),
            // Same filesystem instance as /home: no second finding.
            mount("/var/log", "fs:8:2", "95%"),
            mount("/data", "fs:8:3", "40%"),
            mount("/srv", "fs:8:4", "99%"),
            // No df data: skipped, never a finding.
            MountPoint {
                df: None,
                ..mount("/opt", "fs:8:5", "100%")
            },
        ];
        let warnings = compute_warnings(&device);
        let fs_warnings: Vec<&Warning> = warnings
            .iter()
            .filter(|w| w.code.starts_with("filesystem-"))
            .collect();
        assert_eq!(fs_warnings.len(), 2, "{warnings:?}");
        assert_eq!(fs_warnings[0].code, "filesystem-nearly-full");
        assert_eq!(fs_warnings[0].severity, Severity::Warn);
        assert!(
            fs_warnings[0].message.contains("/home"),
            "{:?}",
            fs_warnings[0]
        );
        assert_eq!(fs_warnings[1].code, "filesystem-full");
        assert_eq!(fs_warnings[1].severity, Severity::Error);
    }

    #[test]
    fn filesystem_full_btrfs_estimate_is_info() {
        fn mount(target: &str, fstype: &str, percent: &str, estimated: bool) -> MountPoint {
            MountPoint {
                target: target.into(),
                source: "/dev/mapper/data".into(),
                fstype: Some(fstype.into()),
                options: None,
                label: None,
                uuid: None,
                df: Some(DfUsage {
                    size: "16T".into(),
                    used: "15T".into(),
                    avail: "1.2T".into(),
                    percent: percent.into(),
                    estimated,
                }),
                capacity_key: Some("fs:0:33".into()),
                fsroot: None,
                stack: Vec::new(),
                stack_nodes: Vec::new(),
            }
        }

        let mut device = device_with(None, None);
        device.mounts = vec![mount("/data", "btrfs", "92%", true)];
        let warnings = compute_warnings(&device);
        let fs: Vec<&Warning> = warnings
            .iter()
            .filter(|w| w.code.starts_with("filesystem-"))
            .collect();
        assert_eq!(fs.len(), 1, "{warnings:?}");
        assert_eq!(fs[0].code, "filesystem-full-estimate");
        assert_eq!(fs[0].severity, Severity::Info);
        assert!(fs[0].message.contains("estimate"), "{:?}", fs[0].message);
        assert!(
            fs[0].message.contains("install btrfs-progs"),
            "{:?}",
            fs[0].message
        );
    }

    #[test]
    fn filesystem_full_btrfs_accurate_keeps_thresholds() {
        fn mount(percent: &str, estimated: bool) -> MountPoint {
            MountPoint {
                target: "/data".into(),
                source: "/dev/mapper/data".into(),
                fstype: Some("btrfs".into()),
                options: None,
                label: None,
                uuid: None,
                df: Some(DfUsage {
                    size: "16T".into(),
                    used: "15T".into(),
                    avail: "1.2T".into(),
                    percent: percent.into(),
                    estimated,
                }),
                capacity_key: Some("fs:0:33".into()),
                fsroot: None,
                stack: Vec::new(),
                stack_nodes: Vec::new(),
            }
        }

        let mut device = device_with(None, None);
        device.mounts = vec![mount("92%", false)];
        let warnings = compute_warnings(&device);
        let fs: Vec<&Warning> = warnings
            .iter()
            .filter(|w| w.code.starts_with("filesystem-"))
            .collect();
        assert_eq!(fs.len(), 1, "{warnings:?}");
        assert_eq!(fs[0].code, "filesystem-nearly-full");
        assert_eq!(fs[0].severity, Severity::Warn);

        device.mounts = vec![mount("98%", false)];
        let warnings = compute_warnings(&device);
        let fs: Vec<&Warning> = warnings
            .iter()
            .filter(|w| w.code.starts_with("filesystem-"))
            .collect();
        assert_eq!(fs.len(), 1, "{warnings:?}");
        assert_eq!(fs[0].code, "filesystem-full");
        assert_eq!(fs[0].severity, Severity::Error);
    }

    #[test]
    fn filesystem_full_non_btrfs_warns_as_before() {
        let mut device = device_with(None, None);
        device.mounts = vec![MountPoint {
            target: "/data".into(),
            source: "/dev/sda1".into(),
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df: Some(DfUsage {
                size: "100G".into(),
                used: "92G".into(),
                avail: "8G".into(),
                percent: "92%".into(),
                estimated: false,
            }),
            capacity_key: Some("fs:8:1".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        }];
        let warnings = compute_warnings(&device);
        let fs: Vec<&Warning> = warnings
            .iter()
            .filter(|w| w.code.starts_with("filesystem-"))
            .collect();
        assert_eq!(fs.len(), 1, "{warnings:?}");
        assert_eq!(fs[0].code, "filesystem-nearly-full");
        assert_eq!(fs[0].severity, Severity::Warn);
    }

    #[test]
    fn df_usage_serializes_estimated_only_when_true() {
        let usage = DfUsage {
            size: "16T".into(),
            used: "15T".into(),
            avail: "1.2T".into(),
            percent: "92%".into(),
            estimated: false,
        };
        let json = serde_json::to_value(&usage).unwrap();
        assert!(json.get("estimated").is_none(), "{json}");

        let usage = DfUsage {
            estimated: true,
            ..usage
        };
        let json = serde_json::to_value(&usage).unwrap();
        assert_eq!(json["estimated"], serde_json::json!(true), "{json}");
    }

    #[test]
    fn session_source_serializes_as_kind_only() {
        let value = serde_json::to_value(DeviceSource::Session).unwrap();
        assert_eq!(value, serde_json::json!({"kind": "session"}));
        assert_eq!(DeviceSource::Session.ctab_label(), "TMP");
        assert_eq!(DeviceSource::Crypttab("x".into()).ctab_label(), "YES");
        assert_eq!(DeviceSource::Standalone.ctab_label(), "NO");
    }

    #[test]
    fn lvm_report_serializes_additively_and_roundtrips() {
        let mut report = InspectReport {
            device: device_with(None, None),
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        };
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("\"vgs\""), "{text}");
        report.lvm = Some(LvmReport {
            vgs: vec![VgInfo {
                name: "vg0".into(),
                size: "100g".into(),
                free: "20g".into(),
                lv_count: 2,
            }],
            lvs: vec![LvInfo {
                path: "/dev/vg0/root".into(),
                vg: "vg0".into(),
                name: "root".into(),
                size: "50g".into(),
                pool: None,
                attr: "-wi-ao----".into(),
            }],
            pools: vec![ThinPoolInfo {
                vg: "vg0".into(),
                name: "pool".into(),
                size: "900g".into(),
                data_percent: Some(92),
                metadata_percent: None,
            }],
        });
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.contains("\"vgs\""), "{text}");
        let parsed: InspectReport = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, report);
    }

    #[test]
    fn display_name_never_uses_labels() {
        assert_eq!(
            device_with(Some("fs-label"), Some("header-label")).display_name(),
            "data"
        );
        let mut locked = device_with(Some("fs-label"), Some("header-label"));
        locked.name = "-".into();
        assert_eq!(locked.display_name(), "-");
    }

    #[test]
    fn crypttab_header_path_requires_an_absolute_control_free_value() {
        let mut entry = CrypttabEntry {
            name: "data".into(),
            device: "/dev/sda1".into(),
            keyfile: "-".into(),
            options: vec!["luks".into()],
        };
        assert_eq!(entry.header_option(), None);
        assert_eq!(entry.header_path(), None);

        entry.options.push("header=/mnt/usb/hdr.img".into());
        assert_eq!(entry.header_option(), Some("/mnt/usb/hdr.img"));
        assert_eq!(entry.header_path(), Some("/mnt/usb/hdr.img"));

        entry.options = vec!["header=hdr.img".into()];
        assert_eq!(entry.header_option(), Some("hdr.img"));
        assert_eq!(entry.header_path(), None, "relative paths are rejected");

        entry.options = vec!["header=/mnt/usb/hdr\n.img".into()];
        assert_eq!(entry.header_path(), None, "control characters are rejected");

        entry.options = vec!["header=".into()];
        assert_eq!(entry.header_path(), None, "empty values are rejected");
    }

    #[test]
    fn open_state_short_labels() {
        assert_eq!(OpenState::Opened.short_label(), "open");
        assert_eq!(OpenState::Closed.short_label(), "closed");
        assert_eq!(OpenState::Offline.short_label(), "offline");
    }

    #[test]
    fn stack_types_serde_compatibility() {
        let mount: MountPoint = serde_json::from_str(
            r#"{
                "target": "/data",
                "source": "/dev/mapper/c",
                "stack": ["sda2", "cryptroot"]
            }"#,
        )
        .unwrap();
        assert!(mount.stack_nodes.is_empty());
        assert_eq!(mount.stack, ["sda2", "cryptroot"]);

        let node: StackNode = serde_json::from_str(r#"{"name":"foo"}"#).unwrap();
        assert_eq!(node.kind, StackKind::Other);
        assert_eq!(node.name, "foo");
        assert_eq!(node.size, None);

        for (kind, name) in [
            (StackKind::Disk, "disk"),
            (StackKind::Partition, "partition"),
            (StackKind::Loop, "loop"),
            (StackKind::Md, "md"),
            (StackKind::Lvm, "lvm"),
            (StackKind::Crypt, "crypt"),
            (StackKind::Mpath, "mpath"),
            (StackKind::File, "file"),
            (StackKind::Filesystem, "filesystem"),
            (StackKind::Subvolume, "subvolume"),
            (StackKind::Other, "other"),
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let parsed: StackKind = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, kind);
        }
    }
}
