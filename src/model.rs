//! Typed model shared by the CLI (`--json`), the gather layer and the TUI.

use serde::{Deserialize, Serialize};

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
        !self.keyfile.is_empty() && self.keyfile != "-" && self.keyfile != "none"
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

/// Parsed LUKS header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksHeader {
    pub version: u8,
    pub uuid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pbkdf: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keyslots: Vec<KeySlot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<String>,
}

impl LuksHeader {
    pub fn enabled_slots(&self) -> Vec<&KeySlot> {
        self.keyslots.iter().filter(|s| s.enabled).collect()
    }
}

/// Result of probing a LUKS header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "header", rename_all = "snake_case")]
pub enum HeaderProbe {
    Valid(LuksHeader),
    Invalid,
    Na,
}

impl HeaderProbe {
    pub fn label(&self) -> &'static str {
        match self {
            HeaderProbe::Valid(_) => "VALID",
            HeaderProbe::Invalid => "INVALID",
            HeaderProbe::Na => "N/A",
        }
    }

    pub fn header(&self) -> Option<&LuksHeader> {
        match self {
            HeaderProbe::Valid(h) => Some(h),
            _ => None,
        }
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
    pub df: Option<DfUsage>,
}

/// LUKS/LVM stacking context (display only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LvmInfo {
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

impl Default for LvmInfo {
    fn default() -> Self {
        LvmInfo::None
    }
}

/// One row of the merged device list (the `luksList` model).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Stable row key: mapper name or partition path.
    pub key: String,
    /// Mapping name, or `-` for a closed standalone device.
    pub name: String,
    pub source: DeviceSource,
    /// LUKS container device (header lives here), when known.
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
    /// UID column: LUKS UUID, or the crypttab UUID= specifier when offline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backing: Option<LsblkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs: Option<FsInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountPoint>,
    #[serde(default)]
    pub lvm: LvmInfo,
}

impl Device {
    pub fn in_crypttab(&self) -> bool {
        matches!(self.source, DeviceSource::Crypttab(_))
    }

    pub fn header_label(&self) -> &'static str {
        self.header.label()
    }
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
}
