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

/// Finding severity for a device warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok,
    Warn,
    Error,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Warn => "WARN",
            Severity::Error => "ERROR",
        }
    }

    /// Semantic sort rank; `ERROR > WARN > OK`.
    pub fn rank(self) -> u8 {
        match self {
            Severity::Ok => 0,
            Severity::Warn => 1,
            Severity::Error => 2,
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
            WarningIndicator::Assessed(severity) => severity.label(),
        }
    }

    /// Sort rank; an unassessed device sorts with `OK` rather than claiming a
    /// warning or a clean bill of health.
    pub fn rank(self) -> u8 {
        match self {
            WarningIndicator::NotAssessed => Severity::Ok.rank(),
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

/// One row of the merged device list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Stable row key: mapper name or partition path.
    pub key: String,
    /// Mapping name, or `-` for a closed standalone device.
    pub name: String,
    pub source: DeviceSource,
    /// Encrypted-volume container device (header lives here), when known.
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
    /// UUID column: volume UUID, or the crypttab UUID= specifier when offline.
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
}

impl Device {
    pub fn in_crypttab(&self) -> bool {
        matches!(self.source, DeviceSource::Crypttab(_))
    }

    pub fn header_label(&self) -> &'static str {
        self.header.label()
    }

    pub fn warning_severity(&self) -> Severity {
        if self
            .warnings
            .iter()
            .any(|warning| warning.severity == Severity::Error)
        {
            Severity::Error
        } else if self
            .warnings
            .iter()
            .any(|warning| warning.severity == Severity::Warn)
        {
            Severity::Warn
        } else {
            Severity::Ok
        }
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
    let mut warnings = Vec::new();
    let in_crypttab = device.in_crypttab();

    if in_crypttab && matches!(device.header, HeaderProbe::Invalid) {
        warnings.push(Warning {
            code: "invalid-header".into(),
            severity: Severity::Error,
            message: "crypttab-managed device is present but not a valid LUKS volume".into(),
        });
    }

    if in_crypttab && keyfile_missing == Some(true) {
        let keyfile = device
            .crypttab
            .as_ref()
            .map(|entry| entry.keyfile.as_str())
            .unwrap_or("");
        let message = if keyfile.is_empty() {
            "crypttab keyfile is missing".into()
        } else {
            format!("keyfile not found: {keyfile}")
        };
        warnings.push(Warning {
            code: "missing-keyfile".into(),
            severity: Severity::Error,
            message,
        });
    }

    if let Some(header) = device.header.header() {
        if header.version == 2 {
            if uses_pbkdf2(header) {
                warnings.push(Warning {
                    code: "luks2-pbkdf2".into(),
                    severity: Severity::Warn,
                    message: "LUKS2 uses pbkdf2; prefer argon2id".into(),
                });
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
    }

    warnings
}

/// Minimum explicitly recommended key size for LUKS2 AES-XTS volumes.
pub const MIN_RECOMMENDED_KEY_BITS: u32 = 256;

fn uses_pbkdf2(header: &LuksHeader) -> bool {
    let header_pbkdf = header.pbkdf.as_deref().unwrap_or("").to_ascii_lowercase();
    if header_pbkdf == "pbkdf2" || header_pbkdf.starts_with("pbkdf2 ") {
        return true;
    }
    header.enabled_slots().iter().any(|slot| {
        slot.pbkdf
            .as_deref()
            .is_some_and(|pbkdf| pbkdf.eq_ignore_ascii_case("pbkdf2"))
    })
}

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
