//! Shared glyph vocabulary for the TUI (Volumes table and Inspect).

use crate::model::{Device, LvmInfo, OpenState, Severity, StackKind, WarningIndicator};
use crate::render::colored;
use ratatui::style::{Color, Style};

use crate::app::App;

// State
pub const OPEN: &str = "●";
pub const CLOSED: &str = "○";
pub const OFFLINE: &str = "✕";
// Warning
pub const OK: &str = "✔";
pub const WARN: &str = "⚠";
pub const ERROR: &str = "✖";
pub const NOT_ASSESSED: &str = "·";
// Volume type
pub const LUKS: &str = "⚿";
pub const FILE: &str = "▭";
pub const LOOP: &str = "◎";
pub const LVM: &str = "⬡";
// Refresh (reserved)
pub const REFRESH: &str = "⟳";

pub fn state_glyph(state: OpenState) -> &'static str {
    match state {
        OpenState::Opened => OPEN,
        OpenState::Closed => CLOSED,
        OpenState::Offline => OFFLINE,
    }
}

/// Warning glyph; `findings` is the count at or above the indicated severity.
/// Count is appended only when `n > 1 && n <= 9`.
pub fn warning_glyph(indicator: WarningIndicator, findings: usize) -> String {
    match indicator {
        WarningIndicator::NotAssessed => NOT_ASSESSED.to_string(),
        WarningIndicator::Assessed(Severity::Ok) | WarningIndicator::Assessed(Severity::Info) => {
            OK.to_string()
        }
        WarningIndicator::Assessed(Severity::Warn) => glyph_with_count(WARN, findings),
        WarningIndicator::Assessed(Severity::Error) => glyph_with_count(ERROR, findings),
    }
}

fn glyph_with_count(glyph: &str, n: usize) -> String {
    if n > 1 && n <= 9 {
        format!("{glyph}{n}")
    } else {
        glyph.to_string()
    }
}

/// Merged `St` cell: state glyph plus `⚠`/`✖` only for Warn/Error.
/// The count is appended when the cell is at least 3 cells wide and the
/// count is a single digit.
pub fn merged_glyph(
    state: OpenState,
    indicator: WarningIndicator,
    findings: usize,
    width: usize,
) -> String {
    let mut out = state_glyph(state).to_string();
    let glyph = match indicator {
        WarningIndicator::Assessed(Severity::Warn) => WARN,
        WarningIndicator::Assessed(Severity::Error) => ERROR,
        _ => return out,
    };
    out.push_str(glyph);
    if width >= 3 && findings > 1 && findings <= 9 {
        out.push(char::from_digit(findings as u32, 10).unwrap());
    }
    out
}

/// Most specific physical identity glyph for the row.
///
/// Rationale: answers "what is this row, physically" so a LUKS volume inside a
/// file reads as `▭`, on a loop as `◎`, on an LV as `⬡`, and a plain encrypted
/// partition as `⚿`.
pub fn volume_glyph(device: &Device) -> Option<&'static str> {
    let has_file = device.stack.iter().any(|s| s.kind == StackKind::File)
        || device.container.as_deref().is_some_and(is_non_dev_path)
        || device.device_path.as_deref().is_some_and(is_non_dev_path);
    if has_file {
        return Some(FILE);
    }
    let has_loop = device.stack.iter().any(|s| s.kind == StackKind::Loop)
        || device
            .device_path
            .as_deref()
            .is_some_and(|p| p.starts_with("/dev/loop"));
    if has_loop {
        return Some(LOOP);
    }
    let has_lvm = device.stack.iter().any(|s| s.kind == StackKind::Lvm)
        || !matches!(device.lvm, LvmInfo::None);
    if has_lvm {
        return Some(LVM);
    }
    if device.volume_format().is_luks() {
        return Some(LUKS);
    }
    None
}

fn is_non_dev_path(path: &str) -> bool {
    !path.is_empty() && !path.starts_with("/dev")
}

pub fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Ok => Color::Green,
        Severity::Info => Color::DarkGray,
        Severity::Warn => Color::Yellow,
        Severity::Error => Color::Red,
    }
}

pub fn severity_style(app: &App, severity: Severity) -> Style {
    colored(app, severity_color(severity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DeviceSource, HeaderProbe, LsblkInfo, LuksHeader, VolumeFormat};
    use unicode_width::UnicodeWidthStr;

    fn base_device() -> Device {
        Device {
            key: "k".into(),
            name: "d".into(),
            display: None,
            source: DeviceSource::Standalone,
            container: None,
            device_path: None,
            crypttab: None,
            mapper: None,
            open: OpenState::Closed,
            header: HeaderProbe::Na,
            format: VolumeFormat::Unknown,
            uid: None,
            backing: Some(LsblkInfo {
                model: None,
                size: None,
                logical_sector: None,
                physical_sector: None,
                read_only: false,
                partname: None,
                partlabel: None,
                pkname: None,
                serial: None,
                wwn: None,
            }),
            fs: None,
            mounts: Vec::new(),
            stack: Vec::new(),
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn every_glyph_is_one_display_cell() {
        for g in [
            OPEN,
            CLOSED,
            OFFLINE,
            OK,
            WARN,
            ERROR,
            NOT_ASSESSED,
            LUKS,
            FILE,
            LOOP,
            LVM,
            REFRESH,
        ] {
            assert_eq!(UnicodeWidthStr::width(g), 1, "glyph {g}");
        }
    }

    #[test]
    fn state_and_warning_glyphs_cover_every_enum_value() {
        assert_eq!(state_glyph(OpenState::Opened), "●");
        assert_eq!(state_glyph(OpenState::Closed), "○");
        assert_eq!(state_glyph(OpenState::Offline), "✕");

        assert_eq!(warning_glyph(WarningIndicator::NotAssessed, 0), "·");
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Ok), 0),
            "✔"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Info), 1),
            "✔"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Warn), 1),
            "⚠"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Error), 1),
            "✖"
        );
    }

    #[test]
    fn warning_counts_are_capped_to_one_digit() {
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Warn), 2),
            "⚠2"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Warn), 9),
            "⚠9"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Warn), 10),
            "⚠"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Error), 2),
            "✖2"
        );
        assert_eq!(
            warning_glyph(WarningIndicator::Assessed(Severity::Error), 0),
            "✖"
        );
    }

    #[test]
    fn volume_glyph_prefers_file_then_loop_then_lvm_then_luks() {
        let mut file = base_device();
        file.container = Some("/home/me/backup.img".into());
        file.format = VolumeFormat::Luks2;
        assert_eq!(volume_glyph(&file), Some("▭"));

        let mut loopdev = base_device();
        loopdev.device_path = Some("/dev/loop0".into());
        loopdev.format = VolumeFormat::Luks2;
        assert_eq!(volume_glyph(&loopdev), Some("◎"));

        let mut lvm = base_device();
        lvm.lvm = LvmInfo::LvmOnLuks {
            lv_path: "/dev/vg/home".into(),
            vg: Some("vg".into()),
            lv: Some("home".into()),
        };
        lvm.format = VolumeFormat::Luks2;
        assert_eq!(volume_glyph(&lvm), Some("⬡"));

        let mut luks = base_device();
        luks.format = VolumeFormat::Luks2;
        luks.header = HeaderProbe::Valid(LuksHeader {
            version: 2,
            uuid: "1111-2222".into(),
            label: None,
            subsystem: None,
            cipher: None,
            key_size: None,
            pbkdf: None,
            keyslots: Vec::new(),
            tokens: Vec::new(),
            requirements: Vec::new(),
        });
        assert_eq!(volume_glyph(&luks), Some("⚿"));

        let plain = base_device();
        assert_eq!(volume_glyph(&plain), None);
    }

    #[test]
    fn severity_color_maps_every_severity() {
        assert_eq!(severity_color(Severity::Ok), Color::Green);
        assert_eq!(severity_color(Severity::Info), Color::DarkGray);
        assert_eq!(severity_color(Severity::Warn), Color::Yellow);
        assert_eq!(severity_color(Severity::Error), Color::Red);
    }

    #[test]
    fn merged_glyph_appends_only_warn_or_error() {
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Ok),
                0,
                3
            ),
            "●"
        );
        assert_eq!(
            merged_glyph(OpenState::Opened, WarningIndicator::NotAssessed, 0, 3),
            "●"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Warn),
                1,
                3
            ),
            "●⚠"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Error),
                1,
                3
            ),
            "●✖"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Closed,
                WarningIndicator::Assessed(Severity::Warn),
                1,
                3
            ),
            "○⚠"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Offline,
                WarningIndicator::Assessed(Severity::Error),
                1,
                3
            ),
            "✕✖"
        );
        // Count is appended only when width >= 3 and count is a single digit > 1.
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Warn),
                2,
                2
            ),
            "●⚠"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Warn),
                2,
                3
            ),
            "●⚠2"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Error),
                12,
                3
            ),
            "●✖"
        );
        assert_eq!(
            merged_glyph(
                OpenState::Opened,
                WarningIndicator::Assessed(Severity::Warn),
                1,
                3
            ),
            "●⚠"
        );
    }
}
