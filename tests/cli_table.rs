//! Fixed-width shared CLI table rendering.

use volcrypt::cli::render_device_table;
use volcrypt::model::{Device, DeviceSource, OpenState, Severity, Warning};
use volcrypt::render::table::responsive_layout;

fn device(name: &str, device_path: &str, uuid: &str) -> Device {
    Device {
        key: name.into(),
        name: name.into(),
        source: DeviceSource::Crypttab(name.into()),
        container: Some(device_path.into()),
        device_path: Some(device_path.into()),
        crypttab: None,
        mapper: None,
        open: OpenState::Closed,
        header: volcrypt::model::HeaderProbe::Na,
        uid: Some(uuid.into()),
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

#[test]
fn long_device_and_full_uuid_do_not_shift_columns_and_rule_matches() {
    let mut row = device(
        "data",
        &format!("/dev/{}", "x".repeat(60)),
        "3f2a9c1d-1234-5678-9abc-def012345678",
    );
    row.open = OpenState::Opened;
    row.backing = Some(volcrypt::model::LsblkInfo {
        size: Some("499.8G".into()),
        ..Default::default()
    });
    row.warnings.push(Warning {
        code: "x".into(),
        severity: Severity::Warn,
        message: "not printed in list".into(),
    });

    let rendered = render_device_table(&[row], false, 100);
    let lines: Vec<&str> = rendered.lines().collect();
    let header_index = lines
        .iter()
        .position(|line| line.contains("Name") && line.contains("UUID"))
        .unwrap();
    let header = lines[header_index];
    let header_width = header.chars().count();
    let rule = lines[header_index + 1];
    assert_eq!(rule.chars().count(), header_width, "{rendered}");
    assert_eq!(rule, "=".repeat(header_width));
    for line in &lines[header_index..] {
        assert_eq!(
            line.chars().count(),
            header_width,
            "shifted row:\n{rendered}"
        );
    }
    assert!(rendered.contains('…'), "{rendered}");
    assert!(rendered.contains("3f2a9c1d…"), "{rendered}");
    assert!(!rendered.contains("3f2a9c1d-1234"), "{rendered}");
    assert!(!rendered.contains(&"x".repeat(60)), "{rendered}");
    assert!(!rendered.contains("not printed in list"), "{rendered}");
    assert!(rendered.contains("WARN"), "{rendered}");
    assert!(rendered.contains("499.8G"), "{rendered}");
    assert!(!rendered.contains('\u{1b}'), "ANSI with color off");
}

#[test]
fn unassessable_device_shows_na_instead_of_ok() {
    let row = device("data", "/dev/sda1", "uuid");
    let rendered = render_device_table(&[row], false, 100);
    assert!(rendered.contains("N/A"), "{rendered}");
    assert!(!rendered.contains("OK"), "{rendered}");
}

#[test]
fn column_order_and_default_mapping_order_match_tui() {
    let mut zeta = device("zeta", "/dev/sdz1", "z");
    zeta.key = "zeta".into();
    let mut alpha = device("alpha", "/dev/sda1", "a");
    alpha.key = "alpha".into();
    let rendered = render_device_table(&[zeta, alpha], false, 100);
    let lines: Vec<&str> = rendered.lines().collect();
    let header_index = lines.iter().position(|line| line.contains("Ctab")).unwrap();
    let header = lines[header_index];
    let columns = ["Name", "Ctab", "State", "Warn", "Size", "Device", "UUID"];
    let mut previous = 0;
    for column in columns {
        let position = header.find(column).unwrap();
        assert!(position >= previous, "{header}");
        previous = position;
    }
    let first_data = lines[header_index + 2];
    let second_data = lines[header_index + 3];
    assert!(first_data.starts_with("alpha"), "{rendered}");
    assert!(second_data.starts_with("zeta"), "{rendered}");
}

#[test]
fn uuid_shrinks_then_hides_at_narrow_widths_without_bare_prefixes() {
    let row = device("data", "/dev/sda1", "3f2a9c1d-1234-5678-9abc-def012345678");
    let full = render_device_table(std::slice::from_ref(&row), false, 80);
    assert!(full.contains("3f2a9c1d…"), "{full}");
    let narrowed = render_device_table(std::slice::from_ref(&row), false, 74);
    assert!(narrowed.contains("3f2a9c1…"), "{narrowed}");
    let hidden = render_device_table(std::slice::from_ref(&row), false, 69);
    assert!(!hidden.contains("UUID"), "{hidden}");
    assert!(!hidden.contains("3f2a9c1"), "{hidden}");

    // No emitted prefix is ever truncated without its visual cue.
    for rendered in [full, narrowed, hidden] {
        if rendered.contains("3f2a9c1") {
            assert!(
                rendered.contains("3f2a9c1…") || rendered.contains("3f2a9c1d…"),
                "bare truncated UUID:\n{rendered}"
            );
        }
    }
}

#[test]
fn responsive_layout_matches_uuid_cells_and_extra_width_goes_to_device() {
    let full = responsive_layout(75);
    assert_eq!(full.uuid_width, Some(9));
    let narrowed = responsive_layout(74);
    assert_eq!(narrowed.uuid_width, Some(8));
    assert_eq!(narrowed.widths, full.widths);
    let hidden = responsive_layout(69);
    assert!(hidden.uuid_width.is_none());
    assert!(responsive_layout(120).widths[5] > full.widths[5]);
}
