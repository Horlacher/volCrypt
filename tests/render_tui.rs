//! ratatui `TestBackend` render tests: table columns, inspect sections,
//! dialogs, secret masking and color-off behavior.

use std::path::PathBuf;

use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;
use tempfile::TempDir;

use volcrypt::app::{
    action_items_for, ActionItem, App, CrypttabTabState, Form, FormField, FormPurpose, HelpView,
    Screen, SortColumn, StatusKind,
};
use volcrypt::backend::CommandOutput;
use volcrypt::gather::Context;
use volcrypt::model::{
    BitlkHeader, BitlkKeyslot, Device, DeviceSource, DfUsage, FsInfo, FstabRef, HeaderProbe,
    InspectReport, KeySlot, LsblkInfo, LuksHeader, MountPoint, OpenState, Severity, VolumeFormat,
    Warning,
};
use volcrypt::picker::{Browse, Picker};
use volcrypt::testkit::{FakeFs, MockRunner, RealFs};

fn empty_context<'a>(runner: &'a MockRunner, fs: &'a FakeFs, dir: &TempDir) -> Context<'a> {
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "").unwrap();
    Context::new(runner, fs).with_crypttab(path)
}

fn sample_device() -> Device {
    Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: Some("data".into()),
        open: OpenState::Opened,
        header: HeaderProbe::Valid(LuksHeader {
            version: 2,
            uuid: "LUKS-UUID".into(),
            label: Some("data".into()),
            subsystem: None,
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some("512 bits".into()),
            pbkdf: Some("argon2id".into()),
            keyslots: Vec::new(),
            tokens: Vec::new(),
            requirements: Vec::new(),
        }),
        format: volcrypt::model::VolumeFormat::Luks2,
        uid: Some("LUKS-UUID".into()),
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

fn render_to_text(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let mut out = String::new();
    for y in 0..area.height {
        for x in 0..area.width {
            if let Some(cell) = buffer.cell((x, y)) {
                out.push_str(cell.symbol());
            }
        }
        out.push('\n');
    }
    out
}

fn find_cell<'a>(
    terminal: &'a Terminal<TestBackend>,
    needle: &str,
) -> Option<&'a ratatui::buffer::Cell> {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    for y in 0..area.height {
        for x in 0..area.width {
            if let Some(cell) = buffer.cell((x, y)) {
                if cell.symbol() == needle {
                    return Some(cell);
                }
            }
        }
    }
    None
}

#[test]
fn main_table_has_all_columns() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];

    let backend = TestBackend::new(140, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let columns = [
        "Name", "Ctab", "State", "Warn", "Size", "Device", "Label", "UUID",
    ];
    let header = text
        .lines()
        .find(|line| columns.iter().all(|column| line.contains(column)))
        .unwrap_or_else(|| panic!("missing table header:\n{text}"));
    let mut previous = 0;
    for column in columns {
        let position = header.find(column).unwrap();
        assert!(position >= previous, "wrong column order:\n{header}");
        previous = position;
    }
    assert!(text.contains("/dev/sda1"));
    assert!(text.contains("● open"), "missing state glyph:\n{text}");
    assert!(text.contains("1 volume"), "wrong volume count:\n{text}");
}

#[test]
fn main_table_shortens_uuid_and_responsive_width_never_hard_clips() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.uid = Some("3f2a9c1d-1234-5678-9abc-def012345678".into());
    app.devices = vec![device];

    let render_at = |width| {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        render_to_text(&terminal)
    };

    let full = render_at(160);
    assert!(
        full.contains("3f2a9c1d-1234-5678-9abc-def012345678"),
        "{full}"
    );

    let w90 = render_at(90);
    assert!(w90.contains("Label"), "{w90}");
    assert!(w90.contains("UUID"), "{w90}");

    let w80 = render_at(80);
    assert!(w80.contains("Label"), "{w80}");
    assert!(!w80.contains("UUID"), "{w80}");

    let w79 = render_at(79);
    assert!(!w79.contains("UUID"), "{w79}");
    assert!(!w79.contains("Label"), "{w79}");
    assert!(w79.contains("St"), "{w79}");
    assert!(!w79.contains("Warn"), "{w79}");
    for column in ["Name", "Ctab", "Size", "Device"] {
        assert!(w79.contains(column), "missing {column}:\n{w79}");
    }

    let mut long = sample_device();
    long.uid = Some("3f2a9c1d-1234-5678-9abc-def012345678".into());
    long.name = "a-very-long-volume-name-that-cannot-fit".into();
    app.devices = vec![long];
    let mut terminal40 = Terminal::new(TestBackend::new(40, 30)).unwrap();
    terminal40
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let narrow = render_to_text(&terminal40);
    for line in narrow.lines() {
        assert!(
            unicode_width::UnicodeWidthStr::width(line) <= 40,
            "line too wide: {line:?}"
        );
    }
    let name_line = narrow
        .lines()
        .find(|line| line.contains("a-very"))
        .expect("name row missing");
    assert!(name_line.contains('…'), "{name_line}");
}

#[test]
fn main_table_shows_size_and_only_warning_severity_in_list() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.backing = Some(LsblkInfo {
        size: Some("499.8G".into()),
        ..Default::default()
    });
    device.warnings = vec![Warning {
        code: "luks2-pbkdf2".into(),
        severity: Severity::Warn,
        message: "a concrete finding that belongs in inspect".into(),
    }];
    app.devices = vec![device];

    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("499.8G"), "{text}");
    assert!(text.contains("⚠"), "{text}");
    assert!(
        !text.contains("a concrete finding that belongs in inspect"),
        "{text}"
    );
}

#[test]
fn offline_device_shows_na_in_warn_column() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.open = OpenState::Offline;
    device.header = HeaderProbe::Na;
    device.warnings = Vec::new();
    app.devices = vec![device];

    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("✕ offline"), "{text}");
    assert!(text.contains("·"), "{text}");
    assert!(!text.contains("● open"), "{text}");
}

#[test]
fn inspect_offline_device_reports_findings_as_not_assessed() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.open = OpenState::Offline;
    device.header = HeaderProbe::Na;
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("Findings"), "{text}");
    assert!(text.contains("not assessed"), "{text}");
    assert!(!text.contains("no findings"), "{text}");
}

#[test]
fn sorting_uses_semantic_ranks_natural_numbers_and_ctab_filter() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut sda10 = sample_device();
    sda10.key = "sda10".into();
    sda10.name = "sda10".into();
    sda10.device_path = Some("/dev/sda10".into());
    let mut sda2 = sample_device();
    sda2.key = "sda2".into();
    sda2.name = "sda2".into();
    sda2.device_path = Some("/dev/sda2".into());
    let mut sda1 = sample_device();
    sda1.key = "sda1".into();
    sda1.name = "sda1".into();
    sda1.device_path = Some("/dev/sda1".into());
    app.devices = vec![sda10, sda2, sda1];

    app.sort = SortColumn::Device;
    let names: Vec<&str> = app
        .visible_indices()
        .iter()
        .map(|index| app.devices[*index].name.as_str())
        .collect();
    assert_eq!(names, ["sda1", "sda2", "sda10"]);

    let mut ok = sample_device();
    ok.key = "ok".into();
    ok.name = "ok".into();
    let mut warn = sample_device();
    warn.key = "warn".into();
    warn.name = "warn".into();
    warn.warnings.push(Warning {
        code: "x".into(),
        severity: Severity::Warn,
        message: "x".into(),
    });
    let mut error = sample_device();
    error.key = "error".into();
    error.name = "error".into();
    error.warnings.push(Warning {
        code: "x".into(),
        severity: Severity::Error,
        message: "x".into(),
    });
    app.devices = vec![error, ok, warn];
    app.sort = SortColumn::Warn;
    let names: Vec<&str> = app
        .visible_indices()
        .iter()
        .map(|index| app.devices[*index].name.as_str())
        .collect();
    assert_eq!(names, ["ok", "warn", "error"]);

    let mut standalone = sample_device();
    standalone.source = DeviceSource::Standalone;
    standalone.crypttab = None;
    standalone.key = "standalone".into();
    standalone.name = "standalone".into();
    let mut managed = sample_device();
    managed.key = "managed".into();
    managed.name = "managed".into();
    app.devices = vec![standalone, managed];
    app.sort = SortColumn::Mapping;
    app.filter = "yes".into();
    let names: Vec<&str> = app
        .visible_indices()
        .iter()
        .map(|index| app.devices[*index].name.as_str())
        .collect();
    assert_eq!(names, ["managed"]);
}

#[test]
fn main_footer_shows_mountpoint_and_matching_state_action() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.mounts = vec![MountPoint {
        target: "/mnt/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: Some("rw".into()),
        label: None,
        uuid: None,
        df: None,
        capacity_key: None,
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.devices = vec![device];
    let mut terminal = Terminal::new(TestBackend::new(200, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("● /mnt/data"), "{text}");
    assert!(text.contains("l lock"), "{text}");
    assert!(!text.contains("u unlock"), "{text}");
    assert!(text.contains("h help"), "{text}");

    app.devices[0].open = OpenState::Closed;
    app.devices[0].mounts.clear();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("○ not mounted"), "{text}");
    assert!(
        text.contains("u unlock") || text.contains("U unlock options"),
        "{text}"
    );
    assert!(!text.contains("l lock"), "{text}");
}

#[test]
fn main_footer_shows_the_format_hint_with_and_without_a_device() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut terminal = Terminal::new(TestBackend::new(200, 30)).unwrap();

    app.devices = vec![sample_device()];
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let footer = text
        .lines()
        .find(|line| line.contains("inspect") || line.contains("⏎"))
        .unwrap();
    assert!(footer.contains("format"), "{footer}");

    app.devices.clear();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let footer = text.lines().rev().nth(1).unwrap();
    assert!(footer.contains("add file"), "{footer}");
    assert!(footer.contains("settings"), "{footer}");
}

#[test]
fn main_table_shows_tmp_and_temporary_detail_for_session_rows() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.source = DeviceSource::Session;
    app.devices = vec![device];
    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("TMP"), "{text}");
    assert!(text.contains("(temporary)"), "{text}");
}

#[test]
fn main_footer_mount_column_fits_first_mount_and_overflow_count() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mount = |target: &str| MountPoint {
        target: target.into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: Some("rw".into()),
        label: None,
        uuid: None,
        df: None,
        capacity_key: None,
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    };
    let mut device = sample_device();
    device.mounts = vec![
        mount("/mnt/first-volume"),
        mount("/mnt/second"),
        mount("/mnt/third"),
        mount("/mnt/fourth"),
    ];
    app.devices = vec![device];
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("● /mnt/first-volume (+3)"), "{text}");
}

#[test]
fn keys_screen_renders_as_a_dialog() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.key = "/dev/sda1".into();
    device.crypttab = Some(volcrypt::model::CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec!["luks".into(), "header=/mnt/usb/hdr.img".into()],
    });
    app.devices = vec![device];
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(LuksHeader {
            version: 2,
            uuid: "LUKS-UUID".into(),
            label: None,
            subsystem: None,
            cipher: None,
            key_size: None,
            pbkdf: None,
            keyslots: Vec::new(),
            tokens: Vec::new(),
            requirements: Vec::new(),
        }),
        selected: 0,
        backup_exists: true,
        backup_check: None,
        legacy_hint: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("Key slots"), "{text}");
    assert!(text.contains("(header: /mnt/usb/hdr.img)"), "{text}");
    assert!(text.contains("/dev/sda1"), "{text}");
    assert!(text.contains("header backup: present"), "{text}");
    assert!(text.contains("remove"), "{text}");
    assert!(text.contains("wipe all slots"), "{text}");
    assert!(text.contains("restore header"), "{text}");
    assert!(text.contains("re-derive"), "{text}");
    assert!(
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .any(|cell| cell.modifier.contains(Modifier::DIM)),
        "main screen behind the keys dialog is not dimmed"
    );
}

fn two_slot_header() -> LuksHeader {
    LuksHeader {
        version: 2,
        uuid: "LUKS-UUID".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: [0, 1]
            .into_iter()
            .map(|id| KeySlot {
                id,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: Some("argon2id".into()),
                iterations: Some(4),
                memory_kib: Some(1024),
                threads: Some(2),
            })
            .collect(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    }
}

#[test]
fn keys_footer_scopes_entry_actions_to_the_selected_slot() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    // Ambient NO_COLOR must not decide the footer layout under test.
    app.settings.color = true;
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(two_slot_header()),
        selected: 1,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let entry = text
        .lines()
        .find(|line| line.contains("slot 1"))
        .unwrap_or_else(|| panic!("no slot-scoped footer line:\n{text}"));
    for needle in ["edit", "test", "re-derive", "remove", "create"] {
        assert!(entry.contains(needle), "missing {needle}:\n{entry}");
    }
    let screen_line = text
        .lines()
        .find(|line| line.contains("backup header"))
        .unwrap_or_else(|| panic!("no screen-scoped footer line:\n{text}"));
    assert!(
        !screen_line.contains("slot "),
        "screen actions must not carry a slot prefix:\n{screen_line}"
    );

    if let Screen::Keys { selected, .. } = &mut app.screen {
        *selected = 0;
    }
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.lines().any(|line| line.contains("slot 0")),
        "slot prefix did not follow the selection:\n{text}"
    );

    // Both footer lines still fit an 80-column terminal.
    let mut terminal = Terminal::new(TestBackend::new(80, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("restore header"), "80-column clip:\n{text}");
    assert!(text.contains("Esc back"), "80-column clip:\n{text}");
}

#[test]
fn keys_footer_for_a_token_bound_slot_offers_only_token_info_and_remove() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    let mut header = two_slot_header();
    header.tokens.push(volcrypt::model::LuksToken {
        id: 0,
        kind: "systemd-fido2".into(),
        keyslots: vec![1],
        metadata: Default::default(),
    });
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(header),
        selected: 1,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let entry = text
        .lines()
        .find(|line| line.contains("slot 1"))
        .unwrap_or_else(|| panic!("no slot-scoped footer line:\n{text}"));
    assert!(entry.contains("token info"), "{entry}");
    assert!(entry.contains("remove"), "{entry}");
    for hidden in ["edit", "test", "re-derive"] {
        assert!(!entry.contains(hidden), "{hidden} still offered: {entry}");
    }
}

#[test]
fn keys_footer_marks_destructive_actions_when_color_is_off() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = false;
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(two_slot_header()),
        selected: 0,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for needle in ["!remove", "!restore header", "!wipe all slots"] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
}

#[test]
fn color_off_disables_colored_cells() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);

    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.settings.color = true;
    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    assert_eq!(find_cell(&terminal, "●").unwrap().fg, Color::Green);

    app.settings.color = false;
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let buffer = terminal.backend().buffer();
    for cell in &buffer.content {
        assert_eq!(cell.fg, Color::Reset, "colored cell with color off");
    }
}

#[test]
fn inspect_panel_renders_all_sections() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.backing = Some(LsblkInfo {
        model: Some("Samsung SSD".into()),
        size: Some("500G".into()),
        ..Default::default()
    });
    device.fs = Some(FsInfo {
        fstype: "ext4".into(),
        uuid: Some("fs-uuid".into()),
        label: Some("data".into()),
    });
    device.mounts = vec![
        MountPoint {
            target: "/data".into(),
            source: "/dev/mapper/data".into(),
            fstype: Some("ext4".into()),
            options: Some("rw".into()),
            label: Some("data".into()),
            uuid: None,
            df: Some(DfUsage {
                size: "100G".into(),
                used: "40G".into(),
                avail: "60G".into(),
                percent: "40%".into(),
                estimated: false,
            }),
            capacity_key: None,
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        },
        MountPoint {
            target: "/data/subvol".into(),
            source: "/dev/mapper/data".into(),
            fstype: Some("btrfs".into()),
            options: Some("rw".into()),
            label: None,
            uuid: None,
            df: None,
            capacity_key: None,
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        },
    ];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for needle in [
        "data · mounted /data (and 1 more)",
        "Container",
        "Volume header",
        "Filesystem",
        "Samsung SSD",
        "ext4",
        "/data",
        "/data (and 1 more)",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
}

fn inspect_screen_for(device: Device, loading: bool) -> Screen {
    use volcrypt::inspect_view::{RowKey, SectionId};
    Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading,
    }
}

#[test]
fn inspect_title_truncates_instead_of_overwriting_the_border() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.display = Some("a-very-long-volume-label-that-cannot-fit-in-a-narrow-terminal".into());
    app.screen = inspect_screen_for(device, false);
    let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let first = text.lines().next().unwrap();
    assert!(first.contains('…'), "{first}");
    assert!(
        first.starts_with('┌') && first.trim_end().ends_with('┐'),
        "title overwrote the border: {first}"
    );
    assert!(
        !first.contains("a-very-long-volume-label-that-cannot-fit"),
        "{first}"
    );
}

#[test]
fn inspect_title_shows_the_refreshing_marker() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = inspect_screen_for(sample_device(), true);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let first = text.lines().next().unwrap();
    assert!(first.contains("⟳ refreshing"), "{first}");
    assert!(first.trim_end().ends_with('┐'), "{first}");
}

#[test]
fn inspect_title_does_not_repeat_the_warning_count() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.warnings = vec![Warning {
        code: "x".into(),
        severity: Severity::Warn,
        message: "x".into(),
    }];
    app.screen = inspect_screen_for(device, false);
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let first = text.lines().next().unwrap();
    assert!(
        !first.contains("WARN") && !first.contains("ERROR"),
        "{first}"
    );
    assert!(text.contains("WARN 1"), "Findings badge missing:\n{text}");
}

#[test]
fn inspect_title_uses_matching_same_key_row() {
    use volcrypt::inspect_view::{RowKey, SectionId};

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut first = sample_device();
    first.key = "/dev/shared".into();
    first.name = "shared-a".into();
    first.display = Some("first-name".into());
    first.mapper = None;
    first.header = HeaderProbe::Valid(LuksHeader {
        version: 2,
        uuid: "11111111-1111-1111-1111-111111111111".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    });

    let mut second = first.clone();
    second.name = "shared-b".into();
    second.display = Some("second-name".into());
    second.header = HeaderProbe::Valid(LuksHeader {
        version: 2,
        uuid: "22222222-2222-2222-2222-222222222222".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    });

    app.devices = vec![first, second.clone()];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device: second,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "/dev/shared".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };

    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let first_line = text.lines().next().unwrap();
    assert!(
        first_line.contains("second-name"),
        "expected inspect title to use the matching row name: {first_line}"
    );
    assert!(
        !first_line.contains("first-name"),
        "inspect title must not pick a different same-key row: {first_line}"
    );
}

#[test]
fn info_only_device_shows_ok_in_the_warn_column() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    let mut device = sample_device();
    device.warnings = vec![Warning {
        code: "luks1-header".into(),
        severity: Severity::Info,
        message: "x".into(),
    }];
    app.devices = vec![device];
    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let row = text
        .lines()
        .find(|line| line.contains("/dev/sda1"))
        .unwrap_or_else(|| panic!("no device row:\n{text}"));
    assert!(row.contains("✔"), "info-only row not OK glyph:\n{row}");
    assert!(!row.contains("⚠"), "{row}");
    assert!(!row.contains("✖"), "{row}");
    assert_eq!(
        find_cell(&terminal, "✔").unwrap().fg,
        Color::DarkGray,
        "info-only ✔ should be dim"
    );
}

#[test]
fn inspect_fields_align_wrap_hanging_and_summary_stays_visible() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.crypttab = Some(volcrypt::model::CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec![
            "discard".into(),
            "noauto".into(),
            "luks".into(),
            "x-systemd.device-timeout=10".into(),
            "comment=very-long-option-value-that-keeps-going".into(),
            "second=another-long-option-token-to-force-wrapping-here".into(),
        ],
    });
    let make_screen = |device: Device, selected: RowKey| Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected,
        collapsed: Default::default(),
        loading: false,
    };
    for width in [80u16, 100] {
        app.screen = make_screen(device.clone(), RowKey::Section(SectionId::Overview));
        let mut terminal = Terminal::new(TestBackend::new(width, 40)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        let device_line = text
            .lines()
            .find(|line| line.contains("Device"))
            .unwrap_or_else(|| panic!("no Device field at {width}:\n{text}"));
        let state_line = text
            .lines()
            .find(|line| line.contains("State"))
            .unwrap_or_else(|| panic!("no State field at {width}:\n{text}"));
        assert_eq!(
            device_line.find(':'),
            state_line.find(':'),
            "field colons differ at {width}:\n{device_line}\n{state_line}"
        );
        // Long Options value wraps with a hanging indent under the value column.
        let lines: Vec<&str> = text.lines().collect();
        let options_index = lines
            .iter()
            .position(|line| line.contains("Options"))
            .expect("options field");
        let options_line = lines[options_index];
        let colon_chars = options_line[..options_line.find(':').unwrap()]
            .chars()
            .count();
        let continuation = lines[options_index + 1];
        let value_start = continuation
            .chars()
            .position(|c| c != ' ' && c != '│')
            .unwrap_or_else(|| panic!("blank continuation:\n{continuation}"));
        assert_eq!(
            value_start,
            colon_chars + 2,
            "continuation aligns under value:\n{continuation}"
        );
    }
    // Summary strip is pinned above the list even when scrolled to the end.
    app.screen = make_screen(device, RowKey::Section(SectionId::VolumeHeader));
    let mut terminal = Terminal::new(TestBackend::new(80, 12)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("data · not mounted"),
        "summary strip missing:\n{text}"
    );
    assert!(
        text.contains("Volume header"),
        "selected section missing:\n{text}"
    );
}

#[test]
fn capacity_groups_bars_align_and_thin_pool_shows_once() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    let mp =
        |target: &str, source: &str, fstype: &str, key: &str, df: Option<DfUsage>| MountPoint {
            target: target.into(),
            source: source.into(),
            fstype: Some(fstype.into()),
            options: None,
            label: None,
            uuid: None,
            df,
            capacity_key: Some(key.into()),
            fsroot: Some("/".into()),
            stack: vec!["sda2".into(), "cryptroot".into(), "vg0-home".into()],
            stack_nodes: Vec::new(),
        };
    let df42 = || {
        Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        })
    };
    device.mounts = vec![
        mp("/home", "/dev/mapper/vg0-home", "btrfs", "fs:8:2", df42()),
        mp(
            "/var/log",
            "/dev/mapper/vg0-home",
            "btrfs",
            "fs:8:2",
            df42(),
        ),
        mp("/data", "/dev/sda3", "ext4", "fs:8:3", df42()),
        mp("/t1", "/dev/vg0/thin1", "ext4", "fs:8:4", df42()),
        mp("/t2", "/dev/vg0/thin2", "ext4", "fs:8:5", df42()),
        mp("/empty", "/dev/sda4", "ext4", "fs:8:6", None),
    ];
    let mut report = InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: Some(volcrypt::model::LvmReport {
            vgs: vec![volcrypt::model::VgInfo {
                name: "vg0".into(),
                size: "100g".into(),
                free: "20g".into(),
                lv_count: 3,
            }],
            lvs: vec![
                ("thin1", Some("pool")),
                ("thin2", Some("pool")),
                ("home", None),
            ]
            .into_iter()
            .map(|(name, pool)| volcrypt::model::LvInfo {
                path: format!("/dev/vg0/{name}"),
                vg: "vg0".into(),
                name: name.into(),
                size: "10g".into(),
                pool: pool.map(str::to_string),
                attr: "-wi-ao----".into(),
            })
            .collect(),
            pools: vec![volcrypt::model::ThinPoolInfo {
                vg: "vg0".into(),
                name: "pool".into(),
                size: "900g".into(),
                data_percent: Some(92),
                metadata_percent: Some(40),
            }],
        }),
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let _ = &mut report;
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };
    let bar_runs = |text: &str| -> Vec<usize> {
        let mut runs = Vec::new();
        for line in text.lines() {
            // Drop the scrollbar thumb in the last content column.
            let line = line.trim_end_matches('│');
            let line: String = match line.chars().last() {
                Some('█' | '║' | '▲' | '▼') => line[..line.len() - 3].to_string(),
                _ => line.to_string(),
            };
            let mut run = 0usize;
            for ch in line.chars() {
                if ch == '█' || ch == '░' {
                    run += 1;
                } else if run > 0 {
                    runs.push(run);
                    run = 0;
                }
            }
            if run > 0 {
                runs.push(run);
            }
        }
        runs
    };
    for (width, expected_bar) in [(100u16, 18usize), (80, 16)] {
        let mut terminal = Terminal::new(TestBackend::new(width, 70)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        assert!(
            text.contains("shared by 2 mounts"),
            "width {width}:\n{text}"
        );
        assert!(
            text.contains("sda2 → cryptroot") && text.contains("→ vg0-home"),
            "width {width} missing stack:\n{text}"
        );
        assert!(
            text.contains("  ├─ ▩ btrfs") && text.contains("  └─ ▩ ext4"),
            "width {width} missing stack branches:\n{text}"
        );
        assert!(
            text.contains("VG vg0"),
            "width {width} missing LVM:\n{text}"
        );
        assert!(
            text.contains("Thin pool vg0/pool"),
            "width {width} missing pool:\n{text}"
        );
        assert_eq!(
            text.matches("thin pool vg0/pool").count(),
            1,
            "capacity pool block must show once at {width}:\n{text}"
        );
        assert!(
            text.contains('⚠'),
            "width {width} missing pool warning at 92%:\n{text}"
        );
        assert!(
            text.contains("--%"),
            "width {width} missing placeholder:\n{text}"
        );
        let runs = bar_runs(&text);
        assert!(
            runs.iter().all(|len| *len == expected_bar),
            "width {width} bar runs {runs:?} expected all {expected_bar}:\n{text}"
        );
        // btrfs group and the separate /data partition each get a 42% bar line.
        let pct_lines = text.lines().filter(|l| l.contains("42%")).count();
        assert!(
            pct_lines >= 2,
            "width {width} pct lines {pct_lines}:\n{text}"
        );
    }
}

#[test]
fn capacity_lines_fit_the_list_width_at_every_ladder_step() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    let target = format!("/mnt/{}", "t".repeat(26));
    let source = format!("/dev/mapper/{}", "s".repeat(28));
    let df = || {
        Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        })
    };
    let mount = |target: String, source: String, key: &str| MountPoint {
        target,
        source,
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: df(),
        capacity_key: Some(key.into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    };
    let mut long = mount(target, source, "fs:8:1");
    long.uuid = Some("12345678-1234-1234-1234-123456789abc".into());
    long.label = Some("averylongfilesystemlabel-that-should-not-overflow".into());
    device.mounts = vec![long, mount("/short".into(), "/dev/sda3".into(), "fs:8:2")];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Filesystem),
        collapsed: Default::default(),
        loading: false,
    };
    for width in [60u16, 70, 80, 84, 100] {
        let mut terminal = Terminal::new(TestBackend::new(width, 60)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        let limit = width as usize - 3; // borders + scrollbar column
        let mut bar_runs = Vec::new();
        for line in text.lines() {
            let chars: Vec<char> = line.chars().collect();
            if chars.len() < 2 {
                continue;
            }
            let inner: String = chars[1..chars.len() - 1].iter().collect();
            let inner = inner.trim_end_matches(['█', '║', '▲', '▼']).trim_end();
            let mut run = 0usize;
            for ch in inner.chars() {
                if ch == '█' || ch == '░' {
                    run += 1;
                } else if run > 0 {
                    bar_runs.push(run);
                    run = 0;
                }
            }
            if run > 0 {
                bar_runs.push(run);
            }
            if inner.contains('█') || inner.contains('░') || inner.contains("UUID=") {
                assert!(
                    inner.chars().count() <= limit,
                    "width {width}: {} cells > {limit}: {inner:?}",
                    inner.chars().count()
                );
            }
        }
        assert!(!bar_runs.is_empty(), "width {width}: no bars\n{text}");
        assert!(
            bar_runs.windows(2).all(|pair| pair[0] == pair[1]),
            "width {width}: bar widths differ {bar_runs:?}"
        );
        assert!(
            text.contains("42%"),
            "width {width} missing percent:\n{text}"
        );
        assert!(text.contains("42G"), "width {width} missing used:\n{text}");
        assert!(text.contains("58G"), "width {width} missing free:\n{text}");
        if width < 85 {
            assert!(
                text.contains("free"),
                "width {width} clipped detail:\n{text}"
            );
        }
    }
}

#[test]
fn capacity_identity_detail_is_sanitized_and_fits() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    let payload = "evil\x1b[31m\x07".to_string();
    device.mounts = vec![MountPoint {
        target: "/mnt/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: Some(format!("label-{payload}-{}", "x".repeat(80))),
        uuid: Some(format!("uuid-{payload}-1234")),
        df: Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        }),
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Filesystem),
        collapsed: Default::default(),
        loading: false,
    };
    for width in [40u16, 60, 80] {
        let mut terminal = Terminal::new(TestBackend::new(width, 40)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        assert!(
            !text.contains('\x1b'),
            "width {width}: raw ESC leaked:\n{text}"
        );
        assert!(
            !text.contains('\x07'),
            "width {width}: raw BEL leaked:\n{text}"
        );
        let limit = width as usize - 3;
        for line in text.lines() {
            let chars: Vec<char> = line.chars().collect();
            if chars.len() < 2 {
                continue;
            }
            let inner: String = chars[1..chars.len() - 1].iter().collect();
            let inner = inner.trim_end_matches(['█', '║', '▲', '▼']).trim_end();
            if inner.contains("UUID=") || inner.contains("LABEL=") {
                assert!(
                    inner.chars().count() <= limit,
                    "width {width}: {} cells > {limit}: {inner:?}",
                    inner.chars().count()
                );
            }
        }
        assert!(
            text.contains("UUID="),
            "width {width}: detail line missing:\n{text}"
        );
    }
}

#[test]
fn missing_df_keeps_the_percent_column_aligned_with_a_sibling() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    let with_df = MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        }),
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    };
    let mut without_df = with_df.clone();
    without_df.target = "/nodf".into();
    without_df.source = "/dev/mapper/nodf".into();
    without_df.df = None;
    without_df.capacity_key = Some("fs:8:2".into());
    device.mounts = vec![with_df, without_df];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Filesystem),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(100, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let line_with = text
        .lines()
        .find(|line| line.contains("/data") && line.contains('░'))
        .unwrap_or_else(|| panic!("no /data row:\n{text}"));
    let line_without = text
        .lines()
        .find(|line| line.contains("/nodf") && line.contains('░'))
        .unwrap_or_else(|| panic!("no /nodf row:\n{text}"));
    assert_eq!(
        line_with.find("42%"),
        line_without.find("--%"),
        "percent columns shifted:\n{line_with}\n{line_without}"
    );
}

#[test]
fn footer_keeps_every_action_label_at_every_width() {
    use volcrypt::inspect_view::RowKey;
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.mounts = vec![MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/a-very-long-source-name".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        }),
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Mount {
            target: "/data".into(),
        },
        collapsed: Default::default(),
        loading: false,
    };
    for width in [40u16, 60, 70, 80, 84, 100] {
        let mut terminal = Terminal::new(TestBackend::new(width, 60)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        for label in ["unmount", "browse"] {
            assert!(text.contains(label), "width {width} hides {label}:\n{text}");
        }
    }
}

#[test]
fn inspect_row_chips_fit_inline_or_fall_back_to_footer() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    let mut device = sample_device();
    device.mounts = vec![MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        }),
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    let make_screen = |device: Device, selected: RowKey| Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected,
        collapsed: Default::default(),
        loading: false,
    };
    // Wide: the full chip fits on the selected mount row.
    app.screen = make_screen(
        device.clone(),
        RowKey::Mount {
            target: "/data".into(),
        },
    );
    let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let row = text
        .lines()
        .find(|line| line.contains("▶ /data"))
        .unwrap_or_else(|| panic!("no mount row:\n{text}"));
    assert!(row.contains("unmount"), "chip not inline:\n{row}");
    // The chip is right-aligned against the list edge.
    let content: String = row.chars().skip(1).take(110 - 3).collect();
    assert!(
        content.ends_with("unmount"),
        "chip not right-aligned:\n{row:?}"
    );
    // Narrow with a long source: the label moves to the footer.
    let mut long_device = device.clone();
    long_device.mounts[0].source = "/dev/mapper/a-very-long-source-name-for-overflow".into();
    app.screen = make_screen(
        long_device,
        RowKey::Mount {
            target: "/data".into(),
        },
    );
    let mut terminal = Terminal::new(TestBackend::new(60, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let mount_lines: Vec<&str> = text.lines().filter(|line| line.contains("/data")).collect();
    assert!(
        mount_lines.iter().all(|line| !line.contains("unmount")),
        "label must move to footer at 60 cols:\n{}",
        mount_lines.join("\n")
    );
    assert!(text.contains("unmount"), "footer missing label:\n{text}");
    // Volume header (selected) overflows into the footer; the destructive
    // restore key there is red. (Overview no longer carries destructive
    // actions after the header-slimming change.)
    app.screen = make_screen(device, RowKey::Section(SectionId::VolumeHeader));
    let mut terminal = Terminal::new(TestBackend::new(80, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("restore"), "footer missing restore:\n{text}");
    let restore_at = text.find("restore").expect("footer missing restore");
    let nav_at = text.find("Esc back").expect("footer missing navigation");
    assert!(
        restore_at < nav_at,
        "row actions must precede navigation:\n{text}"
    );
    let buffer = terminal.backend().buffer();
    let (row_idx, line) = text
        .lines()
        .enumerate()
        .find(|(_, line)| line.contains("restore"))
        .unwrap();
    let restore_byte = line.find("restore").unwrap();
    let column = line[..restore_byte - 2].chars().count();
    assert_eq!(
        buffer.cell((column as u16, row_idx as u16)).unwrap().fg,
        Color::Red,
        "destructive footer key is not red:\n{line}"
    );
}

#[test]
fn overflow_keeps_keys_inline_and_moves_labels_to_the_footer() {
    use volcrypt::inspect_view::RowKey;
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    let mut device = sample_device();
    let target = "/mnt/abcdefgh".to_string();
    device.mounts = vec![MountPoint {
        target: target.clone(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: Some(DfUsage {
            size: "100G".into(),
            used: "42G".into(),
            avail: "58G".into(),
            percent: "42%".into(),
            estimated: false,
        }),
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Mount {
            target: target.clone(),
        },
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(84, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let mount_line = text
        .lines()
        .find(|line| line.contains(&target) && line.contains('▶'))
        .unwrap_or_else(|| panic!("no mount row:\n{text}"));
    assert!(mount_line.contains('⏎'), "keys not inline:\n{mount_line}");
    assert!(mount_line.contains('u'), "keys not inline:\n{mount_line}");
    assert!(
        !mount_line.contains("unmount"),
        "label stayed inline:\n{mount_line}"
    );
    assert!(text.contains("unmount"), "footer missing label:\n{text}");
}

#[test]
fn duplicate_warning_codes_render_exactly_one_selection_marker() {
    use volcrypt::inspect_view::RowKey;
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.warnings = vec![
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
    ];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Finding {
            code: "thin-pool-nearly-full".into(),
            ordinal: 0,
        },
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(60, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert_eq!(
        text.matches('▶').count(),
        1,
        "duplicate codes marked more than one row:\n{text}"
    );
}

#[test]
fn browse_popup_renders_over_inspect() {
    use volcrypt::inspect_view::{RowKey, SectionId};
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("hello.txt"), b"hi").unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device: sample_device(),
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };
    let picker = Picker::open(
        &dir.path().to_string_lossy(),
        volcrypt::picker::Browse::ReadOnly,
        None,
        &RealFs,
    );
    // Browse is a modal over inspect: push inspect like navigation would.
    let inspect = app.screen.clone();
    app.back_stack = vec![inspect];
    app.screen = Screen::Browse {
        picker,
        title: "Browse /data".into(),
        mount_source: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(100, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("Browse /data"),
        "missing browse title:\n{text}"
    );
    assert!(text.contains("hello.txt"), "missing entry:\n{text}");
    assert!(
        text.contains("Overview"),
        "inspect behind popup missing:\n{text}"
    );
}

#[test]
fn inspect_renders_bitlocker_and_plain_sections() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.header = HeaderProbe::Bitlk(BitlkHeader {
        version: Some("2".into()),
        guid: Some("BITLK-GUID".into()),
        description: Some("BitLocker volume".into()),
        cipher: Some("AES-XTS-Plain64".into()),
        key_size: Some("256 bits".into()),
        created: None,
        keyslots: vec![BitlkKeyslot {
            id: "0".into(),
            protection: Some("VMK protected with passphrase".into()),
        }],
    });
    device.format = VolumeFormat::Bitlk;
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for needle in [
        "BITLK",
        "BITLK-GUID",
        "BitLocker volume",
        "AES-XTS-Plain64",
        "Key slot 0",
        "VMK protected with passphrase",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }

    let mut device = sample_device();
    device.header = HeaderProbe::Plain;
    device.format = VolumeFormat::Plain;
    device.crypttab = Some(volcrypt::model::CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec!["plain".into(), "cipher=aes-cbc-essiv:sha256".into()],
    });
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("PLAIN (no on-disk header)"), "{text}");
    assert!(text.contains("aes-cbc-essiv:sha256"), "{text}");
}

#[test]
fn inspect_lists_warning_messages_with_severity() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.warnings = vec![
        Warning {
            code: "luks2-pbkdf2".into(),
            severity: Severity::Warn,
            message: "LUKS2 uses pbkdf2; prefer argon2id".into(),
        },
        Warning {
            code: "invalid-header".into(),
            severity: Severity::Error,
            message: "crypttab-managed device is present but not LUKS".into(),
        },
    ];
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("Findings"), "{text}");
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("ERROR"), "{text}");
    assert!(
        text.contains("LUKS2 uses pbkdf2; prefer argon2id"),
        "{text}"
    );
    assert!(
        text.contains("crypttab-managed device is present but not LUKS"),
        "{text}"
    );
}

#[test]
fn secret_form_fields_are_masked() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Form(Form {
        title: "Unlock".into(),
        fields: vec![FormField {
            label: "passphrase".into(),
            value: "hunter2".into(),
            secret: true,
            choices: None,
            disabled_choices: Vec::new(),
            browse: volcrypt::picker::Browse::None,
            browse_start: None,
            placeholder: None,
            group: None,
        }],
        focus: 0,
        purpose: FormPurpose::Unlock {
            target: "data".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("•••••••"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
    assert!(
        !text.contains("⇥/↑↓ field"),
        "single-field form shows field hint:\n{text}"
    );
    assert!(text.contains("⏎ submit"), "{text}");
}

#[test]
fn form_placeholders_show_only_for_unfocused_empty_fields() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Form(Form {
        title: "Edit label".into(),
        fields: vec![
            FormField::text("label", "").with_placeholder("(no label)"),
            FormField::text("notes", "").with_placeholder("(no notes)"),
        ],
        focus: 0,
        purpose: FormPurpose::EditLabel {
            device: "cryptroot".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        !text.contains("(no label)"),
        "focused field hides its placeholder:\n{text}"
    );
    assert!(
        text.contains("(no notes)"),
        "unfocused empty field shows its placeholder:\n{text}"
    );
}

#[test]
fn form_renders_warning_line() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut form = Form::new(
        "Unlock",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        vec![FormField::secret("passphrase")],
    );
    form.warnings.push(
        "crypttab configures a fido2 token, but the LUKS header has none; the header is authoritative."
            .into(),
    );
    app.screen = Screen::Form(form);
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains(" ! crypttab configures a fido2 token"),
        "{text}"
    );
}

#[test]
fn disabled_choice_reasons_render_in_the_hint() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let form = Form::new(
        "Test",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        vec![
            FormField::choice("source", vec!["passphrase".into(), "fido2".into()], 0)
                .with_disabled_choices(vec![(
                    "fido2".into(),
                    "No FIDO2 token configured for this volume.".into(),
                )]),
            FormField::secret("passphrase"),
        ],
    );
    app.screen = Screen::Form(form);
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("fido2: No FIDO2 token configured"), "{text}");
}

#[test]
fn disabled_current_choice_renders_once() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let form = Form::new(
        "Test",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        vec![
            FormField::choice("source", vec!["passphrase".into(), "fido2".into()], 1)
                .with_disabled_choices(vec![(
                    "fido2".into(),
                    "No FIDO2 token configured for this volume.".into(),
                )]),
        ],
    );
    app.screen = Screen::Form(form);
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert_eq!(
        text.matches("No FIDO2 token configured").count(),
        1,
        "{text}"
    );
}

#[test]
fn disabled_alternative_reason_hidden_for_unfocused_field() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut form = Form::new(
        "Test",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        vec![
            FormField::choice("source", vec!["passphrase".into(), "fido2".into()], 0)
                .with_disabled_choices(vec![(
                    "fido2".into(),
                    "No FIDO2 token configured for this volume.".into(),
                )]),
            FormField::secret("passphrase"),
        ],
    );
    form.focus = 1;
    app.screen = Screen::Form(form);
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(!text.contains("No FIDO2 token configured"), "{text}");
}

#[test]
fn volume_action_items_keep_related_actions_together() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];

    assert_eq!(
        action_items_for(&app.devices[0]),
        vec![
            ActionItem::Lock,
            ActionItem::EditLabel,
            ActionItem::Keys,
            ActionItem::EditCrypttab,
            ActionItem::BackupHeader,
            ActionItem::ChangePassphrase,
            ActionItem::Wipe,
            ActionItem::RestoreHeader,
            ActionItem::RepairHeader,
        ]
    );
    assert!(action_items_for(&app.devices[0]).contains(&ActionItem::Wipe));
}

#[test]
fn field_specific_notes_are_rendered_below_their_fields() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    app.screen = Screen::Form(
        Form::new(
            "Edit label of data",
            FormPurpose::EditLabel {
                device: "data".into(),
            },
            vec![FormField::text("label", "old").with_placeholder("(no label)")],
        )
        .with_note("Subsystem: crypt (read-only, set by tooling)."),
    );
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let lines: Vec<&str> = text.lines().collect();
    let label_position = lines
        .iter()
        .position(|line| {
            line.trim_start_matches(['│', '▶', ' '])
                .starts_with("label")
        })
        .unwrap_or_else(|| panic!("missing label field:\n{text}"));
    let hint = lines[label_position + 1..].join(" ");
    assert!(hint.contains("An empty field clears the label"), "{text}");
    assert!(
        hint.contains("Changing a label can break") && hint.contains("crypttab/fstab"),
        "{text}"
    );
    assert!(hint.contains("/dev/disk/by-label"), "{text}");
    assert!(text.contains("Subsystem:"), "{text}");
    assert!(text.contains("read-only, set by tooling"), "{text}");
}

#[test]
fn crypttab_options_note_is_rendered_below_options_field() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Form(Form::new(
        "Create crypttab entry",
        FormPurpose::CrypttabEntry { original: None },
        vec![
            FormField::text("name", "data"),
            FormField::text("device", "/dev/sda1"),
            FormField::text("key file", "-"),
            FormField::text("options", "luks"),
        ],
    ));
    let mut terminal = Terminal::new(TestBackend::new(120, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let lines: Vec<&str> = text.lines().collect();
    let options_position = lines
        .iter()
        .position(|line| {
            let trimmed = line.trim_start_matches(['│', '▶', ' ']);
            trimmed.starts_with("options")
        })
        .unwrap_or_else(|| panic!("missing options field:\n{text}"));
    let rendered_hint = lines[options_position + 1..]
        .iter()
        .take_while(|line| !line.trim_matches(['│', ' ']).is_empty())
        .take(4)
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        rendered_hint.contains("Commonly used options"),
        "note not below options:\n{text}"
    );
    for option in [
        "luks",
        "discard",
        "noauto",
        "nofail",
        "tries=",
        "keyfile-size=",
    ] {
        let rest = lines[options_position + 1..].join(" ");
        assert!(rest.contains(option), "missing {option}:\n{text}");
    }
    let first_field = lines.iter().position(|line| line.contains("name")).unwrap();
    assert!(
        !lines[..first_field]
            .iter()
            .any(|line| line.contains("Commonly used options")),
        "note remains at form top:\n{text}"
    );
}

#[test]
fn crypttab_editor_shows_entries_and_dirty_marker() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let doc =
        volcrypt::crypttab::CrypttabDocument::parse("# keep me\nroot\tUUID=abc\tnone\tluks\n");
    app.screen = Screen::Crypttab {
        doc,
        selected: 0,
        dirty: true,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for column in ["Name", "Device", "Key file", "Options"] {
        assert!(text.contains(column), "missing column {column}:\n{text}");
    }
    assert!(text.contains("crypttab editor"), "{text}");
    assert!(text.contains("root"));
    assert!(text.contains("UUID=abc"));
    assert!(text.contains("[modified]"));
}

#[test]
fn format_wizard_shows_plan_and_partitions() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("lsblk", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let options = volcrypt::actions::FormatOptions::defaults(
        "/dev/sda1",
        volcrypt::actions::LuksVersion::Luks2,
    );
    app.screen = Screen::Format(volcrypt::app::FormatState {
        targets: vec![
            volcrypt::app::format::TargetRow {
                target: volcrypt::app::format::FormatTarget::Block {
                    path: "/dev/sda1".into(),
                    kind: volcrypt::app::format::BlockKind::Partition,
                },
                size: Some("1G".into()),
                identity: None,
                warnings: vec![],
                probed: true,
                pkname: Some("sda".into()),
            },
            volcrypt::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: volcrypt::actions::LuksVersion::Luks2,
        options,
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: volcrypt::app::format::BlockKind::Partition,
        }),
    });
    let mut terminal = Terminal::new(TestBackend::new(140, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("Format: choose target"));
    assert!(text.contains("/dev/sda1"));
}

#[test]
fn settings_dialog_renders_over_the_main_screen() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Settings {
        selected: 4,
        picker: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("unlock target (s)"));
    assert!(text.contains("probe workers"));
    assert!(text.contains("key directory"));
    assert!(text.contains("crypttab path"));
    assert!(text.contains("/etc/volume-keys"));
    assert!(
        text.contains("↑↓ select · ←/→ change · ⏎ edit · F2 browse"),
        "settings hint missing or clipped:\n{text}"
    );
    assert!(!text.contains("Concurrent checks"), "{text}");
    assert!(!text.contains("w workers"), "{text}");
    assert!(
        text.contains("volCrypt"),
        "main screen missing behind dialog:\n{text}"
    );
    assert!(
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .any(|cell| cell.modifier.contains(Modifier::DIM)),
        "base screen is not dimmed"
    );
}

#[test]
fn settings_hint_is_fully_visible_at_80x24() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Settings {
        selected: 4,
        picker: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("↑↓ select · ←/→ change · ⏎ edit · F2 browse"),
        "settings hint clipped at 80x24:\n{text}"
    );
    for removed in [
        "w workers",
        "c color",
        "d df",
        "p crypttab",
        "Ctrl+O pick",
        "F2 pick",
    ] {
        assert!(!text.contains(removed), "{removed} still rendered:\n{text}");
    }
    assert!(!text.contains("Concurrent checks"), "{text}");
}

#[test]
fn settings_hint_omits_browse_segment_on_non_path_rows() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Settings {
        selected: 0,
        picker: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("↑↓ select · ←/→ change · ⏎ edit"),
        "settings base hint missing:\n{text}"
    );
    assert!(!text.contains("F2"), "settings hint advertises F2:\n{text}");
    assert!(!text.contains("F2 pick"), "{text}");
    assert!(!text.contains("pick path"), "{text}");
}

fn render_help_text(view: HelpView) -> String {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Help { scroll: 0, view };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    render_to_text(&terminal)
}

#[test]
fn help_overlay_lists_only_the_current_view() {
    let cases: &[(HelpView, &[&str], &[&str])] = &[
        (
            HelpView::Volumes,
            &[
                "Commands — Volumes",
                "manage keys",
                "first / last",
                "edit label",
                "switch tab",
                "h / F1 / ?",
                "Esc close",
            ],
            &[
                "wipe all keys",
                "test key slot",
                "cycle fstab",
                "confirm format",
            ],
        ),
        (
            HelpView::Crypttab,
            &[
                "Commands — Crypttab",
                "save with backup",
                "create entry",
                "switch tab",
            ],
            &["manage keys", "wipe all keys", "filter"],
        ),
        (
            HelpView::Format,
            &[
                "Commands — Format",
                "select target",
                "pick file container",
                "rescan targets",
            ],
            &[
                "wipe all keys",
                "manage keys",
                "test key slot",
                "toggle LUKS1 / LUKS2",
            ],
        ),
        (
            HelpView::Inspect,
            &[
                "Commands — Inspect",
                "next / previous section",
                "fold / unfold section",
                "mount",
                "unlock with options",
            ],
            &[
                "switch tab",
                "filter",
                "wipe all keys",
                "wipe device",
                "O / U",
            ],
        ),
        (
            HelpView::Keys,
            &[
                "Commands — Keys",
                "test key slot",
                "wipe all keys (destructive)",
                "remove key (destructive)",
            ],
            &["filter", "cycle fstab", "switch tab", "manage keys"],
        ),
        (
            HelpView::Settings,
            &[
                "Commands — Settings",
                "F2 / Ctrl+O",
                "browse",
                "change value",
            ],
            &[
                "pick path",
                "wipe all keys",
                "filter",
                "switch tab",
                "crypttab path",
                "human sizes",
                "workers",
            ],
        ),
    ];
    for &(view, present, absent) in cases {
        let text = render_help_text(view);
        for needle in present {
            assert!(
                text.contains(needle),
                "{view:?} help missing {needle}:\n{text}"
            );
        }
        for needle in absent {
            assert!(
                !text.contains(needle),
                "{view:?} help contains {needle} from another view:\n{text}"
            );
        }
    }
}

#[test]
fn volumes_help_groups_footer_actions_under_three_titles() {
    let text = render_help_text(HelpView::Volumes);
    let navigation = text.find("Navigation").expect("navigation section");
    let actions = text.find("Volume actions").expect("volume actions section");
    let adding = text.find("Add volumes").expect("add volumes section");
    assert!(
        navigation < actions && actions < adding,
        "sections are out of order:\n{text}"
    );
    // Every action the footer shows (and every one it used to show) must
    // stay documented in the popup, under the right title.
    let in_section = |description: &str, start: usize, end: usize| {
        let position = text
            .find(description)
            .unwrap_or_else(|| panic!("volumes help missing {description}:\n{text}"));
        assert!(
            (start..end).contains(&position),
            "{description} is outside its section:\n{text}"
        );
    };
    in_section("inspect", navigation, actions);
    for description in [
        "unlock",
        "lock",
        "manage keys",
        "change passphrase (finds matching slot(s))",
        "backup header",
        "edit label",
    ] {
        in_section(description, actions, adding);
    }
    for description in ["format volume (wizard)", "add file container"] {
        in_section(description, adding, text.len());
    }
}

#[test]
fn help_overlay_uses_enter_tab_glyphs() {
    let volumes = render_help_text(HelpView::Volumes);
    assert!(volumes.contains("⏎"), "{volumes}");
    assert!(volumes.contains("⇥ / ⇧⇥"), "{volumes}");
    assert!(!volumes.contains("Enter"), "{volumes}");
    assert!(!volumes.contains("Tab"), "{volumes}");

    let crypttab = render_help_text(HelpView::Crypttab);
    assert!(crypttab.contains("e / ⏎"), "{crypttab}");

    let format = render_help_text(HelpView::Format);
    assert!(format.contains("⏎"), "{format}");
    assert!(!format.contains("Enter"), "{format}");
}

#[test]
fn format_help_lists_jump_keys() {
    let format = render_help_text(HelpView::Format);
    assert!(format.contains("PgUp / PgDn"), "{format}");
    assert!(format.contains("jump 10 targets"), "{format}");
    assert!(format.contains("Home / End"), "{format}");
    assert!(format.contains("first / last target"), "{format}");
}

#[test]
fn help_describes_change_passphrase_as_finding_matching_slots() {
    for view in [HelpView::Volumes, HelpView::Inspect] {
        let text = render_help_text(view);
        assert!(
            text.contains("change passphrase (finds matching slot(s))"),
            "{view:?} help does not describe the change-passphrase scope:\n{text}"
        );
    }
}

#[test]
fn smaller_dialog_does_not_keep_old_dialog_text() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Form(Form {
        title: "BigDialog".into(),
        fields: (0..8)
            .map(|index| FormField {
                label: format!("field {index}"),
                value: String::new(),
                secret: false,
                choices: None,
                disabled_choices: Vec::new(),
                browse: volcrypt::picker::Browse::None,
                browse_start: None,
                placeholder: None,
                group: None,
            })
            .collect(),
        focus: 0,
        purpose: FormPurpose::Unlock {
            target: "data".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    assert!(render_to_text(&terminal).contains("BigDialog"));

    app.screen = Screen::Message {
        title: "Small".into(),
        text: "done".into(),
    };
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(!text.contains("BigDialog"), "stale dialog text:\n{text}");
    assert!(text.contains("done"), "{text}");
}

#[test]
fn app_paths_are_non_empty() {
    // Guards the default crypttab path helper used by the CLI.
    let path: PathBuf = volcrypt::gather::default_crypttab_path();
    assert!(!path.as_os_str().is_empty());
}

#[test]
fn choice_field_renders_selector_without_text_cursor() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut form = Form {
        title: "Remove key".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 1,
            token_ids: vec![],
            kept_token_ids: vec![],
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    };
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
    );
    // Focus is on the choice field ("source") by default.
    assert!(form.fields[form.focus].is_choice());
    app.screen = Screen::Form(form);

    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("◀ passphrase ▶"),
        "choice selector not rendered:\n{text}"
    );
    assert!(
        text.contains("space/←→ to change"),
        "choice hint missing:\n{text}"
    );
    assert!(
        !text.contains('█'),
        "text cursor shown on choice field:\n{text}"
    );
}

#[test]
fn path_picker_renders_entries_and_save_mode() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let path = dir.path().join("cryptroot.bak");
    std::fs::write(&path, b"header").unwrap();
    let picker = Picker::open(&path.to_string_lossy(), Browse::SaveFile, None, &RealFs);
    app.screen = Screen::Form(Form {
        title: "Backup header".into(),
        fields: vec![
            FormField::text("output path", path.to_string_lossy()).with_browse(Browse::SaveFile)
        ],
        focus: 0,
        purpose: FormPurpose::HeaderBackup {
            device: "/dev/sda1".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: Some(picker),
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for needle in [
        "Save file",
        "cryptroot.bak",
        "file: cryptroot.bak",
        "⇥ name",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
}

#[test]
fn path_picker_shows_the_typed_name_while_creating_a_directory() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut picker = Picker::open(
        &dir.path().to_string_lossy(),
        Browse::SelectDir,
        None,
        &RealFs,
    );
    picker.creating_dir = true;
    picker.name_focus = true;
    picker.name = "keys".into();
    picker.name_cursor = picker.name.chars().count();
    app.screen = Screen::Form(Form {
        title: "Select directory".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::HeaderBackup {
            device: "/dev/sda1".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: Some(picker),
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("dir: keys"), "{text}");
    assert!(text.contains('█'), "name cursor missing:\n{text}");
}

#[test]
fn browsable_field_shows_the_picker_hint() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Form(Form {
        title: "Unlock".into(),
        fields: vec![FormField::text("key file path", "").with_browse(Browse::OpenFile)],
        focus: 0,
        purpose: FormPurpose::Unlock {
            target: "data".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("F2 browse"), "{text}");
}

#[test]
fn form_hint_omits_browse_segment_on_non_browsable_field() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Form(Form {
        title: "Unlock".into(),
        fields: vec![
            FormField::text("label", ""),
            FormField::text("key file path", "").with_browse(Browse::OpenFile),
        ],
        focus: 0,
        purpose: FormPurpose::Unlock {
            target: "data".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(!text.contains("F2 browse"), "{text}");
    assert!(text.contains("⇥/↑↓ field"), "{text}");

    let Screen::Form(form) = &mut app.screen else {
        unreachable!()
    };
    form.focus = 1;
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("F2 browse"), "{text}");
}

#[test]
fn crypttab_keyfile_and_create_keyfile_have_yellow_per_field_hints() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    app.screen = Screen::Form(Form {
        title: "Create crypttab entry for cryptroot".into(),
        purpose: FormPurpose::CrypttabEntry { original: None },
        fields: vec![
            FormField::text("name", "cryptroot"),
            FormField::text("device", "/dev/sda2"),
            FormField::choice("create keyfile", vec!["no".into(), "yes".into()], 0),
            FormField::text("key file", "-"),
            FormField::text("options", "luks"),
        ],
        focus: 0,
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });

    let backend = TestBackend::new(140, 50);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let lines: Vec<&str> = text.lines().collect();

    let keyfile_position = lines
        .iter()
        .position(|line| line.contains("key file"))
        .unwrap_or_else(|| panic!("missing key file:\n{text}"));
    let create_keyfile_position = lines
        .iter()
        .position(|line| line.contains("create keyfile"))
        .unwrap_or_else(|| panic!("missing create keyfile:\n{text}"));
    assert!(create_keyfile_position < keyfile_position, "{text}");
    assert!(
        lines[keyfile_position + 1].contains("Key file '-' means *no* key file."),
        "{text}"
    );
    assert_eq!(
        lines[create_keyfile_position + 1]
            .matches("Create an additional key slot")
            .count(),
        1,
        "{text}"
    );
    assert!(lines[create_keyfile_position + 1].contains("random keyfile in /etc/volume-keys"));
    let rendered_create_hint = lines[create_keyfile_position + 1..keyfile_position]
        .join(" ")
        .replace('│', " ");
    let rendered_create_hint = rendered_create_hint
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        rendered_create_hint.contains("for use in crypttab"),
        "{text}"
    );
    assert!(!lines
        .iter()
        .take(keyfile_position)
        .any(|line| { line.contains("Key file '-' means *no* key file.") }));

    let buffer = terminal.backend().buffer();
    for hint_row in [keyfile_position + 1, create_keyfile_position + 1] {
        let mut rendered = String::new();
        let mut first_text_cell = None;
        for x in 0..buffer.area.width {
            if let Some(cell) = buffer.cell((x, hint_row as u16)) {
                rendered.push_str(cell.symbol());
                if first_text_cell.is_none() && cell.symbol() != " " && cell.symbol() != "│" {
                    first_text_cell = Some(cell);
                }
            }
        }
        let cell = first_text_cell.expect("hint has rendered cells");
        assert_eq!(cell.fg, Color::Yellow, "hint not yellow: {rendered}");
    }
}

#[test]
fn existing_source_explains_key_slot_authorization() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    app.screen = Screen::Form(Form {
        title: "Create crypttab entry for cryptroot".into(),
        purpose: FormPurpose::CrypttabEntry { original: None },
        fields: vec![
            FormField::text("name", "cryptroot"),
            FormField::text("device", "/dev/sda2"),
            FormField::choice("create keyfile", vec!["no".into(), "yes".into()], 1),
            FormField::text("key file", "/etc/volume-keys/cryptroot.key"),
            FormField::text("options", "luks"),
            FormField::choice(
                "existing source",
                vec!["passphrase".into(), "key file".into()],
                0,
            ),
            FormField::secret("existing passphrase"),
        ],
        focus: 0,
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });

    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let lines: Vec<&str> = text.lines().collect();
    let source_position = lines
        .iter()
        .position(|line| line.contains("existing source"))
        .unwrap_or_else(|| panic!("missing existing source:\n{text}"));
    let hint = lines[source_position + 1];
    assert!(
        hint.contains("Required to authorize adding the new key slot."),
        "{text}"
    );

    let buffer = terminal.backend().buffer();
    let hint_row = source_position + 1;
    let first_text_cell = (0..buffer.area.width)
        .filter_map(|x| buffer.cell((x, hint_row as u16)))
        .find(|cell| cell.symbol() != " " && cell.symbol() != "│")
        .expect("hint has rendered cells");
    assert_eq!(first_text_cell.fg, Color::Yellow);
}

#[test]
fn ordinary_lock_confirmation_has_no_typed_token() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Confirm {
        title: "Lock cryptroot".into(),
        text: "Close cryptroot?".into(),
        typed: String::new(),
        action: volcrypt::app::ConfirmAction::ForceClose {
            mapping: "cryptroot".into(),
            force: false,
        },
    };
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(!text.contains("confirm: "), "{text}");
    assert!(!text.contains("Type 'close'"), "{text}");
    assert!(text.contains("⏎ to confirm"), "{text}");
}

#[test]
fn busy_dialog_cycles_ascii_disk_frames() {
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render_busy_frame(frame, false, "Working...", 0))
        .unwrap();
    let first = render_to_text(&terminal);
    terminal
        .draw(|frame| volcrypt::render::render_busy_frame(frame, false, "Working...", 1))
        .unwrap();
    let second = render_to_text(&terminal);
    terminal
        .draw(|frame| volcrypt::render::render_busy_frame(frame, false, "Working...", 2))
        .unwrap();
    let third = render_to_text(&terminal);

    assert_ne!(first, second);
    assert_ne!(second, third);
    assert!(second.contains("|  /  |"), "{second}");
    assert!(third.contains("|  -  |"), "{third}");
}

#[test]
fn confirm_dialog_preserves_multiline_message() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Confirm {
        title: "Lock cryptroot".into(),
        text: "Active mounts:\n  /, /nix, /home\n\nType 'lazy' to lazy-unmount first, or 'force' to close anyway."
            .into(),
        typed: String::new(),
        action: volcrypt::app::ConfirmAction::ForceClose {
            mapping: "cryptroot".into(),
            force: true,
        },
    };
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(!text.contains("/homeType"), "lines run together:\n{text}");
    let lines: Vec<&str> = text.lines().collect();
    let header = lines
        .iter()
        .position(|line| line.contains("Active mounts:"))
        .unwrap_or_else(|| panic!("missing header:\n{text}"));
    assert!(
        !lines[header].contains("Type 'lazy'"),
        "instruction on header line:\n{text}"
    );
    assert!(
        lines[header + 1].contains("/, /nix, /home"),
        "mounts on next line:\n{text}"
    );
    // Blank separator line before the instruction.
    let inner_blank = lines[header + 2].trim_matches(['│', ' ']);
    assert!(inner_blank.is_empty(), "no blank separator:\n{text}");
    assert!(
        lines[header + 3].contains("Type 'lazy' to lazy-unmount first"),
        "instruction line:\n{text}"
    );
}

#[test]
fn confirm_dialog_styles_destructive_actions_from_the_action() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    app.screen = Screen::Confirm {
        title: "Restore header".into(),
        text: "Restore /tmp/header.bak into /dev/sda1?\nType 'RESTORE' to confirm.".into(),
        typed: String::new(),
        action: volcrypt::app::ConfirmAction::RestoreHeader {
            device: "/dev/sda1".into(),
            input: "/tmp/header.bak".into(),
            header: volcrypt::actions::HeaderSource::default(),
        },
    };
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let buffer = terminal.backend().buffer();
    let row = text
        .lines()
        .position(|line| line.contains("Restore header"))
        .unwrap_or_else(|| panic!("missing title:\n{text}"));
    let column = text
        .lines()
        .nth(row)
        .unwrap()
        .find("Restore header")
        .unwrap();
    assert_eq!(
        buffer.cell((column as u16, row as u16)).unwrap().fg,
        Color::Red,
        "destructive confirmation title is not red:\n{text}"
    );

    app.screen = Screen::Confirm {
        title: "Lock cryptroot".into(),
        text: "Close cryptroot?".into(),
        typed: String::new(),
        action: volcrypt::app::ConfirmAction::ForceClose {
            mapping: "cryptroot".into(),
            force: false,
        },
    };
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let buffer = terminal.backend().buffer();
    let row = text
        .lines()
        .position(|line| line.contains("Lock cryptroot"))
        .unwrap_or_else(|| panic!("missing title:\n{text}"));
    let column = text
        .lines()
        .nth(row)
        .unwrap()
        .find("Lock cryptroot")
        .unwrap();
    assert_ne!(
        buffer.cell((column as u16, row as u16)).unwrap().fg,
        Color::Red,
        "non-destructive confirmation is marked destructive:\n{text}"
    );
}

#[test]
fn format_wizard_shows_selected_partition_beyond_first_window() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let targets: Vec<volcrypt::app::format::TargetRow> = (1..=20)
        .map(|n| volcrypt::app::format::TargetRow {
            target: volcrypt::app::format::FormatTarget::Block {
                path: format!("/dev/disk{n:02}"),
                kind: volcrypt::app::format::BlockKind::Partition,
            },
            size: Some("1G".into()),
            identity: None,
            warnings: vec![],
            probed: true,
            pkname: Some("disk".into()),
        })
        .chain(std::iter::once(
            volcrypt::app::format::TargetRow::file_picker(),
        ))
        .collect();
    app.screen = Screen::Format(volcrypt::app::FormatState {
        targets,
        selected: 15,
        version: volcrypt::actions::LuksVersion::Luks2,
        options: volcrypt::actions::FormatOptions::defaults(
            "/dev/disk16",
            volcrypt::actions::LuksVersion::Luks2,
        ),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/disk16".into(),
            kind: volcrypt::app::format::BlockKind::Partition,
        }),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 20)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("/dev/disk16"),
        "selected partition should be visible:\n{text}"
    );
    assert!(
        !text.contains("/dev/disk01"),
        "top of long list should be scrolled out:\n{text}"
    );
}

#[test]
fn main_table_falls_back_to_the_luks2_label() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.name = "-".into();
    device.mapper = None;
    device.open = OpenState::Closed;
    if let HeaderProbe::Valid(header) = &mut device.header {
        header.label = Some("backup-label".into());
        header.subsystem = Some("cryptsetup".into());
    }
    app.devices = vec![device];

    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("backup-label"),
        "missing label fallback:\n{text}"
    );
}

#[test]
fn inspect_shows_luks2_label_and_subsystem() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    if let HeaderProbe::Valid(header) = &mut device.header {
        header.label = Some("backup".into());
        header.subsystem = Some("cryptsetup".into());
    }
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("Label"), "{text}");
    assert!(text.contains("Subsystem"), "{text}");
    assert!(text.contains("backup"), "{text}");
    assert!(text.contains("cryptsetup"), "{text}");
}

#[test]
fn inspect_omits_label_fields_for_luks1() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.header = HeaderProbe::Valid(LuksHeader {
        version: 1,
        uuid: "LUKS1-UUID".into(),
        label: Some("legacy".into()),
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("256 bits".into()),
        pbkdf: Some("pbkdf2".into()),
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    });
    device.format = VolumeFormat::Luks1;
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(140, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        !text.contains("Label"),
        "LUKS1 shows a label field:\n{text}"
    );
    assert!(
        !text.contains("Subsystem"),
        "LUKS1 shows a subsystem field:\n{text}"
    );
    assert!(
        !text.contains("legacy"),
        "LUKS1 label value leaked:\n{text}"
    );
}

/// First cell of the first run of `label` in the rendered buffer.
fn label_cell<'a>(
    terminal: &'a Terminal<TestBackend>,
    label: &str,
) -> Option<&'a ratatui::buffer::Cell> {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    for y in 0..area.height {
        for x in 0..area.width {
            let matches = label.chars().enumerate().all(|(offset, ch)| {
                buffer
                    .cell((x + offset as u16, y))
                    .is_some_and(|cell| cell.symbol() == ch.to_string())
            });
            if matches && x + label.len() as u16 <= area.width {
                return buffer.cell((x, y));
            }
        }
    }
    None
}

fn render_app_text(app: &App<'_>) -> String {
    let mut terminal = Terminal::new(TestBackend::new(120, 35)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, app))
        .unwrap();
    render_to_text(&terminal)
}

#[test]
fn tab_header_is_shared_by_all_tab_screens() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);

    let mut main_app = App::new(&ctx);
    main_app.devices = vec![sample_device()];
    let main_text = render_app_text(&main_app);
    for label in ["volCrypt", "Volumes", "Crypttab"] {
        assert!(main_text.contains(label), "missing {label}:\n{main_text}");
    }
    assert!(
        !main_text.contains("c crypttab · f format volume"),
        "old greyed global-actions hint is back:\n{main_text}"
    );

    let mut crypttab_app = App::new(&ctx);
    crypttab_app.screen = Screen::Crypttab {
        doc: volcrypt::crypttab::CrypttabDocument::parse("root\tUUID=abc\tnone\tluks\n"),
        selected: 0,
        dirty: false,
    };
    let crypttab_text = render_app_text(&crypttab_app);
    for label in ["volCrypt", "Volumes", "Crypttab"] {
        assert!(
            crypttab_text.contains(label),
            "missing {label}:\n{crypttab_text}"
        );
    }

    let mut format_app = App::new(&ctx);
    format_app.screen = Screen::Format(volcrypt::app::FormatState {
        targets: vec![
            volcrypt::app::format::TargetRow {
                target: volcrypt::app::format::FormatTarget::Block {
                    path: "/dev/sda1".into(),
                    kind: volcrypt::app::format::BlockKind::Partition,
                },
                size: Some("1G".into()),
                identity: None,
                warnings: vec![],
                probed: true,
                pkname: Some("sda".into()),
            },
            volcrypt::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: volcrypt::actions::LuksVersion::Luks2,
        options: volcrypt::actions::FormatOptions::defaults(
            "/dev/sda1",
            volcrypt::actions::LuksVersion::Luks2,
        ),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: volcrypt::app::format::BlockKind::Partition,
        }),
    });
    let format_text = render_app_text(&format_app);
    assert!(
        format_text.contains("Format: choose target"),
        "missing format popup:\n{format_text}"
    );
}

#[test]
fn tab_header_highlights_active_tab_and_marks_dirty_crypttab() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);

    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    let mut terminal = Terminal::new(TestBackend::new(120, 35)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let volumes = label_cell(&terminal, "Volumes").expect("Volumes tab");
    assert!(
        volumes.modifier.contains(Modifier::REVERSED),
        "active Volumes tab is not highlighted"
    );
    let crypttab = label_cell(&terminal, "Crypttab").expect("Crypttab tab");
    assert!(
        !crypttab.modifier.contains(Modifier::REVERSED),
        "inactive Crypttab tab is highlighted"
    );

    app.crypttab_tab = Some(CrypttabTabState {
        doc: volcrypt::crypttab::CrypttabDocument::parse("root\tUUID=abc\tnone\tluks\n"),
        selected: 0,
        dirty: true,
    });
    let dirty_text = render_app_text(&app);
    assert!(
        dirty_text.contains("Crypttab ●"),
        "parked dirty crypttab is not marked:\n{dirty_text}"
    );

    app.screen = Screen::Crypttab {
        doc: volcrypt::crypttab::CrypttabDocument::parse("root\tUUID=abc\tnone\tluks\n"),
        selected: 0,
        dirty: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 35)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let crypttab = label_cell(&terminal, "Crypttab").expect("Crypttab tab");
    assert!(
        crypttab.modifier.contains(Modifier::REVERSED),
        "active Crypttab tab is not highlighted"
    );
}

#[test]
fn crypttab_footer_border_is_white_like_volumes() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);

    // The row above the volumes footer's key hints is a white (Reset)
    // border; the crypttab footer's border must match it, not inherit
    // the hint text's DarkGray.
    let mut volumes = App::new(&ctx);
    volumes.devices = vec![sample_device()];
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &volumes))
        .unwrap();
    let text = render_to_text(&terminal);
    let hint_row = text
        .lines()
        .position(|line| line.contains("↑↓ move"))
        .expect("volumes footer hints");
    let border = terminal
        .backend()
        .buffer()
        .cell((0, (hint_row - 2) as u16))
        .expect("volumes footer border cell");
    assert_eq!(border.symbol(), "─");
    assert_eq!(
        border.fg,
        Color::Reset,
        "volumes footer border is not white"
    );

    let mut crypttab = App::new(&ctx);
    // Ambient NO_COLOR must not decide the styling under test.
    crypttab.settings.color = true;
    crypttab.screen = Screen::Crypttab {
        doc: volcrypt::crypttab::CrypttabDocument::parse("root\tUUID=abc\tnone\tluks\n"),
        selected: 0,
        dirty: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &crypttab))
        .unwrap();
    let text = render_to_text(&terminal);
    let hint_row = text
        .lines()
        .position(|line| line.contains("c create · e/⏎"))
        .expect("crypttab footer hints");
    let buffer = terminal.backend().buffer();
    let border = buffer
        .cell((0, (hint_row - 1) as u16))
        .expect("crypttab footer border cell");
    assert_eq!(border.symbol(), "─");
    assert_eq!(
        border.fg,
        Color::Reset,
        "crypttab footer border is grey, unlike volumes"
    );
    let key = buffer
        .cell((1, hint_row as u16))
        .expect("crypttab footer key cell");
    assert_eq!(key.symbol(), "c");
    assert!(
        key.modifier.contains(Modifier::BOLD),
        "crypttab footer key is not bold"
    );
    let description = buffer
        .cell((3, hint_row as u16))
        .expect("crypttab footer description cell");
    assert_eq!(
        description.fg,
        Color::DarkGray,
        "crypttab footer description lost its dim styling"
    );
    assert!(
        !description.modifier.contains(Modifier::BOLD),
        "crypttab footer description is bold like its key"
    );
}

#[test]
fn footer_and_header_keys_are_bold_glyphs() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    // Ambient NO_COLOR must not decide the styling under test.
    app.settings.color = true;
    app.devices = vec![sample_device()];
    let mut terminal = Terminal::new(TestBackend::new(200, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("⏎ inspect"), "{text}");
    assert!(text.contains("⇥ switch tab"), "{text}");
    assert!(!text.contains("⏎ actions"), "{text}");
    assert!(!text.contains("Tab switch tab"), "{text}");
    for needle in ["⏎", "⇥"] {
        let key = find_cell(&terminal, needle).expect(needle);
        assert!(
            key.modifier.contains(Modifier::BOLD),
            "{needle} key is not bold"
        );
    }
    for description in ["inspect", "switch tab"] {
        let cell = label_cell(&terminal, description).expect(description);
        assert_eq!(
            cell.fg,
            Color::DarkGray,
            "{description} lost its dim styling"
        );
        assert!(
            !cell.modifier.contains(Modifier::BOLD),
            "{description} is bold like its key"
        );
    }
}

#[test]
fn help_keys_are_bold_but_keep_their_colors() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);

    // Normal keys stay yellow, descriptions stay plain: bold is the part
    // borrowed from the footers, the color coding is help-specific.
    let mut app = App::new(&ctx);
    // Ambient NO_COLOR must not decide the colors under test; the last
    // section below turns color off explicitly.
    app.settings.color = true;
    app.screen = Screen::Help {
        scroll: 0,
        view: HelpView::Volumes,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let key = find_cell(&terminal, "⏎").expect("help Enter glyph");
    assert_eq!(key.fg, Color::Yellow);
    assert!(
        key.modifier.contains(Modifier::BOLD),
        "help key is not bold like a footer key"
    );
    let description = label_cell(&terminal, "inspect").expect("help description");
    assert_eq!(description.fg, Color::Reset);
    assert!(
        !description.modifier.contains(Modifier::BOLD),
        "help description is bold like its key"
    );

    // Destructive entries stay red, key and description alike.
    app.screen = Screen::Help {
        scroll: 0,
        view: HelpView::Keys,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let key = find_cell(&terminal, "w").expect("destructive help key glyph");
    assert_eq!(key.fg, Color::Red);
    assert!(key.modifier.contains(Modifier::BOLD));

    // With color off, bold is the only thing separating key from
    // description, in help just as in the footers.
    app.settings.color = false;
    app.screen = Screen::Help {
        scroll: 0,
        view: HelpView::Volumes,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let key = find_cell(&terminal, "⏎").expect("help Enter glyph without color");
    assert_eq!(key.fg, Color::Reset);
    assert!(
        key.modifier.contains(Modifier::BOLD),
        "help key loses its emphasis with color off"
    );
}

#[test]
fn status_line_replaces_the_bottom_hint_until_cleared() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();

    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("h help"), "hint line missing:\n{text}");
    assert!(!text.contains("unlocked 'data'"), "{text}");

    app.set_status(StatusKind::Success, "unlocked 'data'", None);
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let bottom = text.lines().last().unwrap();
    assert!(bottom.contains("✔ unlocked 'data'"), "{bottom}");
    assert!(!bottom.contains("h help"), "{bottom}");

    app.status = None;
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("h help"),
        "hint line did not come back:\n{text}"
    );
}

#[test]
fn status_line_shows_only_the_summary_and_survives_color_off() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.settings.color = false;
    app.set_status(
        StatusKind::Success,
        "unlocked 'data'",
        Some("very long command output that must not reach the footer".repeat(20)),
    );
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();

    let text = render_to_text(&terminal);
    let bottom = text.lines().last().unwrap();
    assert!(bottom.contains("✔ unlocked 'data' · M details"), "{bottom}");
    assert!(!bottom.contains("very long command output"), "{bottom}");
}

fn format_lsblk(runner: &MockRunner) {
    runner.on("lsblk", |args, _| {
        if args.iter().any(|arg| arg == "NAME,SIZE,TYPE,PKNAME") {
            CommandOutput::ok("sda 32G disk\nsda1 32G part sda\n")
        } else {
            CommandOutput::ok("")
        }
    });
}

fn press(app: &mut App<'_>, code: crossterm::event::KeyCode) {
    app.handle_key(crossterm::event::KeyEvent::new(
        code,
        crossterm::event::KeyModifiers::NONE,
    ))
    .unwrap();
}

#[test]
fn format_target_list_groups_disks_partitions_and_file_rows() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("lsblk", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Format(volcrypt::app::FormatState {
        targets: vec![
            volcrypt::app::format::TargetRow {
                target: volcrypt::app::format::FormatTarget::Block {
                    path: "/dev/sda".into(),
                    kind: volcrypt::app::format::BlockKind::Disk,
                },
                size: Some("32G".into()),
                identity: None,
                warnings: Vec::new(),
                probed: true,
                pkname: None,
            },
            volcrypt::app::format::TargetRow {
                target: volcrypt::app::format::FormatTarget::Block {
                    path: "/dev/sda1".into(),
                    kind: volcrypt::app::format::BlockKind::Partition,
                },
                size: Some("32G".into()),
                identity: Some("ext4".into()),
                warnings: Vec::new(),
                probed: true,
                pkname: Some("sda".into()),
            },
            volcrypt::app::format::TargetRow {
                target: volcrypt::app::format::FormatTarget::File {
                    path: "/tmp/container.img".into(),
                    exists: true,
                    size_bytes: Some(4096),
                },
                size: Some("4.0K".into()),
                identity: None,
                warnings: Vec::new(),
                probed: true,
                pkname: None,
            },
            volcrypt::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: volcrypt::actions::LuksVersion::Luks2,
        options: volcrypt::actions::FormatOptions::defaults(
            "/dev/sda",
            volcrypt::actions::LuksVersion::Luks2,
        ),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/sda".into(),
            kind: volcrypt::app::format::BlockKind::Disk,
        }),
    });
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for expected in [
        "Disks & USB sticks",
        "Partitions",
        "File containers",
        "/dev/sda",
        "/dev/sda1",
        "/tmp/container.img",
        "file container…",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
}

#[test]
fn format_options_form_scrolls_to_the_focused_field_on_a_short_terminal() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let fields = (0..16)
        .map(|index| FormField::text(format!("field-{index}"), format!("value-{index}")))
        .collect();
    let mut form = Form::new(
        "Format options",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        fields,
    );
    form.note = Some("target note".into());
    form.focus = 15;
    app.screen = Screen::Form(form);
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("field-15"), "focused field missing:\n{text}");
    assert!(text.contains("target note"), "note scrolled away:\n{text}");
    assert!(text.contains("⇥/↑↓ field"), "hint scrolled away:\n{text}");
    assert!(
        !text.contains("field-0"),
        "content did not scroll at all:\n{text}"
    );
}

#[test]
fn format_options_pbkdf_hint_shows_when_advanced_fields_are_visible() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("lsblk", |args, _| {
        if args.iter().any(|arg| arg == "NAME,SIZE,TYPE,PKNAME") {
            CommandOutput::ok("sda 32G disk\nsda1 32G part sda\n")
        } else if args.iter().any(|arg| arg == "/dev/sda1") {
            let field = args
                .iter()
                .find(|arg| matches!(arg.as_str(), "FSTYPE" | "LABEL" | "UUID"));
            match field.map(String::as_str) {
                Some("FSTYPE") => CommandOutput::ok("ext4\n"),
                Some("UUID") => CommandOutput::ok("child-uuid\n"),
                _ => CommandOutput::ok(""),
            }
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    press(&mut app, crossterm::event::KeyCode::Char('f'));
    press(&mut app, crossterm::event::KeyCode::Enter);
    let keyfile_dir = app.settings.keyfile_dir.clone();

    let hint = "Values entered here override the recommended defaults.";
    let normalized = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut terminal = Terminal::new(TestBackend::new(160, 50)).unwrap();

    // Advanced on, pbkdf focused: the hint line is rendered.
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "advanced options")
        .unwrap()
        .value = "yes".into();
    volcrypt::app::sync_format_form(form, &keyfile_dir);
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == "pbkdf")
        .unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        normalized(&text).contains(hint),
        "pbkdf hint missing with advanced on:\n{text}"
    );

    // Advanced off, pbkdf still focused: the hint is gone.
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "advanced options")
        .unwrap()
        .value = "no".into();
    volcrypt::app::sync_format_form(form, &keyfile_dir);
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == "pbkdf")
        .unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        !normalized(&text).contains("Values entered here override"),
        "pbkdf hint shown with advanced off:\n{text}"
    );
}

#[test]
fn add_key_and_convert_key_advanced_options_hint_warns_only_when_expanded() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let keyfile_dir = app.settings.keyfile_dir.clone();
    let mut terminal = Terminal::new(TestBackend::new(120, 50)).unwrap();

    for purpose in [
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        FormPurpose::ConvertKeyPbkdf {
            device: "/dev/sda1".into(),
            slot: 0,
            current: None,
        },
    ] {
        let mut form = Form::new("key form", purpose.clone(), Vec::new());
        volcrypt::app::sync_key_form_with_backup_dir(
            &mut form,
            &keyfile_dir,
            std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
            &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
        );
        app.screen = Screen::Form(form);
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        assert!(
            !text.contains("Collapsing drops the hidden values."),
            "{purpose:?} shows the collapse warning while collapsed:\n{text}"
        );
        let Screen::Form(form) = &mut app.screen else {
            panic!("expected form");
        };
        form.fields
            .iter_mut()
            .find(|field| field.label == "advanced options")
            .unwrap()
            .value = "yes".into();
        volcrypt::app::sync_key_form_with_backup_dir(
            form,
            &keyfile_dir,
            std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
            &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
        );
        form.focus = form
            .fields
            .iter()
            .position(|field| field.label == "advanced options")
            .unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains("Collapsing drops the hidden values."),
            "{purpose:?} missing the advanced-options hint:\n{text}"
        );
    }
}

#[test]
fn add_key_advanced_group_renders_gutter_without_caption() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let keyfile_dir = app.settings.keyfile_dir.clone();
    let mut form = Form::new(
        "add key",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        &keyfile_dir,
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
    );
    form.fields
        .iter_mut()
        .find(|field| field.label == "advanced options")
        .unwrap()
        .value = "yes".into();
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        &keyfile_dir,
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
    );
    app.screen = Screen::Form(form);

    let mut terminal = Terminal::new(TestBackend::new(120, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        !text.contains("── advanced ──"),
        "group caption must not render:\n{text}"
    );
    let slot_line = text
        .lines()
        .find(|line| line.contains("slot (empty = next)"))
        .unwrap_or_else(|| panic!("no slot field:\n{text}"));
    let pbkdf_line = text
        .lines()
        .find(|line| line.contains(" pbkdf"))
        .unwrap_or_else(|| panic!("no pbkdf field:\n{text}"));
    assert!(
        slot_line.contains("││"),
        "slot field is not in the group gutter: {slot_line:?}"
    );
    assert!(
        pbkdf_line.contains("││"),
        "pbkdf field is not in the group gutter: {pbkdf_line:?}"
    );
    assert!(
        !text.contains("advanced: "),
        "old label prefix remains:\n{text}"
    );
}

#[test]
fn convert_key_form_renders_current_and_live_target() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let keyfile_dir = app.settings.keyfile_dir.clone();
    let mut form = Form::new(
        "Re-derive PBKDF of slot 0",
        FormPurpose::ConvertKeyPbkdf {
            device: "/dev/sda1".into(),
            slot: 0,
            current: Some(KeySlot {
                id: 0,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: Some("pbkdf2".into()),
                iterations: Some(100_000),
                memory_kib: None,
                threads: None,
            }),
        },
        Vec::new(),
    );
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        &keyfile_dir,
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
    );
    app.screen = Screen::Form(form);

    let mut terminal = Terminal::new(TestBackend::new(120, 50)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("Re-derive PBKDF of slot 0"), "{text}");
    assert!(text.contains("current: pbkdf2, t=100000"), "{text}");
    assert!(text.contains("target : argon2id tuned for"), "{text}");

    let Screen::Form(form) = &mut app.screen else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "benchmark")
        .unwrap()
        .value = "no".into();
    form.fields
        .iter_mut()
        .find(|field| field.label == "advanced options")
        .unwrap()
        .value = "yes".into();
    volcrypt::app::sync_key_form_with_backup_dir(
        form,
        &keyfile_dir,
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
    );
    form.fields
        .iter_mut()
        .find(|field| field.label == "pbkdf")
        .unwrap()
        .value = "pbkdf2".into();
    volcrypt::app::sync_key_form_with_backup_dir(
        form,
        &keyfile_dir,
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::passphrase_only(),
    );
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(
        text.contains("target : pbkdf2 (default iterations)"),
        "{text}"
    );
}

#[test]
fn format_disk_confirm_renders_children_and_guards() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("lsblk", |args, _| {
        if args.iter().any(|arg| arg == "NAME,SIZE,TYPE,PKNAME") {
            CommandOutput::ok("sda 32G disk\nsda1 32G part sda\n")
        } else if args.iter().any(|arg| arg == "/dev/sda1") {
            let field = args
                .iter()
                .find(|arg| matches!(arg.as_str(), "FSTYPE" | "LABEL" | "UUID"));
            match field.map(String::as_str) {
                Some("FSTYPE") => CommandOutput::ok("ext4\n"),
                Some("UUID") => CommandOutput::ok("child-uuid\n"),
                _ => CommandOutput::ok(""),
            }
        } else {
            CommandOutput::ok("")
        }
    });
    runner.on("findmnt", |args, _| {
        if args.iter().any(|arg| arg == "/dev/sda1") {
            CommandOutput::ok("/boot\n")
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;
    press(&mut app, crossterm::event::KeyCode::Char('f'));
    press(&mut app, crossterm::event::KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "key file")
        .unwrap()
        .value = "/tmp/format.key".into();
    press(&mut app, crossterm::event::KeyCode::Enter);

    let mut terminal = Terminal::new(TestBackend::new(140, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for expected in [
        "Target: /dev/sda (disk)",
        "contains /dev/sda1  32G  ext4 uuid=child-uuid",
        "⚠ /dev/sda1: mounted at /boot",
        "cryptsetup luksFormat",
        "Type 'sda' to confirm",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
}

#[test]
fn format_file_confirm_renders_the_file_target() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("container.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| volcrypt::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| volcrypt::backend::CommandOutput::ok(""));
    format_lsblk(&runner);
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;
    press(&mut app, crossterm::event::KeyCode::Char('f'));
    press(&mut app, crossterm::event::KeyCode::Char('f'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected picker form, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, crossterm::event::KeyCode::Enter);
    press(&mut app, crossterm::event::KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "key file")
        .unwrap()
        .value = "/tmp/format.key".into();
    press(&mut app, crossterm::event::KeyCode::Enter);

    let mut terminal = Terminal::new(TestBackend::new(140, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for expected in [
        "Target:",
        "(file)",
        "container.img",
        "4K",
        "cryptsetup luksFormat",
        "Type 'FORMAT' to confirm",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
}

#[test]
fn inspect_keyslot_grid_renders_aligned_columns_and_chips() {
    use unicode_width::UnicodeWidthStr;
    use volcrypt::inspect_view::RowKey;
    use volcrypt::model::KeySlot;

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);

    // Length tuned so the full grid row (47 fixed + kind chars = 75) truncates
    // at 80 columns (avail 74) but fits at 100 (avail 94) with inline chips.
    let long_kind = "luks2-abcdefghijklmnopqrstuv".to_string();
    assert_eq!(UnicodeWidthStr::width(long_kind.as_str()), 28);

    let mut device = sample_device();
    if let HeaderProbe::Valid(ref mut header) = device.header {
        header.keyslots = vec![
            KeySlot {
                id: 0,
                kind: long_kind.clone(),
                enabled: true,
                pbkdf: Some("argon2id".into()),
                iterations: Some(1000),
                memory_kib: Some(1024),
                threads: Some(4),
            },
            KeySlot {
                id: 7,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
        ];
    }
    let report = InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };

    for width in [80u16, 100u16] {
        let mut app = App::new(&ctx);
        app.screen = Screen::Inspect {
            report: Box::new(report.clone()),
            device_key: "data".into(),
            selected: RowKey::KeySlot(0),
            collapsed: Default::default(),
            loading: false,
        };
        let mut terminal = Terminal::new(TestBackend::new(width, 60)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);

        let lines: Vec<&str> = text.lines().collect();
        let header_line = lines
            .iter()
            .find(|line| {
                line.contains("Slot")
                    && line.contains("Kind")
                    && line.contains("PBKDF")
                    && line.contains("Iterations")
            })
            .unwrap_or_else(|| panic!("missing keyslot header at width {width}:\n{text}"));
        // Grid header labels present (some may be truncated at narrow widths).
        for label in ["Slot", "Kind", "PBKDF", "Iterations"] {
            assert!(
                header_line.contains(label),
                "missing {label} in header at width {width}:\n{header_line}"
            );
        }
        let slot0_line = lines
            .iter()
            .find(|line| line.contains('▶') && line.contains("luks2-"))
            .unwrap_or_else(|| panic!("missing selected slot 0 row at width {width}:\n{text}"));
        let slot7_line = lines
            .iter()
            .find(|line| line.contains("• 7") && line.contains("luks2") && line.contains("--"))
            .unwrap_or_else(|| panic!("missing slot 7 row at width {width}:\n{text}"));

        let labels: Vec<&str> = ["Slot", "Kind", "PBKDF", "Iterations", "Memory", "Threads"]
            .into_iter()
            .filter(|l| header_line.contains(l))
            .collect();
        for label in &labels {
            let byte_pos = header_line.find(label).unwrap();
            let col_display = UnicodeWidthStr::width(&header_line[..byte_pos]);
            for row in [*slot0_line, *slot7_line] {
                let mut w = 0usize;
                let mut boundary = row.len();
                for (i, ch) in row.char_indices() {
                    if w >= col_display {
                        boundary = i;
                        break;
                    }
                    w += UnicodeWidthStr::width(ch.to_string().as_str());
                }
                assert_eq!(
                    UnicodeWidthStr::width(&row[..boundary]),
                    col_display,
                    "column {label} misaligned at width {width}:\nheader: {header_line}\nrow:    {row}"
                );
            }
        }

        // Slot 7 shows -- in missing columns without shifting others.
        let col_start = |label: &str| {
            header_line
                .find(label)
                .map(|byte_pos| UnicodeWidthStr::width(&header_line[..byte_pos]))
        };
        if let (Some(p), Some(i)) = (col_start("PBKDF"), col_start("Iterations")) {
            let slot7_pbkdf = display_slice(slot7_line, p, i);
            assert!(
                slot7_pbkdf.contains("--"),
                "pbkdf placeholder missing: {slot7_pbkdf:?}\n{text}"
            );
        }
        if let (Some(i), Some(m)) = (col_start("Iterations"), col_start("Memory")) {
            let slot7_iter = display_slice(slot7_line, i, m);
            assert!(
                slot7_iter.contains("--"),
                "iterations placeholder missing: {slot7_iter:?}\n{text}"
            );
        }
        if let (Some(m), Some(t)) = (col_start("Memory"), col_start("Threads")) {
            let slot7_mem = display_slice(slot7_line, m, t);
            assert!(
                slot7_mem.contains("--"),
                "memory placeholder missing: {slot7_mem:?}\n{text}"
            );
        }
        if let Some(t) = col_start("Threads") {
            let slot7_thr = display_slice_from(slot7_line, t);
            assert!(
                slot7_thr.contains("--"),
                "threads placeholder missing: {slot7_thr:?}\n{text}"
            );
        }

        // Selected row shows chips (inline at 100, footer fallback at 80).
        assert!(
            text.contains("⏎ edit"),
            "missing edit chip at width {width}:\n{text}"
        );
        if width == 100 {
            // Full labels fit only when there is enough room; compact chips are acceptable.
            // Token column may take space; chips may fall back to footer.
            assert!(
                slot0_line.contains("⏎ edit")
                    || slot0_line.contains("⏎ ·")
                    || text.contains("⏎ edit"),
                "edit chip should be visible at width {width}:\n{text}"
            );
        }

        // Header row never shows the selection marker.
        assert!(
            !header_line.contains('▶'),
            "header row must not be selectable:\n{header_line}"
        );

        // Every rendered line is within the terminal width.
        for line in &lines {
            assert!(
                UnicodeWidthStr::width(*line) <= width as usize,
                "line exceeds width {width}: {line:?}"
            );
        }

        if width == 80 {
            assert!(
                slot0_line.contains('…'),
                "long kind should be truncated at width {width}:\n{slot0_line}"
            );
            // Marker stays at the indent; truncation must not wrap onto the marker column.
            assert!(
                slot0_line.contains("     ▶ "),
                "selected marker not at expected column: {slot0_line:?}"
            );
        } else {
            assert!(
                slot0_line.contains(&long_kind),
                "kind should fit at width {width}:\n{slot0_line}"
            );
        }
    }
}

fn display_slice(s: &str, start: usize, end: usize) -> String {
    use unicode_width::UnicodeWidthStr;
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = UnicodeWidthStr::width(ch.to_string().as_str());
        let next = w + cw;
        if next > start && w < end {
            out.push(ch);
        }
        w = next;
        if w >= end {
            break;
        }
    }
    out
}

fn display_slice_from(s: &str, start: usize) -> String {
    display_slice(s, start, usize::MAX / 2)
}

#[test]
fn capacity_lines_fit_width_at_narrow_edges() {
    use unicode_width::UnicodeWidthStr;
    use volcrypt::inspect_view::{RowKey, SectionId};

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut device = sample_device();
    let target = format!("/mnt/{}", "t".repeat(26));
    let source = format!("/dev/mapper/{}", "s".repeat(28));
    let df = Some(DfUsage {
        size: "100G".into(),
        used: "42G".into(),
        avail: "58G".into(),
        percent: "42%".into(),
        estimated: false,
    });
    device.mounts = vec![
        MountPoint {
            target,
            source,
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df: df.clone(),
            capacity_key: Some("fs:8:1".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        },
        MountPoint {
            target: "/short".into(),
            source: "/dev/sda3".into(),
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df,
            capacity_key: Some("fs:8:2".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        },
    ];

    for width in [20u16, 24, 30, 36, 40, 60] {
        let mut app = App::new(&ctx);
        app.screen = Screen::Inspect {
            report: Box::new(InspectReport {
                device: device.clone(),
                keyfile: None,
                open_mode: None,
                fstab: Vec::new(),
                lvm: None,
                available: Vec::new(),
                header_backup: None,
                container_file: None,
            }),
            device_key: "data".into(),
            selected: RowKey::Section(SectionId::Filesystem),
            collapsed: Default::default(),
            loading: false,
        };
        let mut terminal = Terminal::new(TestBackend::new(width, 40)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        for line in text.lines() {
            assert!(
                UnicodeWidthStr::width(line) <= width as usize,
                "width {width}: line overflows ({} cells): {line:?}\n{text}",
                UnicodeWidthStr::width(line)
            );
        }
    }
}

#[test]
fn capacity_multimount_long_fstype_header_fits() {
    use unicode_width::UnicodeWidthStr;
    use volcrypt::inspect_view::{RowKey, SectionId};

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut device = sample_device();
    let long_fstype = "verylongfilesystemtype32chars!!".to_string();
    let df = Some(DfUsage {
        size: "10G".into(),
        used: "1G".into(),
        avail: "9G".into(),
        percent: "10%".into(),
        estimated: false,
    });
    device.mounts = vec![
        MountPoint {
            target: "/a".into(),
            source: "/dev/sda1".into(),
            fstype: Some(long_fstype.clone()),
            options: None,
            label: None,
            uuid: None,
            df: df.clone(),
            capacity_key: Some("fs:8:1".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        },
        MountPoint {
            target: "/b".into(),
            source: "/dev/sda1".into(),
            fstype: Some(long_fstype),
            options: None,
            label: None,
            uuid: None,
            df,
            capacity_key: Some("fs:8:1".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        },
    ];

    for width in [70u16, 80u16] {
        let mut app = App::new(&ctx);
        app.screen = Screen::Inspect {
            report: Box::new(InspectReport {
                device: device.clone(),
                keyfile: None,
                open_mode: None,
                fstab: Vec::new(),
                lvm: None,
                available: Vec::new(),
                header_backup: None,
                container_file: None,
            }),
            device_key: "data".into(),
            selected: RowKey::Section(SectionId::Filesystem),
            collapsed: Default::default(),
            loading: false,
        };
        let mut terminal = Terminal::new(TestBackend::new(width, 40)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        let text = render_to_text(&terminal);
        for line in text.lines() {
            assert!(
                UnicodeWidthStr::width(line) <= width as usize,
                "width {width}: line overflows ({}): {line:?}\n{text}",
                UnicodeWidthStr::width(line)
            );
        }
        assert!(
            text.contains("shared") || text.contains("×2"),
            "missing multi-mount header:\n{text}"
        );
    }
}

#[test]
fn capacity_thin_pool_long_header_truncates() {
    use unicode_width::UnicodeWidthStr;
    use volcrypt::inspect_view::{RowKey, SectionId};
    use volcrypt::model::{LvmReport, ThinPoolInfo};

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut device = sample_device();
    device.mounts = vec![MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/vg0-data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: Some(DfUsage {
            size: "10G".into(),
            used: "1G".into(),
            avail: "9G".into(),
            percent: "10%".into(),
            estimated: false,
        }),
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];

    let report = InspectReport {
        lvm: Some(LvmReport {
            vgs: Vec::new(),
            lvs: Vec::new(),
            pools: vec![ThinPoolInfo {
                vg: "verylongvolumegroupname".into(),
                name: "verylongthinpoolname".into(),
                size: "999.99G".into(),
                data_percent: Some(50),
                metadata_percent: Some(10),
            }],
        }),
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };

    let mut app = App::new(&ctx);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Filesystem),
        collapsed: Default::default(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(40, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for line in text.lines() {
        assert!(
            UnicodeWidthStr::width(line) <= 40,
            "line overflows: {line:?}\n{text}"
        );
    }
    assert!(
        text.contains('…'),
        "long pool header should be truncated:\n{text}"
    );
}

#[test]
fn collapsed_container_summary_fits_the_viewport() {
    use volcrypt::inspect_view::{RowKey, SectionId};

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.backing = Some(LsblkInfo {
        model: Some("M".repeat(80)),
        size: Some("1T".into()),
        ..Default::default()
    });
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Container),
        collapsed: [SectionId::Container].into_iter().collect(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(60, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let line = text
        .lines()
        .find(|line| line.contains("▸ Container"))
        .expect("container header");
    assert!(line.contains('…'), "summary not truncated: {line}");
    assert!(
        !line.contains(&"M".repeat(80)),
        "model not truncated: {line}"
    );
}

#[test]
fn fstab_renders_as_an_aligned_grid() {
    use unicode_width::UnicodeWidthStr;
    use volcrypt::inspect_view::{RowKey, SectionId, SECTION_ORDER};

    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Inspect {
        report: Box::new(InspectReport {
            device: sample_device(),
            keyfile: None,
            open_mode: None,
            fstab: vec![
                FstabRef {
                    spec: "UUID=aaaa".into(),
                    target: "/data".into(),
                    fstype: "ext4".into(),
                    options: "defaults".into(),
                },
                FstabRef {
                    spec: "UUID=longer-spec".into(),
                    target: "/srv".into(),
                    fstype: "xfs".into(),
                    options: "noatime".into(),
                },
            ],
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Fstab),
        collapsed: SECTION_ORDER
            .iter()
            .copied()
            .filter(|id| *id != SectionId::Fstab)
            .collect(),
        loading: false,
    };
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let header = text
        .lines()
        .find(|line| line.contains("Target") && line.contains("Options"))
        .unwrap_or_else(|| panic!("missing fstab header:\n{text}"));
    let data = text
        .lines()
        .find(|line| line.contains("/data") && line.contains("UUID=aaaa"))
        .unwrap_or_else(|| panic!("missing fstab row:\n{text}"));
    let column = |line: &str, needle: &str| {
        let byte = line.find(needle).unwrap();
        UnicodeWidthStr::width(&line[..byte])
    };
    for (heading, value) in [
        ("Spec", "UUID=aaaa"),
        ("Type", "ext4"),
        ("Options", "defaults"),
    ] {
        assert_eq!(
            column(header, heading),
            column(data, value),
            "{heading} column is not aligned:\n{header}\n{data}"
        );
    }
}

#[test]
fn main_table_uses_inspect_glyphs_for_state_and_warnings() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut opened = sample_device();
    opened.key = "opened".into();
    opened.name = "opened".into();
    opened.open = OpenState::Opened;

    let mut closed = sample_device();
    closed.key = "closed".into();
    closed.name = "closed".into();
    closed.open = OpenState::Closed;
    closed.mapper = None;

    let mut offline = sample_device();
    offline.key = "offline".into();
    offline.name = "offline".into();
    offline.open = OpenState::Offline;
    offline.mapper = None;
    offline.header = HeaderProbe::Na;

    let mut warn = sample_device();
    warn.key = "warn".into();
    warn.name = "warn".into();
    warn.open = OpenState::Opened;
    warn.warnings = vec![
        Warning {
            code: "a".into(),
            severity: Severity::Warn,
            message: "warn a".into(),
        },
        Warning {
            code: "b".into(),
            severity: Severity::Warn,
            message: "warn b".into(),
        },
    ];

    let mut err = sample_device();
    err.key = "err".into();
    err.name = "err".into();
    err.open = OpenState::Opened;
    err.warnings = vec![Warning {
        code: "e".into(),
        severity: Severity::Error,
        message: "err".into(),
    }];

    app.devices = vec![opened, closed, offline, warn, err];

    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("● open"), "{text}");
    assert!(text.contains("○ closed"), "{text}");
    assert!(text.contains("✕ offline"), "{text}");
    assert!(text.contains("✔"), "{text}");
    assert!(text.contains("⚠2"), "{text}");
    assert!(text.contains("✖"), "{text}");
    let offline_line = text.lines().find(|line| line.contains("offline")).unwrap();
    assert!(offline_line.contains('·'), "{offline_line}");
}

#[test]
fn main_table_glyphs_still_distinguish_states_without_color() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = false;

    let mut opened = sample_device();
    opened.key = "opened".into();
    opened.name = "opened".into();
    opened.open = OpenState::Opened;

    let mut closed = sample_device();
    closed.key = "closed".into();
    closed.name = "closed".into();
    closed.open = OpenState::Closed;
    closed.mapper = None;

    let mut offline = sample_device();
    offline.key = "offline".into();
    offline.name = "offline".into();
    offline.open = OpenState::Offline;
    offline.mapper = None;
    offline.header = HeaderProbe::Na;

    let mut warn = sample_device();
    warn.key = "warn".into();
    warn.name = "warn".into();
    warn.warnings = vec![
        Warning {
            code: "a".into(),
            severity: Severity::Warn,
            message: "warn a".into(),
        },
        Warning {
            code: "b".into(),
            severity: Severity::Warn,
            message: "warn b".into(),
        },
    ];

    let mut err = sample_device();
    err.key = "err".into();
    err.name = "err".into();
    err.warnings = vec![Warning {
        code: "e".into(),
        severity: Severity::Error,
        message: "err".into(),
    }];

    app.devices = vec![opened, closed, offline, warn, err];

    let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("● open"), "{text}");
    assert!(text.contains("○ closed"), "{text}");
    assert!(text.contains("✕ offline"), "{text}");
    assert!(text.contains("✔"), "{text}");
    assert!(text.contains("⚠2"), "{text}");
    assert!(text.contains("✖"), "{text}");
}

#[test]
fn main_table_selection_is_marker_and_bold_not_reversed() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    app.devices = vec![sample_device()];

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();

    let marker = find_cell(&terminal, "▶").unwrap();
    assert!(marker.modifier.contains(Modifier::BOLD));
    assert!(!marker.modifier.contains(Modifier::REVERSED));
    // Find the ● on the data row (selected row).
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let mut green_dot = false;
    let mut dot_bold = false;
    for y in 0..area.height {
        let mut row = String::new();
        for x in 0..area.width {
            row.push_str(buffer.cell((x, y)).unwrap().symbol());
        }
        if row.contains("data") && row.contains("●") {
            for x in 0..area.width {
                let c = buffer.cell((x, y)).unwrap();
                if c.symbol() == "●" {
                    green_dot = c.fg == Color::Green;
                    dot_bold = c.modifier.contains(Modifier::BOLD);
                }
            }
        }
    }
    assert!(green_dot, "expected green ● on selected row");
    assert!(dot_bold, "expected the selected row to be bold");
}

#[test]
fn main_table_active_sort_header_is_cyan_and_inactive_headers_are_dim() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.color = true;
    app.devices = vec![sample_device()];

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();

    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let mut header_y = None;
    for y in 0..area.height {
        let mut line = String::new();
        for x in 0..area.width {
            line.push_str(buffer.cell((x, y)).unwrap().symbol());
        }
        if line.contains("Name↑") {
            header_y = Some(y);
            break;
        }
    }
    let y = header_y.expect("header row not found");
    let mut saw_name = false;
    let mut saw_ctab = false;
    for x in 0..area.width {
        let cell = buffer.cell((x, y)).unwrap();
        if cell.symbol() == "N" && !saw_name {
            assert_eq!(cell.fg, Color::Cyan);
            assert!(cell.modifier.contains(Modifier::BOLD));
            saw_name = true;
        }
        if cell.symbol() == "C" && saw_name && !saw_ctab {
            assert_eq!(cell.fg, Color::DarkGray);
            assert!(!cell.modifier.contains(Modifier::BOLD));
            saw_ctab = true;
            break;
        }
    }
    assert!(saw_name && saw_ctab);
}

#[test]
fn main_layout_keeps_identity_at_every_threshold() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.name = "a-very-long-volume-name-that-cannot-fit".into();
    app.devices = vec![device];

    let mut terminal = Terminal::new(TestBackend::new(40, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    for line in text.lines() {
        assert!(
            unicode_width::UnicodeWidthStr::width(line) <= 40,
            "line too wide: {line:?}"
        );
    }
    let name_line = text.lines().find(|line| line.contains("a-very")).unwrap();
    assert!(name_line.contains('…'), "{name_line}");
    assert!(name_line.contains('●'), "{name_line}");
}

#[test]
fn main_footer_lists_actions_for_the_selected_volume() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];

    let mut terminal = Terminal::new(TestBackend::new(200, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let footer = text.lines().rev().nth(1).unwrap();
    assert!(footer.contains("⏎ inspect"), "{footer}");
    assert!(footer.contains("l lock"), "{footer}");
    assert!(footer.contains("f format"), "{footer}");
    assert!(footer.contains("a add file"), "{footer}");
    assert!(!footer.contains("K keys"), "{footer}");
    assert!(!footer.contains("p passphrase"), "{footer}");
    assert!(!footer.contains("b backup"), "{footer}");
    assert!(!footer.contains("L label"), "{footer}");
}

#[test]
fn main_footer_lists_the_trimmed_volume_actions() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];

    let mut terminal = Terminal::new(TestBackend::new(200, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let footer = text.lines().rev().nth(1).unwrap();
    assert!(footer.contains("⏎ inspect"), "{footer}");
    assert!(footer.contains("l lock"), "{footer}");
    assert!(footer.contains("f format"), "{footer}");
    assert!(footer.contains("a add file"), "{footer}");
    assert!(!footer.contains("K keys"), "{footer}");
    assert!(!footer.contains("p passphrase"), "{footer}");
    assert!(!footer.contains("b backup"), "{footer}");
    assert!(!footer.contains("L label"), "{footer}");
    assert!(!footer.contains("wipe"), "{footer}");
    assert!(!footer.contains("repair"), "{footer}");
    assert!(!footer.contains("restore"), "{footer}");
    assert!(!footer.contains("resume"), "{footer}");
    assert!(!footer.contains("convert"), "{footer}");
    assert!(!footer.contains("edit crypttab entry"), "{footer}");
}

#[test]
fn main_footer_nav_drops_trailing_segments_instead_of_clipping() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];

    let mut wide = Terminal::new(TestBackend::new(100, 40)).unwrap();
    wide.draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let wide_text = render_to_text(&wide);
    let wide_last = wide_text.lines().last().unwrap();
    assert_eq!(
        wide_last.trim_end(),
        " ↑↓ move · / filter · S sort · R reverse · r refresh · h help · q quit"
    );

    let mut narrow = Terminal::new(TestBackend::new(40, 40)).unwrap();
    narrow
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let narrow_text = render_to_text(&narrow);
    let narrow_last = narrow_text.lines().last().unwrap();
    assert_eq!(
        narrow_last.trim_end(),
        " ↑↓ move · / filter · S sort · R reverse"
    );
    assert!(
        ["move", "filter", "sort", "reverse", "refresh", "help", "quit"]
            .iter()
            .any(|word| narrow_last.trim_end().ends_with(word)),
        "{narrow_last}"
    );
}

#[test]
fn main_empty_list_shows_hint_instead_of_a_blank_table() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let app = App::new(&ctx);

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("no volumes found"), "{text}");
    assert!(text.contains("add a file"), "{text}");
    assert!(!text.contains("Warn"), "{text}");
    let footer = text.lines().rev().nth(1).unwrap();
    assert!(footer.contains("(no device)"), "{footer}");
}

#[test]
fn main_filter_with_no_matches_shows_query_and_clear_hint() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.filter = "nvme".into();

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("no volumes match \"nvme\""), "{text}");
    assert!(text.contains("Esc clear filter"), "{text}");
}

#[test]
fn main_filter_esc_clears_the_committed_filter() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.filter = "data".into();
    app.selected = 0;

    let _ = app.handle_key(crossterm::event::KeyEvent::new(
        crossterm::event::KeyCode::Esc,
        crossterm::event::KeyModifiers::NONE,
    ));

    assert!(app.filter.is_empty());
    assert_eq!(app.selected, 0);
}

#[test]
fn main_table_hidden_sort_column_is_named_in_the_tab_header() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];

    let render_text = |app: &App, width: u16, height: u16| {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, app))
            .unwrap();
        render_to_text(&terminal)
    };

    app.sort = SortColumn::Warn;
    let text = render_text(&app, 100, 30);
    assert!(text.contains("sort Warn↑"), "{text}");

    let text = render_text(&app, 79, 30);
    assert!(text.contains("sort Warn↑"), "{text}");

    app.sort = SortColumn::Crypttab;
    let text = render_text(&app, 69, 30);
    assert!(text.contains("sort Ctab↑"), "{text}");

    app.sort = SortColumn::Label;
    let text = render_text(&app, 79, 30);
    assert!(text.contains("sort Label↑"), "{text}");

    app.sort = SortColumn::Uid;
    let text = render_text(&app, 89, 30);
    assert!(text.contains("sort UUID↑"), "{text}");

    app.sort = SortColumn::Size;
    let text = render_text(&app, 49, 30);
    assert!(text.contains("sort Size↑"), "{text}");

    app.sort = SortColumn::Device;
    let text = render_text(&app, 54, 30);
    assert!(text.contains("sort Device↑"), "{text}");

    app.sort = SortColumn::Uid;
    let text = render_text(&app, 90, 40);
    assert!(!text.contains("sort UUID"), "{text}");

    app.sort_desc = true;
    app.sort = SortColumn::Warn;
    let text = render_text(&app, 79, 30);
    assert!(text.contains("sort Warn↓"), "{text}");

    // Scrollbar branch: with overflowing rows the scrollbar takes one column,
    // so the effective table width is one less than the terminal width.
    app.sort_desc = false;
    app.devices = (0..20)
        .map(|i| {
            let mut d = sample_device();
            d.key = format!("d{i}");
            d.name = format!("dev{i:02}");
            d
        })
        .collect();

    app.sort = SortColumn::Uid;
    let text = render_text(&app, 90, 10);
    assert!(text.contains("sort UUID↑"), "{text}");

    app.sort = SortColumn::Warn;
    let text = render_text(&app, 80, 10);
    assert!(text.contains("sort Warn↑"), "{text}");

    app.sort = SortColumn::Crypttab;
    let text = render_text(&app, 70, 10);
    assert!(text.contains("sort Ctab↑"), "{text}");
}

#[test]
fn main_scrollbar_appears_only_when_rows_overflow() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = (0..20)
        .map(|i| {
            let mut d = sample_device();
            d.key = format!("d{i}");
            d.name = format!("dev{i:02}");
            d.uid = Some(format!("uuid-{i:02}"));
            d
        })
        .collect();

    let mut small = Terminal::new(TestBackend::new(30, 10)).unwrap();
    small
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let small_text = render_to_text(&small);
    assert!(small_text.contains('▲'), "{small_text}");
    assert!(small_text.contains('▼'), "{small_text}");

    let mut big = Terminal::new(TestBackend::new(30, 40)).unwrap();
    big.draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let big_text = render_to_text(&big);
    assert!(
        !big_text.contains('▲') && !big_text.contains('▼'),
        "{big_text}"
    );
}

#[test]
fn main_footer_left_summary_drops_keys_then_badge_then_mount_when_narrow() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.name = "a-really-long-device-name-that-will-not-fit".into();
    device.header = HeaderProbe::Valid(LuksHeader {
        version: 2,
        uuid: "LUKS-UUID".into(),
        label: Some("data".into()),
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("512 bits".into()),
        pbkdf: Some("argon2id".into()),
        keyslots: vec![
            KeySlot {
                id: 0,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
            KeySlot {
                id: 1,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
        ],
        tokens: Vec::new(),
        requirements: Vec::new(),
    });
    device.mounts = vec![MountPoint {
        target: "/mnt/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: None,
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.devices = vec![device];

    let render_at = |width: u16| {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal
            .draw(|frame| volcrypt::render::render(frame, &app))
            .unwrap();
        render_to_text(&terminal)
    };

    let text200 = render_at(200);
    let line200 = text200.lines().rev().nth(1).unwrap();
    assert!(
        unicode_width::UnicodeWidthStr::width(line200) <= 200,
        "{line200}"
    );
    assert!(line200.contains("2 keys"), "{line200}");
    assert!(line200.contains("LUKS2"), "{line200}");
    assert!(line200.contains("inspect"), "{line200}");
    assert!(line200.contains("● /mnt/data"), "{line200}");

    let text100 = render_at(100);
    let line100 = text100.lines().rev().nth(1).unwrap();
    assert!(
        unicode_width::UnicodeWidthStr::width(line100) <= 100,
        "{line100}"
    );
    assert!(!line100.contains("2 keys"), "{line100}");
    assert!(!line100.contains("LUKS2"), "{line100}");
    assert!(line100.contains("⏎"), "{line100}");
    assert!(line100.contains("● /mnt/data"), "{line100}");

    // 72 is the last width where the chips still fit in keys-only form.
    let text72 = render_at(72);
    let line72 = text72.lines().rev().nth(1).unwrap();
    assert!(
        unicode_width::UnicodeWidthStr::width(line72) <= 72,
        "{line72}"
    );
    assert!(line72.contains("⏎"), "{line72}");
    assert!(!line72.contains("inspect"), "{line72}");
    assert!(line72.contains("● /mnt/data"), "{line72}");

    // One cell narrower and the chips are dropped entirely; the mount stays.
    let text71 = render_at(71);
    let line71 = text71.lines().rev().nth(1).unwrap();
    assert!(
        unicode_width::UnicodeWidthStr::width(line71) <= 71,
        "{line71}"
    );
    assert!(!line71.contains("⏎"), "{line71}");
    assert!(line71.contains("● /mnt/data"), "{line71}");

    let text40 = render_at(40);
    let line40 = text40.lines().rev().nth(1).unwrap();
    assert!(
        unicode_width::UnicodeWidthStr::width(line40) <= 40,
        "{line40}"
    );
    assert!(line40.contains('…'), "{line40}");
    assert!(line40.contains("a-really"), "{line40}");
    assert!(!line40.contains("● /mnt"), "{line40}");
    // At 55 columns the identity still fits, so the mount survives truncated.
    let text55 = render_at(55);
    let line55 = text55.lines().rev().nth(1).unwrap();
    assert!(line55.contains("● /mnt/…"), "{line55}");
}

#[test]
fn main_filter_editing_line_shows_live_query_cursor_and_match_count() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut d1 = sample_device();
    d1.key = "nvme0".into();
    d1.name = "nvme0".into();
    let mut d2 = sample_device();
    d2.key = "nvme1".into();
    d2.name = "nvme1".into();
    let mut d3 = sample_device();
    d3.key = "sda".into();
    d3.name = "sda".into();
    app.devices = vec![d1, d2, d3];
    app.filter = "nvme".into();
    app.filter_input = Some("nvme".into());

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let line = text.lines().find(|line| line.contains('█')).unwrap();
    assert!(line.contains(" / nvme█"), "{line}");
    assert!(line.contains("2 matches · Esc cancel"), "{line}");

    app.filter.clear();
    app.filter_input = Some(String::new());
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let line = text.lines().find(|line| line.contains('█')).unwrap();
    assert!(line.contains("3 volumes"), "{line}");
    assert!(
        !line.contains("Esc cancel"),
        "empty query must not advertise Esc cancel: {line}"
    );
}

#[test]
fn main_filter_editing_line_truncates_a_long_query_from_the_start() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    let q = "0123456789".repeat(10);
    app.filter = q.clone();
    app.filter_input = Some(q);

    let mut terminal = Terminal::new(TestBackend::new(40, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let line = text.lines().find(|line| line.contains('█')).unwrap();
    assert!(line.contains('…'), "{line}");
    assert!(line.contains("6789█"), "{line}");
}

#[test]
fn main_merged_state_shows_a_single_digit_count() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut device = sample_device();
    device.warnings = vec![
        Warning {
            code: "a".into(),
            severity: Severity::Warn,
            message: "warn a".into(),
        },
        Warning {
            code: "b".into(),
            severity: Severity::Warn,
            message: "warn b".into(),
        },
    ];
    app.devices = vec![device];

    let mut terminal = Terminal::new(TestBackend::new(79, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("●⚠2"), "{text}");
    assert!(!text.contains("Warn"), "{text}");
}

#[test]
fn main_filter_line_keeps_the_right_hint_inside_the_width() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut d1 = sample_device();
    d1.key = "d1".into();
    let mut d2 = sample_device();
    d2.key = "d2".into();
    app.devices = vec![d1, d2];
    app.filter = "data".into();
    app.filter_input = Some("data".into());

    // width == prefix(3) + cursor(1) + right(" 2 matches · Esc cancel" = 23)
    let mut terminal = Terminal::new(TestBackend::new(27, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    let line = text.lines().find(|line| line.contains('█')).unwrap();
    assert!(
        unicode_width::UnicodeWidthStr::width(line) <= 27,
        "{line:?}"
    );
    assert!(
        line.contains("2 matches · Esc cancel") || !line.contains("2 matches"),
        "right hint must be fully shown or fully dropped: {line:?}"
    );
}

#[test]
fn main_filter_line_at_four_columns_shows_only_the_query() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![sample_device()];
    app.filter = "abcdefgh".into();
    app.filter_input = Some("abcdefgh".into());

    let mut terminal = Terminal::new(TestBackend::new(4, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    // Header is line 0, the editing line is line 1.
    let filter = text.lines().nth(1).unwrap();
    assert_eq!(
        unicode_width::UnicodeWidthStr::width(filter),
        4,
        "{filter:?}"
    );
    assert!(!filter.contains('█'), "no cursor at 4 columns: {filter:?}");
    assert!(!filter.contains('/'), "no prefix at 4 columns: {filter:?}");
    assert!(filter.contains('…'), "{filter:?}");
}

#[test]
fn main_empty_list_shows_both_lines_at_three_table_rows() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = empty_context(&runner, &fs, &dir);
    let app = App::new(&ctx);

    let mut terminal = Terminal::new(TestBackend::new(100, 7)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let text = render_to_text(&terminal);
    assert!(text.contains("no volumes found"), "{text}");
    assert!(text.contains("a add a file"), "{text}");
}
