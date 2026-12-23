use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tempfile::TempDir;

use volcrypt::app::{App, Screen};
use volcrypt::cli::render_device_table;
use volcrypt::gather::Context;
use volcrypt::model::{
    Device, DeviceSource, HeaderProbe, InspectReport, LsblkInfo, LuksHeader, MountPoint, OpenState,
    VolumeFormat,
};
use volcrypt::render::table::sanitize_controls;
use volcrypt::testkit::{FakeFs, MockRunner};

fn injected() -> String {
    "evil\x1b[31mRED\x1b[0m\x07\x1b]52;c;U2VjcmV0\x07".into()
}

fn base_device(name: &str) -> Device {
    Device {
        stack: Vec::new(),
        key: name.into(),
        name: name.into(),
        display: None,
        source: DeviceSource::Crypttab(name.into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: None,
        open: OpenState::Opened,
        header: HeaderProbe::Valid(LuksHeader {
            version: 2,
            uuid: "LUKS-UUID".into(),
            label: None,
            subsystem: None,
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some("512".into()),
            pbkdf: Some("argon2id".into()),
            keyslots: Vec::new(),
            tokens: Vec::new(),
            requirements: Vec::new(),
        }),
        format: VolumeFormat::Luks2,
        uid: Some("LUKS-UUID".into()),
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

fn render_app(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(180, 60)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, app))
        .unwrap();
    let buffer = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            if let Some(cell) = buffer.cell((x, y)) {
                let symbol = cell.symbol();
                assert!(
                    !symbol.chars().any(char::is_control),
                    "raw control in cell {symbol:?}"
                );
                rendered.push_str(symbol);
            }
        }
        rendered.push('\n');
    }
    rendered
}

fn app_for(device: Device, screen: Screen) -> App<'static> {
    let runner = Box::leak(Box::new(MockRunner::new()));
    let fs = Box::leak(Box::new(FakeFs::new()));
    let dir = Box::leak(Box::new(TempDir::new().unwrap()));
    let ctx = Box::leak(Box::new(Context::new(runner, fs)));
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "").unwrap();
    ctx.crypttab_path = crypttab;
    let mut app = App::new(ctx);
    app.devices = vec![device.clone()];
    app.screen = screen;
    app
}

#[test]
fn bug50_device_name_controls_are_escaped() {
    let app = app_for(base_device(&injected()), Screen::Main);
    let rendered = render_app(&app);
    assert!(rendered.contains("\\x1b"), "{rendered}");
    assert!(rendered.contains("\\x07"), "{rendered}");
}

#[test]
fn bug50_luks2_label_and_subsystem_controls_are_escaped() {
    let mut device = base_device("data");
    if let HeaderProbe::Valid(header) = &mut device.header {
        header.label = Some(injected());
        header.subsystem = Some(injected());
    }
    let app = app_for(
        device.clone(),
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
            selected: volcrypt::inspect_view::RowKey::Section(
                volcrypt::inspect_view::SectionId::Overview,
            ),
            collapsed: Default::default(),
            loading: false,
        },
    );
    let rendered = render_app(&app);
    assert!(rendered.contains("\\x1b"), "{rendered}");
    assert!(rendered.contains("\\x07"), "{rendered}");
}

#[test]
fn bug50_lsblk_model_controls_are_escaped() {
    let mut device = base_device("data");
    device.backing = Some(LsblkInfo {
        model: Some(injected()),
        ..Default::default()
    });
    let app = app_for(
        device.clone(),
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
            selected: volcrypt::inspect_view::RowKey::Section(
                volcrypt::inspect_view::SectionId::Overview,
            ),
            collapsed: Default::default(),
            loading: false,
        },
    );
    render_app(&app);
}

#[test]
fn bug50_mountpoint_controls_are_escaped() {
    let mut device = base_device("data");
    device.mounts = vec![MountPoint {
        target: injected(),
        source: injected(),
        fstype: Some(injected()),
        options: Some(injected()),
        label: Some(injected()),
        uuid: None,
        df: None,
        capacity_key: None,
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    let app = app_for(
        device.clone(),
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
            selected: volcrypt::inspect_view::RowKey::Section(
                volcrypt::inspect_view::SectionId::Overview,
            ),
            collapsed: Default::default(),
            loading: false,
        },
    );
    render_app(&app);
}

#[test]
fn bug50_cli_table_controls_are_escaped() {
    // Short enough to survive the Name column's truncation, so both escapes
    // stay visible in the rendered table.
    let rendered = render_device_table(&[base_device("evil\x1b[31m\x07RED")], false, 180);
    assert!(!rendered.contains('\x1b'), "{rendered:?}");
    assert!(!rendered.contains('\x07'), "{rendered:?}");
    assert!(rendered.contains("\\x1b"), "{rendered}");
    assert!(rendered.contains("\\x07"), "{rendered}");

    // The full payload (including the OSC 52 sequence) fits at this width.
    let full = render_device_table(&[base_device(&injected())], false, 200);
    assert!(!full.contains('\x1b'), "{full:?}");
    assert!(!full.contains('\x07'), "{full:?}");
    assert!(full.contains("U2VjcmV0"), "{full}");
}

#[test]
fn bug50_cli_inspect_emits_no_terminal_controls() {
    const CHILD_ENV: &str = "VOLCRYPT_RENDER_SANITIZATION_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
        let payload = injected();
        let mut device = base_device(&payload);
        device.device_path = Some(payload.clone());
        device.mapper = Some(payload.clone());
        device.crypttab = Some(volcrypt::model::CrypttabEntry {
            name: payload.clone(),
            device: payload.clone(),
            keyfile: payload.clone(),
            options: vec![payload.clone()],
        });
        device.backing = Some(LsblkInfo {
            model: Some(payload.clone()),
            serial: Some(payload.clone()),
            wwn: Some(payload.clone()),
            partname: Some(payload.clone()),
            pkname: Some(payload.clone()),
            ..Default::default()
        });
        if let HeaderProbe::Valid(header) = &mut device.header {
            header.cipher = Some(payload.clone());
            header.uuid = payload.clone();
            header.label = Some(payload.clone());
            header.subsystem = Some(payload.clone());
        }
        device.mounts = vec![MountPoint {
            target: payload.clone(),
            source: payload.clone(),
            fstype: Some(payload.clone()),
            options: Some(payload.clone()),
            label: Some(payload.clone()),
            uuid: Some(payload.clone()),
            df: None,
            capacity_key: None,
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        }];
        device.warnings = vec![volcrypt::model::Warning {
            code: payload.clone(),
            severity: volcrypt::model::Severity::Warn,
            message: payload.clone(),
        }];
        let report = InspectReport {
            device,
            keyfile: Some(volcrypt::model::KeyfileInfo {
                path: payload.clone(),
                exists: true,
                mode: Some(payload.clone()),
                perms: Some(payload.clone()),
                insecure: true,
                kind: volcrypt::model::KeyfileKind::File,
                secret_name: None,
            }),
            open_mode: Some(volcrypt::model::OpenMode {
                cipher: Some(payload.clone()),
                key_size: Some(payload.clone()),
                device: Some(payload.clone()),
                loop_backing: Some(payload.clone()),
                r#type: Some(payload.clone()),
                read_only: false,
            }),
            fstab: vec![volcrypt::model::FstabRef {
                spec: payload.clone(),
                target: payload.clone(),
                fstype: payload.clone(),
                options: payload,
            }],
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        };
        volcrypt::cli::print_inspect(&report, false);
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bug50_cli_inspect_emits_no_terminal_controls",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{combined}");
    assert!(!combined.contains('\x1b'), "{combined:?}");
    assert!(!combined.contains('\x07'), "{combined:?}");
    assert!(combined.contains("\\x1b"), "{combined}");
    assert!(combined.contains("\\x07"), "{combined}");
}

#[test]
fn bug50_sanitizer_escapes_all_c0_c1_and_del_controls() {
    let input: String = (0u32..=0x9f).filter_map(char::from_u32).collect::<String>();
    let output = sanitize_controls(&input);
    assert!(!output.chars().any(char::is_control), "{output:?}");
    assert!(output.contains("\\x1b"), "{output:?}");
    assert!(output.contains("\\x07"), "{output:?}");
    assert!(output.contains("\\x7f"), "{output:?}");
    assert!(output.contains("\\x9b"), "{output:?}");
}

#[test]
fn stack_rows_escape_terminal_controls() {
    let mut device = base_device("data");
    let hostile = "evil\x1b[31mRED\x1b[0m\x07\nline2".to_string();
    device.open = OpenState::Closed;
    device.mapper = None;
    device.mounts.clear();
    device.backing = Some(LsblkInfo {
        model: Some(hostile.clone()),
        partlabel: Some(hostile.clone()),
        pkname: Some("nvme0n1".into()),
        ..Default::default()
    });
    device.stack = vec![
        volcrypt::model::StackNode {
            name: "nvme0n1".into(),
            kind: volcrypt::model::StackKind::Disk,
            size: Some("1T".into()),
        },
        volcrypt::model::StackNode {
            name: "nvme0n1p1".into(),
            kind: volcrypt::model::StackKind::Partition,
            size: Some("100G".into()),
        },
    ];
    if let HeaderProbe::Valid(header) = &mut device.header {
        header.label = Some(hostile);
    }
    let app = app_for(
        device.clone(),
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
            selected: volcrypt::inspect_view::RowKey::Section(
                volcrypt::inspect_view::SectionId::Overview,
            ),
            collapsed: Default::default(),
            loading: false,
        },
    );
    let rendered = render_app(&app);
    assert!(rendered.contains("\\x1b"), "{rendered}");
    assert!(rendered.contains("\\x07"), "{rendered}");
    assert!(rendered.contains("\\x0a"), "{rendered}");
}

#[test]
fn cli_inspect_renders_keyslot_grid_header_and_placeholders() {
    const CHILD_ENV: &str = "VOLCRYPT_RENDER_KEYGRID_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
        let mut device = base_device("data");
        if let HeaderProbe::Valid(header) = &mut device.header {
            header.keyslots = vec![
                volcrypt::model::KeySlot {
                    id: 0,
                    kind: "luks2".into(),
                    enabled: true,
                    pbkdf: Some("argon2id".into()),
                    iterations: Some(1000),
                    memory_kib: Some(1024),
                    threads: Some(4),
                },
                volcrypt::model::KeySlot {
                    id: 1,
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
        volcrypt::cli::print_inspect(&report, false);
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli_inspect_renders_keyslot_grid_header_and_placeholders",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{combined}");
    for needle in [
        "Key slots",
        "Slot",
        "Kind",
        "PBKDF",
        "Iterations",
        "Memory",
        "Threads",
        "argon2id",
    ] {
        assert!(combined.contains(needle), "missing {needle}:\n{combined}");
    }
    // A slot row with missing fields renders -- placeholders.
    let slot1_line = combined
        .lines()
        .find(|line| line.contains(" 1 ") && line.contains("luks2") && line.contains("--"))
        .unwrap_or_else(|| panic!("missing slot 1 row with placeholders:\n{combined}"));
    let header_line = combined
        .lines()
        .find(|line| line.contains("Slot") && line.contains("PBKDF"))
        .unwrap_or_else(|| panic!("missing grid header line:\n{combined}"));
    let mem_pos = header_line.find("Memory").unwrap();
    let thr_pos = header_line.find("Threads").unwrap();
    let slot_mem = &slot1_line[mem_pos.min(slot1_line.len())..thr_pos.min(slot1_line.len())];
    assert!(
        slot_mem.contains("--"),
        "memory placeholder misaligned: {slot_mem:?}\n{combined}"
    );
    let slot_thr = &slot1_line[thr_pos.min(slot1_line.len())..];
    assert!(
        slot_thr.contains("--"),
        "threads placeholder misaligned: {slot_thr:?}\n{combined}"
    );
}

#[test]
fn filter_line_escapes_control_characters() {
    let mut device = base_device("data");
    device.name = "data".into();
    let mut app = app_for(device, Screen::Main);
    app.filter_input = Some("a\u{1b}b".into());
    app.filter = "a\u{1b}b".into();

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, &app))
        .unwrap();
    let buffer = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            rendered.push_str(buffer.cell((x, y)).unwrap().symbol());
        }
        rendered.push('\n');
    }
    assert!(rendered.contains("a\\x1bb"), "{rendered}");
    assert!(!rendered.contains('\u{1b}'), "{rendered}");
}

#[test]
fn new_glyphs_never_introduce_raw_control_cells() {
    let mut device = base_device("evil");
    device.name = "ev\u{1b}il".into();
    device.header = HeaderProbe::Valid(LuksHeader {
        version: 2,
        uuid: "LUKS-UUID".into(),
        label: Some("la\u{07}bel".into()),
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("512".into()),
        pbkdf: Some("argon2id".into()),
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    });
    let app = app_for(device, Screen::Main);
    let rendered = render_app(&app);
    assert!(rendered.contains("\\x1b"), "{rendered}");
    assert!(rendered.contains("\\x07"), "{rendered}");
}
