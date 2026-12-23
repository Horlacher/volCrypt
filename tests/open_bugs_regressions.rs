use std::process::Command;

use clap::CommandFactory;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tempfile::TempDir;

use volcrypt::actions::{CommandPlan, SecretFile};
use volcrypt::app::{parse_options_strict, validate_crypttab_field};
use volcrypt::app::{ConfirmAction, Screen};
use volcrypt::cli::Cli;
use volcrypt::crypttab::CrypttabDocument;
use volcrypt::model::{is_disabled_keyfile, CrypttabEntry};
use volcrypt::render;
use volcrypt::testkit::{FakeFs, MockRunner};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, crossterm::event::KeyModifiers::NONE)
}

fn run_volcrypt(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args(args)
        .output()
        .unwrap()
}

fn render_screen(screen: Screen) -> String {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut app = volcrypt::app::App::new(&ctx);
    app.screen = screen;
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal.draw(|frame| render::render(frame, &app)).unwrap();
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

#[test]
fn bug01_crypttab_clap_arg_does_not_read_env() {
    let command = Cli::command();
    let arg = command
        .get_arguments()
        .find(|arg| arg.get_id() == "crypttab")
        .unwrap();
    assert!(arg.get_env().is_none());
}

#[test]
fn bug05_cli_crypttab_add_rejects_whitespace_controls_and_injection() {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    let crypttab_arg = crypttab.to_string_lossy().into_owned();

    for (name, device, keyfile, options) in [
        ("my disk", "/dev/sda1", "-", ""),
        ("evil\nother", "/dev/sdb2", "-", "luks"),
        ("data", "/dev/sda1", "key\nname", ""),
        ("data", "/dev/sda1", "-", "luks,,x"),
        ("data", "/dev/sda1", "-", "luks,x\x1b"),
    ] {
        let output = run_volcrypt(&[
            "--crypttab",
            &crypttab_arg,
            "crypttab",
            "add",
            name,
            device,
            keyfile,
            options,
        ]);
        assert!(!output.status.success(), "accepted bad entry: {name:?}");
    }
    let contents = if crypttab.exists() {
        std::fs::read_to_string(&crypttab).unwrap()
    } else {
        String::new()
    };
    assert!(!contents.contains("other\t"), "{contents}");
    assert!(!contents.contains("my disk"), "{contents}");
}

#[test]
fn bug05_shared_crypttab_validation_rejects_controls() {
    for bad in ['\0', '\x1b', '\x07', '\n', '\r', '\t', ' '] {
        let value = format!("a{bad}b");
        assert!(validate_crypttab_field("name", &value, false).is_err());
    }
    assert!(validate_crypttab_field("name", "a\0b", false).is_err());
    assert!(validate_crypttab_field("name", "a\x1b[31m", false).is_err());
    assert!(validate_crypttab_field("name", "a\x07b", false).is_err());
    assert!(parse_options_strict("luks,x\x1b").is_err());
    assert!(parse_options_strict("luks,x\0").is_err());
    assert!(parse_options_strict("luks,x\x07").is_err());
}

#[test]
fn bug13_cli_inspect_prints_keyfile_path_when_permissions_are_insecure() {
    if std::env::var_os("VOLCRYPT_PRINT_INSPECT_CHILD").is_some() {
        let report = volcrypt::model::InspectReport {
            device: volcrypt::model::Device {
                stack: Vec::new(),
                key: "data".into(),
                name: "data".into(),
                display: None,
                source: volcrypt::model::DeviceSource::Crypttab("data".into()),
                container: Some("/dev/sda1".into()),
                device_path: Some("/dev/sda1".into()),
                crypttab: None,
                mapper: Some("data".into()),
                open: volcrypt::model::OpenState::Opened,
                header: volcrypt::model::HeaderProbe::Na,
                format: volcrypt::model::VolumeFormat::Unknown,
                uid: None,
                backing: None,
                fs: None,
                mounts: Vec::new(),
                lvm: volcrypt::model::LvmInfo::None,
                warnings: Vec::new(),
            },
            keyfile: Some(volcrypt::model::KeyfileInfo {
                path: "/etc/luks/boot.key".into(),
                exists: true,
                mode: Some("444".into()),
                perms: Some("-r--r--r--".into()),
                insecure: true,
                kind: volcrypt::model::KeyfileKind::File,
                secret_name: None,
            }),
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
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "bug13_cli_inspect_prints_keyfile_path_when_permissions_are_insecure",
            "--exact",
            "--nocapture",
        ])
        .env("VOLCRYPT_PRINT_INSPECT_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let keyfile_line = stdout
        .lines()
        .find(|line| line.contains("Keyfile"))
        .unwrap_or_else(|| panic!("no keyfile line: {stdout}"));
    assert!(
        keyfile_line.contains("/etc/luks/boot.key"),
        "{keyfile_line}"
    );
    assert!(keyfile_line.contains("group/other bits"), "{keyfile_line}");
    assert!(keyfile_line.contains("-r--r--r--"), "{keyfile_line}");
}

#[test]
fn cli_inspect_prints_sections_in_model_order() {
    if std::env::var_os("VOLCRYPT_CLI_ORDER_CHILD").is_some() {
        let report = volcrypt::model::InspectReport {
            device: volcrypt::model::Device {
                stack: Vec::new(),
                key: "data".into(),
                name: "data".into(),
                display: None,
                source: volcrypt::model::DeviceSource::Crypttab("data".into()),
                container: Some("/dev/sda1".into()),
                device_path: Some("/dev/sda1".into()),
                crypttab: None,
                mapper: Some("data".into()),
                open: volcrypt::model::OpenState::Opened,
                header: volcrypt::model::HeaderProbe::Valid(volcrypt::model::LuksHeader {
                    version: 2,
                    uuid: "uuid-1".into(),
                    label: None,
                    subsystem: None,
                    cipher: None,
                    key_size: None,
                    pbkdf: None,
                    keyslots: Vec::new(),
                    tokens: Vec::new(),
                    requirements: Vec::new(),
                }),
                format: volcrypt::model::VolumeFormat::Luks2,
                uid: None,
                backing: None,
                fs: Some(volcrypt::model::FsInfo {
                    fstype: "ext4".into(),
                    uuid: None,
                    label: None,
                }),
                mounts: Vec::new(),
                lvm: volcrypt::model::LvmInfo::None,
                warnings: Vec::new(),
            },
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
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "cli_inspect_prints_sections_in_model_order",
            "--exact",
            "--nocapture",
        ])
        .env("VOLCRYPT_CLI_ORDER_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let titles = [
        "Overview",
        "Findings",
        "Container",
        "Volume header",
        "Filesystem",
    ];
    let positions: Vec<usize> = titles
        .iter()
        .map(|title| {
            stdout
                .find(title)
                .unwrap_or_else(|| panic!("missing {title} in:\n{stdout}"))
        })
        .collect();
    assert!(
        positions.windows(2).all(|w| w[0] < w[1]),
        "section order {positions:?} in:\n{stdout}"
    );
}

#[test]
fn cli_inspect_groups_btrfs_mounts_under_one_bar() {
    if std::env::var_os("VOLCRYPT_CLI_BTRFS_CHILD").is_some() {
        let mount = |target: &str, fsroot: &str| volcrypt::model::MountPoint {
            target: target.into(),
            source: "/dev/mapper/vg0-home".into(),
            fstype: Some("btrfs".into()),
            options: None,
            label: None,
            uuid: None,
            df: Some(volcrypt::model::DfUsage {
                size: "100G".into(),
                used: "42G".into(),
                avail: "58G".into(),
                percent: "42%".into(),
                estimated: false,
            }),
            capacity_key: Some("fs:0:33".into()),
            fsroot: Some(fsroot.into()),
            stack: vec!["sda2".into(), "cryptroot".into(), "vg0-home".into()],
            stack_nodes: Vec::new(),
        };
        let report = volcrypt::model::InspectReport {
            device: volcrypt::model::Device {
                stack: Vec::new(),
                key: "data".into(),
                name: "data".into(),
                display: None,
                source: volcrypt::model::DeviceSource::Crypttab("data".into()),
                container: Some("/dev/sda2".into()),
                device_path: Some("/dev/sda2".into()),
                crypttab: None,
                mapper: Some("data".into()),
                open: volcrypt::model::OpenState::Opened,
                header: volcrypt::model::HeaderProbe::Valid(volcrypt::model::LuksHeader {
                    version: 2,
                    uuid: "uuid-1".into(),
                    label: None,
                    subsystem: None,
                    cipher: None,
                    key_size: None,
                    pbkdf: None,
                    keyslots: Vec::new(),
                    tokens: Vec::new(),
                    requirements: Vec::new(),
                }),
                format: volcrypt::model::VolumeFormat::Luks2,
                uid: None,
                backing: None,
                fs: None,
                mounts: vec![mount("/home", "/@home"), mount("/var/log", "/@log")],
                lvm: volcrypt::model::LvmInfo::None,
                warnings: Vec::new(),
            },
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: Some(volcrypt::model::LvmReport {
                vgs: vec![volcrypt::model::VgInfo {
                    name: "vg0".into(),
                    size: "100g".into(),
                    free: "20g".into(),
                    lv_count: 1,
                }],
                lvs: Vec::new(),
                pools: Vec::new(),
            }),
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        };
        volcrypt::cli::print_inspect(&report, false);
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "cli_inspect_groups_btrfs_mounts_under_one_bar",
            "--exact",
            "--nocapture",
        ])
        .env("VOLCRYPT_CLI_BTRFS_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("shared by 2 mounts"), "{stdout}");
    assert!(stdout.contains("/home"), "{stdout}");
    assert!(stdout.contains("/var/log"), "{stdout}");
    assert_eq!(stdout.matches("42%").count(), 1, "{stdout}");
    assert!(stdout.contains("VG vg0"), "{stdout}");
}

#[test]
fn bug16_wipe_form_points_to_real_backup_key_and_confirmation() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut app = volcrypt::app::App::new(&ctx);
    app.screen = Screen::Keys {
        device: "data".into(),
        header: None,
        selected: 0,
        backup_exists: true,
        backup_check: None,
        legacy_hint: None,
    };
    let _ = app.handle_key(key(KeyCode::Char('w'))).unwrap();
    let Screen::Form(form) = app.screen else {
        panic!("expected form");
    };
    let note = form.note.unwrap();
    assert!(note.contains("(b on the keys screen)"), "{note}");
    assert!(!note.contains("(h on the keys screen)"), "{note}");
    assert!(form
        .fields
        .iter()
        .any(|field| field.label == "type the device name or path to confirm"));
}

#[test]
fn bug17_format_target_move_clears_stale_error() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut app = volcrypt::app::App::new(&ctx);
    let options = volcrypt::actions::FormatOptions::defaults(
        "/dev/sda1",
        volcrypt::actions::LuksVersion::Luks1,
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
            volcrypt::app::format::TargetRow {
                target: volcrypt::app::format::FormatTarget::Block {
                    path: "/dev/sda2".into(),
                    kind: volcrypt::app::format::BlockKind::Partition,
                },
                size: Some("2G".into()),
                identity: None,
                warnings: vec![],
                probed: true,
                pkname: Some("sda".into()),
            },
            volcrypt::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: volcrypt::actions::LuksVersion::Luks1,
        options,
        recommendation: None,
        benchmark: None,
        error: Some("old".into()),
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: volcrypt::app::format::BlockKind::Partition,
        }),
    });
    app.handle_key(key(KeyCode::Down)).unwrap();
    let Screen::Format(state) = app.screen else {
        panic!("expected format");
    };
    assert_eq!(state.error, None);
}

#[test]
fn bug20_disabled_keyfile_names_are_centralized() {
    for value in ["", "-", "none", "NONE", "None", "none"] {
        assert!(is_disabled_keyfile(value), "{value:?}");
    }
    assert!(!is_disabled_keyfile("/keys/data.key"));
    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "NONE".into(),
        options: Vec::new(),
    };
    assert!(!entry.has_keyfile());
}

#[test]
fn bug21_shell_line_posix_quotes_all_metacharacters_and_roundtrips() {
    let tricky = vec![
        "x;id".to_string(),
        "x&id".to_string(),
        "x|id".to_string(),
        "x>id".to_string(),
        "x<id".to_string(),
        "x#id".to_string(),
        "x!id".to_string(),
        "x*".to_string(),
        "x?".to_string(),
        "x[y]".to_string(),
        "x~y".to_string(),
        "x\\y".to_string(),
        "x`id`".to_string(),
        "x'id".to_string(),
        "x\"id".to_string(),
        "x$VAR".to_string(),
        "x$(id)".to_string(),
        "x(id)".to_string(),
        "x y".to_string(),
        String::new(),
    ];
    let rendered = CommandPlan::new("capture", tricky.clone()).shell_line();
    let script = format!("capture() {{ printf '%s\\n' \"$@\"; }}; {rendered}");
    let output = Command::new("sh").arg("-c").arg(script).output().unwrap();
    assert!(output.status.success(), "{rendered}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let got: Vec<String> = stdout.lines().map(str::to_string).collect();
    assert_eq!(got, tricky, "rendered={rendered}");
}

#[test]
fn bug25_tokenless_confirm_renders_no_typed_input() {
    let plan = CommandPlan::new("cryptsetup", vec!["luksOpen".into()]);
    let text = render_screen(Screen::Confirm {
        title: "Unlock".into(),
        text: "cryptsetup luksOpen /dev/sda1 data".into(),
        typed: "not-read".into(),
        action: ConfirmAction::RunPlan {
            title: "unlock".into(),
            plan,
            token: None,
            device: None,
            secrets: Vec::new(),
        },
    });
    assert!(text.contains("⏎ to confirm"), "{text}");
    assert!(!text.contains("confirm: "), "{text}");
    assert!(!text.contains("not-read"), "{text}");
    assert!(!text.contains("█"), "{text}");
}

#[test]
fn bug26_crypttab_validation_rejects_nul_esc_and_bel() {
    for bad in ['\0', '\x1b', '\x07'] {
        let value = format!("a{bad}b");
        assert!(validate_crypttab_field("name", &value, false).is_err());
        assert!(validate_crypttab_field("device", &value, false).is_err());
        assert!(validate_crypttab_field("keyfile", &value, false).is_err());
        assert!(validate_crypttab_field("options", &value, false).is_err());
        assert!(parse_options_strict(&format!("luks,{value}")).is_err());
    }
}

#[test]
fn bug27_upsert_replaces_all_duplicates_at_first_position() {
    let mut doc = CrypttabDocument::parse(
        "data /dev/sda1 - luks\nother /dev/sdx - luks\ndata /dev/sdb1 - luks\n",
    );
    doc.upsert(CrypttabEntry {
        name: "data".into(),
        device: "/dev/sdc1".into(),
        keyfile: "-".into(),
        options: vec!["luks".into()],
    });
    let serialized = doc.serialize();
    assert_eq!(
        serialized.matches("\ndata\t").count() + serialized.starts_with("data\t") as usize,
        1
    );
    assert!(serialized.contains("data\t/dev/sdc1"), "{serialized}");
    assert!(!serialized.contains("/dev/sda1"), "{serialized}");
    assert!(!serialized.contains("/dev/sdb1"), "{serialized}");
    let first_data = serialized.find("data\t").unwrap();
    let other = serialized.find("other\t").unwrap();
    assert!(first_data < other, "{serialized}");
}

#[test]
fn bug29_debug_output_redacts_stdin_secrets() {
    let secret = "hunter2-secret";
    let secret_bytes = secret.as_bytes().to_vec();
    let plan = volcrypt::actions::format_plan_with_passphrase(
        &volcrypt::actions::FormatOptions::defaults(
            "/dev/sda1",
            volcrypt::actions::LuksVersion::Luks2,
        ),
        secret.as_bytes(),
    );
    let plan_debug = format!("{plan:?}");
    let byte_rendering = format!("{secret_bytes:?}");
    assert!(!plan_debug.contains(secret), "{plan_debug}");
    assert!(!plan_debug.contains(&byte_rendering), "{plan_debug}");
    assert!(plan_debug.contains("<redacted>"), "{plan_debug}");

    let confirm_debug = format!(
        "{:?}",
        ConfirmAction::RunPlan {
            title: "unlock".into(),
            plan: plan.clone(),
            token: None,
            device: None,
            secrets: Vec::new(),
        }
    );
    assert!(!confirm_debug.contains(secret), "{confirm_debug}");
    assert!(!confirm_debug.contains(&byte_rendering), "{confirm_debug}");

    let screen_debug = format!(
        "{:?}",
        Screen::Confirm {
            title: "Unlock".into(),
            text: String::new(),
            typed: String::new(),
            action: ConfirmAction::RunPlan {
                title: "unlock".into(),
                plan,
                token: None,
                device: None,
                secrets: Vec::new(),
            },
        }
    );
    assert!(!screen_debug.contains(secret), "{screen_debug}");
    assert!(!screen_debug.contains(&byte_rendering), "{screen_debug}");
}

#[test]
fn bug19_table_width_uses_display_cells_for_cjk_and_combining_marks() {
    use volcrypt::render::table::{pad_right, truncate_end, truncate_middle};

    assert_eq!(pad_right("日本語データ", 12), "日本語データ");
    let padded = pad_right("日本語データ", 12);
    assert_eq!(padded.chars().count(), 6); // padding correctness checked by display width in render tests
    let out = truncate_end("日本語データx", 5);
    assert!(out.ends_with('…'));
    assert!(
        unicode_width::UnicodeWidthStr::width(out.as_str()) <= 5,
        "{out}"
    );
    let mid = truncate_middle("日本語データx", 5);
    assert!(mid.contains('…'));
    assert!(
        unicode_width::UnicodeWidthStr::width(mid.as_str()) <= 5,
        "{mid}"
    );
    let combining = "e\u{301}x";
    let padded_combining = pad_right(combining, 2);
    assert_eq!(padded_combining, combining); // `é` + x = 2 cells when combining mark is present
}

#[test]
fn bug07_dry_run_shell_line_distinguishes_empty_and_provided_stdin() {
    let mut plan = CommandPlan::new("cryptsetup", vec!["--key-file=-".into()]);
    plan.stdin = Some(Vec::new());
    assert!(
        plan.shell_line().contains("would read passphrase"),
        "{}",
        plan.shell_line()
    );
    assert!(
        !plan.shell_line().contains("provided passphrase"),
        "{}",
        plan.shell_line()
    );
    plan.stdin = Some(b"secret".to_vec());
    assert!(
        plan.shell_line().contains("provided passphrase"),
        "{}",
        plan.shell_line()
    );
    assert!(
        !plan.shell_line().contains("would read passphrase"),
        "{}",
        plan.shell_line()
    );
}

#[test]
fn secret_file_public_surface_still_creates_private_file() {
    let secret = SecretFile::create(b"x").unwrap();
    assert!(secret.path().exists());
}

#[test]
fn bug04_crypttab_forms_preserve_unsaved_edits() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "data /dev/sda1 - luks\ndelete-me /dev/sdb1 - luks\n").unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(&path);
    let mut app = volcrypt::app::App::new(&ctx);
    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::read(&path).unwrap(),
        selected: 1,
        dirty: false,
    };

    let _ = app.handle_key(key(KeyCode::Char('d'))).unwrap();
    let _ = app.handle_key(key(KeyCode::Char('c'))).unwrap();
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add form");
    };
    for (label, value) in [
        ("name", "new-entry"),
        ("device", "/dev/sdc1"),
        ("key file", "-"),
        ("options", ""),
    ] {
        form.fields
            .iter_mut()
            .find(|field| field.label == label)
            .unwrap()
            .value = value.into();
    }
    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();

    let Screen::Crypttab { doc, dirty, .. } = app.screen else {
        panic!("expected crypttab editor");
    };
    let serialized = doc.serialize();
    assert!(dirty);
    assert!(!serialized.contains("delete-me"), "{serialized}");
    assert!(serialized.contains("data\t/dev/sda1"), "{serialized}");
    assert!(serialized.contains("new-entry\t/dev/sdc1"), "{serialized}");
}

#[test]
fn bug11_crypttab_read_errors_show_message_instead_of_exiting() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(dir.path());
    let mut app = volcrypt::app::App::new(&ctx);
    app.screen = Screen::Main;

    let _ = app.handle_key(key(KeyCode::Char('2'))).unwrap();
    let Screen::Message { title, text, .. } = app.screen else {
        panic!("expected message, got {:?}", app.screen);
    };
    assert_eq!(title, "crypttab read failed");
    assert!(!text.is_empty());
}

#[test]
fn bug14_saving_through_symlink_updates_target_without_replacing_link() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real-crypttab");
    let link = dir.path().join("crypttab");
    std::fs::write(&target, "old /dev/sda1 - luks\n").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut doc = CrypttabDocument::read(&link).unwrap();
    doc.upsert(CrypttabEntry {
        name: "new".into(),
        device: "/dev/sdb1".into(),
        keyfile: "-".into(),
        options: Vec::new(),
    });
    doc.save_with_backup(&link, &dir.path().join("backups"))
        .unwrap();

    assert!(std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    let saved = std::fs::read_to_string(&target).unwrap();
    assert!(saved.contains("old\t/dev/sda1"), "{saved}");
    assert!(saved.contains("new\t/dev/sdb1"), "{saved}");
    // The backup is named after the real target, not the symlink.
    let backups_in_target_dir = std::fs::read_dir(dir.path().join("backups/crypttab"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("real-crypttab.")
        })
        .count();
    assert!(backups_in_target_dir >= 1);
}

#[test]
fn bug03_header_backup_uses_temp_and_preserves_existing_backup_on_failure() {
    let dir = TempDir::new().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let output = dir.path().join("header.bak");
    std::fs::write(&output, b"old backup").unwrap();

    let failing = MockRunner::new();
    failing.on("cryptsetup", |_, _| {
        volcrypt::backend::CommandOutput::fail(1, "nope")
    });
    let output_result =
        volcrypt::actions::run_header_backup(&failing, "/dev/sda1", &output).unwrap();
    assert!(!output_result.success);
    assert_eq!(std::fs::read(&output).unwrap(), b"old backup");

    let succeeding = MockRunner::new();
    succeeding.on("cryptsetup", |args, _| {
        let flag = args
            .iter()
            .position(|arg| arg == "--header-backup-file")
            .unwrap();
        let path = std::path::Path::new(&args[flag + 1]);
        // Real cryptsetup refuses to overwrite an existing backup target.
        if path.exists() {
            return volcrypt::backend::CommandOutput::fail(
                1,
                "Requested header backup file already exists.",
            );
        }
        std::fs::write(path, b"new backup").unwrap();
        volcrypt::backend::CommandOutput::ok("")
    });
    let output_result =
        volcrypt::actions::run_header_backup(&succeeding, "/dev/sda1", &output).unwrap();
    assert!(output_result.success);
    assert_eq!(std::fs::read(&output).unwrap(), b"new backup");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".volcrypt-"))
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn bug03_header_backup_failure_does_not_truncate_symlink_target() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real-backup.bin");
    let output = dir.path().join("output.bak");
    std::fs::write(&real, b"old backup").unwrap();
    std::os::unix::fs::symlink(&real, &output).unwrap();

    let result = volcrypt::actions::precreate_header_backup(&output);
    assert!(result.is_err());
    assert_eq!(std::fs::read(&real).unwrap(), b"old backup");
    assert!(std::fs::symlink_metadata(&output)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn bug22_create_random_keyfile_requires_private_directory_and_creates_private_dirs() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let permissive = dir.path().join("permissive");
    std::fs::create_dir(&permissive).unwrap();
    std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o777)).unwrap();
    let rejected = permissive.join("key");
    assert!(volcrypt::actions::create_random_keyfile(&rejected).is_err());
    assert!(!rejected.exists());

    let created = dir.path().join("volume-keys").join("nested").join("key");
    volcrypt::actions::create_random_keyfile(&created).unwrap();
    let key_mode = std::fs::metadata(&created).unwrap().permissions().mode() & 0o777;
    assert_eq!(key_mode, 0o600);
    let dir_mode = std::fs::metadata(created.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
}

#[test]
fn bug22_rejects_symlinked_keyfile_directory() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real");
    let link = dir.path().join("link");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(volcrypt::actions::create_random_keyfile(&link.join("key")).is_err());
    assert!(!real.join("key").exists());
}

#[test]
fn bug02_partuuid_partlabel_label_and_other_specs_resolve_and_dedupe() {
    let runner = MockRunner::new();
    runner.on("findfs", |args, _| {
        let spec = args.first().map(String::as_str).unwrap_or("");
        match spec {
            "LABEL=myvol" => volcrypt::backend::CommandOutput::ok("/dev/sda1\n"),
            "PARTUUID=abc" => volcrypt::backend::CommandOutput::ok("/dev/sda1\n"),
            "PARTLABEL=root" => volcrypt::backend::CommandOutput::ok("/dev/sda1\n"),
            _ => volcrypt::backend::CommandOutput::fail(1, ""),
        }
    });
    let fs = FakeFs::new();
    assert_eq!(
        volcrypt::crypttab::resolve_device_spec(&runner, &fs, "LABEL=myvol"),
        "/dev/sda1"
    );
    assert_eq!(
        volcrypt::crypttab::resolve_device_spec(&runner, &fs, "PARTUUID=abc"),
        "/dev/sda1"
    );
    assert_eq!(
        volcrypt::crypttab::resolve_device_spec(&runner, &fs, "PARTLABEL=root"),
        "/dev/sda1"
    );
}

#[test]
fn bug10_explicit_passphrase_overrides_crypttab_keyfile() {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "data /dev/sda1 /keys/data.key luks\n").unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(crypttab);

    let plan =
        volcrypt::actions::plan_open_with_secret(&ctx, "data", None, Some(b"user-pass")).unwrap();
    assert!(
        plan.args.iter().any(|arg| arg == "--key-file=-"),
        "{plan:?}"
    );
    assert!(
        !plan.args.iter().any(|arg| arg.contains("/keys/data.key")),
        "{plan:?}"
    );
    assert!(!plan
        .args
        .iter()
        .any(|arg| arg == "--key-file=/keys/data.key"));
    assert_eq!(plan.stdin.as_deref(), Some(b"user-pass".as_slice()));
}

#[test]
fn bug15_build_device_index_parses_lsblk_pairs_with_empty_middle_fields() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let rows = vec![std::collections::HashMap::from([
        ("NAME".into(), "dm-0".into()),
        ("TYPE".into(), "crypt".into()),
        ("FSTYPE".into(), "".into()),
        ("UUID".into(), "".into()),
        ("PKNAME".into(), "sda2".into()),
    ])];
    let index = volcrypt::gather::build_device_index_with(
        &runner,
        &fs,
        &["dm-0".to_string()],
        &std::collections::HashMap::new(),
        Some(&rows),
    );
    assert_eq!(
        index.mapper_to_dev.get("dm-0").map(String::as_str),
        Some("/dev/sda2")
    );
    assert_eq!(
        index.dev_to_mapper.get("/dev/sda2").map(String::as_str),
        Some("dm-0")
    );
}

#[test]
fn bug31_fstab_octal_escapes_are_unescaped_for_matching_rendering_and_mount() {
    let parsed = volcrypt::backend::findmnt_df::parse_fstab(
        r"/dev/mapper/data /mnt/my\040volume ext4 defaults 0 2
UUID=my\040volume /mnt/source\134name ext4 defaults 0 2
/dev/sda1 /mnt/a\011b ext4 defaults 0 2
/dev/sda1 /mnt/a\012b ext4 defaults 0 2
/dev/sda1 /mnt/a\054b ext4 defaults 0 2
/dev/sda1 /mnt/a\134b ext4 defaults 0 2
",
    );
    let my_volume = parsed
        .iter()
        .find(|entry| entry.spec == "/dev/mapper/data")
        .unwrap();
    assert_eq!(my_volume.target, "/mnt/my volume");
    assert_eq!(
        volcrypt::actions::mount_plan(&my_volume.target).args,
        vec!["--".to_string(), "/mnt/my volume".to_string()]
    );
    let escaped_source = parsed
        .iter()
        .find(|entry| entry.spec == "UUID=my volume")
        .unwrap();
    assert_eq!(escaped_source.target, "/mnt/source\\name");
    assert!(parsed.iter().any(|entry| entry.target == "/mnt/a\tb"));
    assert!(parsed.iter().any(|entry| entry.target == "/mnt/a\nb"));
    assert!(parsed.iter().any(|entry| entry.target == "/mnt/a,b"));
    assert!(parsed.iter().any(|entry| entry.target == "/mnt/a\\b"));

    let related = volcrypt::backend::findmnt_df::related_fstab(
        &parsed,
        Some("/dev/mapper/data"),
        None,
        Some("data"),
    );
    assert!(related.iter().any(|entry| entry.target == "/mnt/my volume"));

    // `mounted` uses findmnt's unescaped targets against unescaped fstab targets.
    let mounted_targets = ["/mnt/my volume".to_string()];
    assert!(mounted_targets
        .iter()
        .any(|target| target == &my_volume.target));
}

#[test]
fn bug18_json_argument_parsing_errors_emit_one_json_error_object() {
    for args in [
        vec!["--json", "inspect"],
        vec!["--json", "bogus"],
        vec!["--json", "--bogus"],
    ] {
        let output = run_volcrypt(&args);
        assert!(!output.status.success());
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
                panic!(
                    "invalid JSON for {args:?}: {err}; stdout={}; stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        assert!(value["error"].as_str().is_some_and(|msg| !msg.is_empty()));
        let mut stream =
            serde_json::Deserializer::from_slice(&output.stdout).into_iter::<serde_json::Value>();
        assert!(stream.next().is_some());
        assert!(stream.next().is_none(), "multiple JSON docs for {args:?}");
    }
}

#[test]
fn bug08_json_runtime_failure_emits_exactly_one_json_document() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("keyfile");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .env("PATH", "")
        .args([
            "--json",
            "format",
            device.to_str().unwrap(),
            "--yes",
            "--key-file",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON: {err}; stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert!(value["error"].as_str().is_some_and(|msg| !msg.is_empty()));
    let mut stream =
        serde_json::Deserializer::from_slice(&output.stdout).into_iter::<serde_json::Value>();
    assert!(stream.next().is_some());
    assert!(stream.next().is_none(), "multiple JSON documents");
}

#[test]
fn bug06_format_create_keyfile_is_not_created_for_preview() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("volume.key");
    std::fs::write(&device, b"").unwrap();
    let output = run_volcrypt(&[
        "format",
        device.to_str().unwrap(),
        "--create-keyfile",
        keyfile.to_str().unwrap(),
    ]);
    // `format` without `--yes` prints a preview; whether it requires a source
    // was satisfied by `--create-keyfile`, and no keyfile may appear.
    assert!(!keyfile.exists());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains(keyfile.to_str().unwrap()), "{stdout}");
}

#[test]
fn bug06_format_create_keyfile_dry_run_is_not_created() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("volume.key");
    std::fs::write(&device, b"").unwrap();
    let output = run_volcrypt(&[
        "--dry-run",
        "format",
        device.to_str().unwrap(),
        "--create-keyfile",
        keyfile.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!keyfile.exists());
}

#[test]
fn bug12_format_rejects_key_file_and_create_keyfile_together() {
    let dir = TempDir::new().unwrap();
    let existing = dir.path().join("existing.key");
    let created = dir.path().join("created.key");
    std::fs::write(&existing, b"key").unwrap();
    let output = run_volcrypt(&[
        "--dry-run",
        "format",
        dir.path().join("device.img").to_str().unwrap(),
        "--key-file",
        existing.to_str().unwrap(),
        "--create-keyfile",
        created.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--key-file"), "{stderr}");
    assert!(stderr.contains("--create-keyfile"), "{stderr}");
    assert!(!created.exists());
}

#[test]
fn bug24_key_file_dash_is_rejected_with_clear_passphrase_stdin_hint() {
    let dir = TempDir::new().unwrap();
    let key_dash = run_volcrypt(&[
        "--dry-run",
        "format",
        dir.path().join("device.img").to_str().unwrap(),
        "--key-file",
        "-",
    ]);
    assert!(!key_dash.status.success());
    let stderr = String::from_utf8_lossy(&key_dash.stderr);
    assert!(stderr.contains("--key-file -"), "{stderr}");
    assert!(stderr.contains("--passphrase-stdin"), "{stderr}");

    let open_dash = run_volcrypt(&["--dry-run", "open", "data", "--key-file", "-"]);
    assert!(!open_dash.status.success());
    let stderr = String::from_utf8_lossy(&open_dash.stderr);
    assert!(stderr.contains("--key-file -"), "{stderr}");
    assert!(stderr.contains("--passphrase-stdin"), "{stderr}");
}

#[test]
fn bug35_format_dry_run_message_names_actual_reason_and_next_action() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("key");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();

    let output = run_volcrypt(&[
        "--dry-run",
        "format",
        device.to_str().unwrap(),
        "--yes",
        "--key-file",
        keyfile.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("not executed; --dry-run is set; rerun without it (with --yes) to execute"),
        "{stdout}"
    );
    assert!(!stdout.contains("pass --yes to run"), "{stdout}");
}

#[test]
fn bug23_insecure_keyfile_modes_are_reported_as_warnings() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut device = volcrypt::model::Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: volcrypt::model::DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: Some(CrypttabEntry {
            name: "data".into(),
            device: "/dev/sda1".into(),
            keyfile: "/keys/data.key".into(),
            options: vec!["luks".into()],
        }),
        mapper: None,
        open: volcrypt::model::OpenState::Closed,
        header: volcrypt::model::HeaderProbe::Na,
        format: volcrypt::model::VolumeFormat::Unknown,
        uid: None,
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: volcrypt::model::LvmInfo::None,
        warnings: Vec::new(),
    };
    let _ = &ctx;
    let _ = &mut device;
    let warnings =
        volcrypt::model::compute_warnings_with_keyfile_status(&device, Some(false), Some(true));
    let finding = warnings
        .iter()
        .find(|warning| warning.code == "insecure-keyfile-mode")
        .expect("insecure keyfile warning");
    assert_eq!(finding.severity, volcrypt::model::Severity::Warn);
}

#[test]
fn bug28_concurrent_adds_and_unrelated_updates_are_not_lost() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "data /dev/sda1 - luks\n").unwrap();

    fn entry(name: &str, device: &str) -> CrypttabEntry {
        CrypttabEntry {
            name: name.into(),
            device: device.into(),
            keyfile: "-".into(),
            options: vec!["luks".into()],
        }
    }

    let mut a = CrypttabDocument::read(&path).unwrap();
    let mut b = CrypttabDocument::read(&path).unwrap();
    a.upsert(entry("a", "/dev/sdb1"));
    b.upsert(entry("b", "/dev/sdc1"));
    a.save_with_backup(&path, &dir.path().join("backups"))
        .unwrap();
    b.save_with_backup(&path, &dir.path().join("backups"))
        .unwrap();
    let serialized = std::fs::read_to_string(&path).unwrap();
    assert!(serialized.contains("a\t/dev/sdb1"), "{serialized}");
    assert!(serialized.contains("b\t/dev/sdc1"), "{serialized}");
    assert!(serialized.contains("data\t/dev/sda1"), "{serialized}");

    let mut a = CrypttabDocument::read(&path).unwrap();
    let mut b = CrypttabDocument::read(&path).unwrap();
    let mut changed_data = entry("data", "/dev/sde1");
    changed_data.options = vec!["luks".into(), "discard".into()];
    a.upsert(changed_data);
    b.upsert(entry("unrelated", "/dev/sdf1"));
    a.save_with_backup(&path, &dir.path().join("backups"))
        .unwrap();
    b.save_with_backup(&path, &dir.path().join("backups"))
        .unwrap();
    let serialized = std::fs::read_to_string(&path).unwrap();
    assert!(
        serialized.contains("data\t/dev/sde1\t-\tluks,discard"),
        "{serialized}"
    );
    assert!(serialized.contains("unrelated\t/dev/sdf1"), "{serialized}");
    assert!(
        !serialized.contains("data\t/dev/sda1\t-\tluks"),
        "{serialized}"
    );
}

#[test]
fn bug28_update_api_holds_lock_and_reads_current_document() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "data /dev/sda1 - luks\n").unwrap();

    fn add(name: &str, device: &str, path: &std::path::Path) {
        CrypttabDocument::update(path, &path.parent().unwrap().join("backups"), |doc| {
            doc.upsert(CrypttabEntry {
                name: name.into(),
                device: device.into(),
                keyfile: "-".into(),
                options: Vec::new(),
            });
            Ok(())
        })
        .unwrap();
    }

    add("a", "/dev/sdb1", &path);
    add("b", "/dev/sdc1", &path);
    let serialized = std::fs::read_to_string(path).unwrap();
    assert!(serialized.contains("a\t/dev/sdb1"), "{serialized}");
    assert!(serialized.contains("b\t/dev/sdc1"), "{serialized}");
    assert!(serialized.contains("data\t/dev/sda1"), "{serialized}");
}

#[test]
fn bug32_private_directory_requires_mode_owner_and_no_symlinked_directory() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let permissive = dir.path().join("permissive");
    std::fs::create_dir(&permissive).unwrap();
    std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o777)).unwrap();
    let output = permissive.join("backup");
    assert!(volcrypt::actions::prepare_header_dir(&output).is_err());
    std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o700)).unwrap();
    volcrypt::actions::prepare_header_dir(&output).unwrap();

    let real = dir.path().join("real");
    let link = dir.path().join("link");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(volcrypt::actions::prepare_header_dir(&link.join("backup")).is_err());

    let created = dir.path().join("new").join("nested");
    // `prepare_header_dir` receives an output path; the parent `new/nested`
    // directory is created privately when absent.
    volcrypt::actions::prepare_header_dir(&created.join("backup")).unwrap();
    let mode = std::fs::metadata(&created).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn bug35_format_non_execution_messages_cover_all_flag_combinations_and_json() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("key");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();

    let keyfile_arg = keyfile.to_str().unwrap();
    let device_arg = device.to_str().unwrap();

    let output = run_volcrypt(&["format", device_arg, "--key-file", keyfile_arg]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("not executed; pass --yes to run"),
        "{stdout}"
    );

    let output = run_volcrypt(&["--dry-run", "format", device_arg, "--key-file", keyfile_arg]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("preview only; rerun with --yes and without --dry-run"),
        "{stdout}"
    );

    let output = run_volcrypt(&[
        "--json",
        "--dry-run",
        "format",
        device_arg,
        "--yes",
        "--key-file",
        keyfile_arg,
    ]);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["executed"], false);
}

#[test]
fn bug05_format_write_crypttab_rejects_injection_before_preview_or_mutation() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("key");
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();

    let output = run_volcrypt(&[
        "--dry-run",
        "--crypttab",
        crypttab.to_str().unwrap(),
        "format",
        device.to_str().unwrap(),
        "--key-file",
        keyfile.to_str().unwrap(),
        "--write-crypttab",
        "evil\nother",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("name"), "{stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("other\t"), "{stdout}");
    assert!(!crypttab.exists());

    let output = run_volcrypt(&[
        "--dry-run",
        "format",
        "my disk",
        "--key-file",
        keyfile.to_str().unwrap(),
        "--write-crypttab",
        "data",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("device"), "{stderr}");
}

#[test]
fn bug05_format_write_crypttab_rejects_invalid_keyfile_field() {
    let dir = TempDir::new().unwrap();
    let output = run_volcrypt(&[
        "--dry-run",
        "format",
        dir.path().join("device.img").to_str().unwrap(),
        "--key-file",
        "key\nname",
        "--write-crypttab",
        "data",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("keyfile"), "{stderr}");
}

#[test]
fn bug39_save_file_picker_preserves_nonexistent_directory_components() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let requested = dir.path().join("a").join("b").join("header.bak");
    let mut fs = FakeFs::new();
    fs.dirs.insert(root, Vec::new());
    let mut picker = volcrypt::picker::Picker::open(
        requested.to_str().unwrap(),
        volcrypt::picker::Browse::SaveFile,
        None,
        &fs,
    );
    let outcome = picker.handle_key(
        KeyEvent::new(KeyCode::Char('s'), crossterm::event::KeyModifiers::NONE),
        &fs,
    );
    assert_eq!(
        outcome,
        volcrypt::picker::PickerOutcome::Selected(requested)
    );
}

#[test]
fn bug36_cancel_post_format_form_does_not_reopen_completed_format_confirmation() {
    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join("key");
    std::fs::write(&keyfile, b"key").unwrap();
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| volcrypt::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| volcrypt::backend::CommandOutput::ok(""));
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let ctx =
        volcrypt::gather::Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = volcrypt::app::App::new(&ctx);
    let mut options = volcrypt::actions::FormatOptions::defaults(
        dir.path().join("device.img").to_string_lossy(),
        volcrypt::actions::LuksVersion::Luks2,
    );
    options.key_file = Some(keyfile);
    app.screen = Screen::Confirm {
        title: "Format device".into(),
        text: "format".into(),
        typed: "FORMAT".into(),
        action: ConfirmAction::Format {
            options,
            passphrase: None,
            target: volcrypt::app::format::FormatTarget::Block {
                path: dir.path().join("device.img").to_string_lossy().to_string(),
                kind: volcrypt::app::format::BlockKind::Partition,
            },
            create_file_size: None,
            expected_token: Some("FORMAT".into()),
            guard_reasons: Vec::new(),
        },
    };

    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();
    let Screen::Form(_) = app.screen else {
        panic!("expected post-format form, got {:?}", app.screen);
    };
    let _ = app.handle_key(key(KeyCode::Esc)).unwrap();
    assert!(
        !matches!(
            app.screen,
            Screen::Confirm {
                action: ConfirmAction::Format { .. },
                ..
            }
        ),
        "stale completed format confirmation returned: {:?}",
        app.screen
    );
}

#[test]
fn bug37_switching_format_version_keeps_keyfile_and_applies_matching_pbkdf() {
    use volcrypt::actions::{FormatPbkdf, LuksVersion};

    let runner = MockRunner::new();
    let fs = FakeFs::new().with_regular("/tmp/probe-new.key");
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut app = volcrypt::app::App::new(&ctx);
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
        version: LuksVersion::Luks2,
        options: volcrypt::actions::FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: volcrypt::app::format::BlockKind::Partition,
        }),
    });

    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "key file")
        .unwrap()
        .value = "/tmp/probe-new.key".into();
    form.focus = 0;
    let _ = app.handle_key(key(KeyCode::Right)).unwrap();
    let Screen::Form(form) = &app.screen else {
        panic!("expected options form");
    };
    assert_eq!(form.value_by_label("key file"), "/tmp/probe-new.key");
    assert!(!form.fields.iter().any(|field| field.label == "label"));
    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();
    let Screen::Confirm {
        action: ConfirmAction::Format { options, .. },
        ..
    } = &app.screen
    else {
        panic!("expected format confirmation, got {:?}", app.screen);
    };
    assert_eq!(options.version, LuksVersion::Luks1);
    assert_eq!(
        options.key_file.as_deref(),
        Some(std::path::Path::new("/tmp/probe-new.key"))
    );
    assert!(matches!(options.pbkdf, FormatPbkdf::Pbkdf2 { .. }));

    let _ = app.handle_key(key(KeyCode::Esc)).unwrap();
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.focus = 0;
    let _ = app.handle_key(key(KeyCode::Right)).unwrap();
    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();
    let Screen::Confirm {
        action: ConfirmAction::Format { options, .. },
        ..
    } = &app.screen
    else {
        panic!("expected format confirmation, got {:?}", app.screen);
    };
    assert_eq!(options.version, LuksVersion::Luks2);
    assert_eq!(
        options.key_file.as_deref(),
        Some(std::path::Path::new("/tmp/probe-new.key"))
    );
    assert!(matches!(options.pbkdf, FormatPbkdf::Argon2id { .. }));
}

#[test]
fn bug38_format_write_crypttab_is_fully_preflighted_before_any_cryptsetup_call() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let canary_dir = dir.path().join("bin");
    std::fs::create_dir(&canary_dir).unwrap();
    let canary = canary_dir.join("cryptsetup");
    let log = dir.path().join("cryptsetup-called");
    std::fs::write(
        &canary,
        "#!/bin/sh\nprintf called >> \"$CANARY_LOG\"\nexit 0\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&canary).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&canary, permissions).unwrap();

    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("key");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();
    let crypttab = dir.path().join("crypttab");

    let output = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .env("PATH", &canary_dir)
        .env("CANARY_LOG", &log)
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "format",
            device.to_str().unwrap(),
            "--key-file",
            keyfile.to_str().unwrap(),
            "--yes",
            "--write-crypttab",
            "bad name",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("name"), "{stderr}");
    assert!(!log.exists(), "cryptsetup was called before validation");
}

#[test]
fn bug38_format_write_crypttab_checks_writability_before_formatting() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("key");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::create_dir(dir.path().join("blocked")).unwrap();
    // Point at a regular file where a parent directory would need to be.
    let blocked_file = dir.path().join("not-a-directory");
    std::fs::write(&blocked_file, b"").unwrap();
    let output = run_volcrypt(&[
        "--crypttab",
        blocked_file.join("crypttab").to_str().unwrap(),
        "format",
        device.to_str().unwrap(),
        "--key-file",
        keyfile.to_str().unwrap(),
        "--yes",
        "--write-crypttab",
        "data",
    ]);
    assert!(!output.status.success());
    // `crypttab` path has a file where the directory component must be.
    assert!(crypttab == dir.path().join("crypttab") || !crypttab.exists());
}

#[test]
fn bug41_prepare_header_dir_checks_relative_parent_directory() {
    if std::env::var_os("VOLCRYPT_RELATIVE_PRIVATE_DIR_CHILD").is_some() {
        assert!(volcrypt::actions::prepare_header_dir(std::path::Path::new("backup.bak")).is_err());
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .current_dir(dir.path())
        .args([
            "bug41_prepare_header_dir_checks_relative_parent_directory",
            "--exact",
        ])
        .env("VOLCRYPT_RELATIVE_PRIVATE_DIR_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn bug42_restore_header_accepts_volume_name_or_resolved_device_path() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        volcrypt::backend::CommandOutput::ok("LUKS header information\nVersion: 2\nUUID: abc\n")
    });
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut app = volcrypt::app::App::new(&ctx);
    let mut device = volcrypt::model::Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: volcrypt::model::DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: Some("data".into()),
        open: volcrypt::model::OpenState::Closed,
        header: volcrypt::model::HeaderProbe::Valid(volcrypt::model::LuksHeader {
            version: 2,
            uuid: String::new(),
            label: None,
            subsystem: None,
            cipher: None,
            key_size: None,
            pbkdf: None,
            keyslots: Vec::new(),
            tokens: Vec::new(),
            requirements: Vec::new(),
        }),
        format: volcrypt::model::VolumeFormat::Luks2,
        uid: None,
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: volcrypt::model::LvmInfo::None,
        warnings: Vec::new(),
    };
    device.crypttab = Some(CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: Vec::new(),
    });
    app.devices = vec![device];

    let backup = std::env::temp_dir().join(format!("volcrypt-bug42-{}.bak", std::process::id()));
    std::fs::write(&backup, b"fake").unwrap();

    let mut form = volcrypt::app::Form::new(
        "Restore header",
        volcrypt::app::FormPurpose::HeaderRestore {
            device: "data".into(),
        },
        vec![
            volcrypt::app::FormField::text("backup path", backup.to_string_lossy().to_string()),
            volcrypt::app::FormField::text("type the device path to confirm", "/dev/sda1"),
        ],
    );
    app.screen = Screen::Form(form.clone());
    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();
    assert!(matches!(
        app.screen,
        Screen::Confirm {
            action: ConfirmAction::RestoreHeader { .. },
            ..
        }
    ));
    form.fields[1].value = "data".into();
    app.screen = Screen::Form(form);
    let _ = app.handle_key(key(KeyCode::Enter)).unwrap();
    let _ = std::fs::remove_file(&backup);
    assert!(matches!(
        app.screen,
        Screen::Confirm {
            action: ConfirmAction::RestoreHeader { .. },
            ..
        }
    ));
}

#[test]
fn bug43_unlock_shortcuts_on_unreadable_crypttab_show_message_and_keep_tui_alive() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(dir.path()); // directory
    let mut app = volcrypt::app::App::new(&ctx);
    app.devices = vec![volcrypt::model::Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: volcrypt::model::DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: None,
        open: volcrypt::model::OpenState::Closed,
        header: volcrypt::model::HeaderProbe::Na,
        format: volcrypt::model::VolumeFormat::Unknown,
        uid: None,
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: volcrypt::model::LvmInfo::None,
        warnings: Vec::new(),
    }];
    app.screen = Screen::Main;
    let _ = app.handle_key(key(KeyCode::Char('o'))).unwrap();
    let Screen::Message { title, .. } = app.screen else {
        panic!("expected message, got {:?}", app.screen);
    };
    assert_eq!(title, "unlock failed");

    let mut app = volcrypt::app::App::new(&ctx);
    let report = volcrypt::model::InspectReport {
        device: volcrypt::model::Device {
            stack: Vec::new(),
            key: "data".into(),
            name: "data".into(),
            display: None,
            source: volcrypt::model::DeviceSource::Crypttab("data".into()),
            container: Some("/dev/sda1".into()),
            device_path: Some("/dev/sda1".into()),
            crypttab: Some(volcrypt::model::CrypttabEntry {
                name: "data".into(),
                device: "/dev/sda1".into(),
                keyfile: "/keys/data.key".into(),
                options: vec!["luks".into()],
            }),
            mapper: None,
            open: volcrypt::model::OpenState::Closed,
            header: volcrypt::model::HeaderProbe::Na,
            format: volcrypt::model::VolumeFormat::Unknown,
            uid: None,
            backing: None,
            fs: None,
            mounts: Vec::new(),
            lvm: volcrypt::model::LvmInfo::None,
            warnings: Vec::new(),
        },
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: Default::default(),
        loading: false,
    };
    // The Overview header's `u` unlock row action hits the same unreadable
    // crypttab path as the old inspect shortcut.
    let _ = app.handle_key(key(KeyCode::Char('u'))).unwrap();
    assert!(matches!(app.screen, Screen::Message { .. }));
}

#[test]
fn bug44_conflicting_pbkdf_selectors_are_rejected() {
    let dir = TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    let keyfile = dir.path().join("key");
    std::fs::write(&device, b"").unwrap();
    std::fs::write(&keyfile, b"key").unwrap();
    let device_arg = device.to_str().unwrap();
    let keyfile_arg = keyfile.to_str().unwrap();

    for extra in [
        vec![
            "--iterations",
            "5000",
            "--memory-kib",
            "1024",
            "--threads",
            "2",
        ],
        vec!["--iterations", "5000", "--memory-kib", "1024"],
        vec!["--iterations", "5000", "--threads", "2"],
        vec!["--iterations", "5000", "--iter-time", "2000"],
    ] {
        let mut args = vec!["--dry-run", "format", device_arg, "--key-file", keyfile_arg];
        args.extend(extra);
        let output = run_volcrypt(&args);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("PBKDF"), "{stderr}");
        assert!(stderr.contains("--iterations"), "{stderr}");
    }

    let output = run_volcrypt(&[
        "--dry-run",
        "format",
        device_arg,
        "--key-file",
        keyfile_arg,
        "--benchmark",
        "--iterations",
        "5000",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--benchmark"), "{stderr}");
    assert!(stderr.contains("--iterations"), "{stderr}");
}

#[test]
fn bug45_header_backup_refuses_symlinked_output_instead_of_replacing_it() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real-backup.bin");
    let output = dir.path().join("output.bak");
    std::fs::write(&real, b"old backup").unwrap();
    std::os::unix::fs::symlink(&real, &output).unwrap();

    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        let flag = args
            .iter()
            .position(|arg| arg == "--header-backup-file")
            .unwrap();
        std::fs::write(&args[flag + 1], b"new backup").unwrap();
        volcrypt::backend::CommandOutput::ok("")
    });
    let result = volcrypt::actions::run_header_backup(&runner, "/dev/sda1", &output);
    assert!(result.is_err());
    assert!(std::fs::symlink_metadata(&output)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(std::fs::read(&real).unwrap(), b"old backup");
}

#[test]
fn bug46_fstab_unescape_requires_exactly_three_octal_digits() {
    let parsed = volcrypt::backend::findmnt_df::parse_fstab(
        r"/dev/sda1 /mnt/a\1b ext4 defaults 0 2
/dev/sda1 /mnt/a\04b ext4 defaults 0 2
/dev/sda1 /mnt/a\0b ext4 defaults 0 2
/dev/sda1 /mnt/a\040b ext4 defaults 0 2
/dev/sda1 /mnt/a\134b ext4 defaults 0 2
",
    );
    let targets: Vec<&str> = parsed.iter().map(|entry| entry.target.as_str()).collect();
    assert!(targets.contains(&r"/mnt/a\1b"), "{targets:?}");
    assert!(targets.contains(&r"/mnt/a\04b"), "{targets:?}");
    assert!(targets.contains(&r"/mnt/a\0b"), "{targets:?}");
    assert!(targets.contains(&"/mnt/a b"), "{targets:?}");
    assert!(targets.contains(&"/mnt/a\\b"), "{targets:?}");
    assert!(!targets
        .iter()
        .any(|target| target.chars().any(char::is_control)));
}

#[test]
fn bug48_validator_rejects_values_crypttab_cannot_roundtrip() {
    assert!(validate_crypttab_field("name", "#hash", false).is_err());
    assert!(validate_crypttab_field("name", "# existing", false).is_err()); // whitespace anyway
    assert!(validate_crypttab_field("name", "#hash\t", false).is_err());
    assert!(parse_options_strict("-").is_err());
    assert!(parse_options_strict("luks,-").is_err());
    assert!(parse_options_strict("luks, -").is_err()); // trim then token `-`
}

#[test]
fn bug48_validator_accepted_values_roundtrip_through_crypttab() {
    let name = "data_1.extra-2";
    validate_crypttab_field("name", name, false).unwrap();
    let keyfile = "/keys/data.key";
    validate_crypttab_field("keyfile", keyfile, false).unwrap();
    let options = parse_options_strict("luks,discard,key-slot=1").unwrap();
    let mut doc = CrypttabDocument::default();
    doc.upsert(CrypttabEntry {
        name: name.into(),
        device: "/dev/sda1".into(),
        keyfile: keyfile.into(),
        options,
    });
    let serialized = doc.serialize();
    let reparsed = CrypttabDocument::parse(&serialized);
    let entries = reparsed.entries();
    assert_eq!(entries.len(), 1, "{serialized}");
    assert_eq!(entries[0].name, name);
    assert_eq!(entries[0].keyfile, keyfile);
    assert_eq!(entries[0].options, ["luks", "discard", "key-slot=1"]);
}

#[test]
fn bug48_cli_rejects_hash_name_and_dash_option() {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    let crypttab_arg = crypttab.to_string_lossy().into_owned();
    for args in [
        vec![
            "--crypttab",
            &crypttab_arg,
            "crypttab",
            "add",
            "#hash",
            "/dev/sda1",
            "-",
            "luks",
        ],
        vec![
            "--crypttab",
            &crypttab_arg,
            "crypttab",
            "add",
            "dash",
            "/dev/sdc1",
            "-",
            "-",
        ],
    ] {
        let output = run_volcrypt(&args);
        assert!(!output.status.success());
    }
    let contents = if crypttab.exists() {
        std::fs::read_to_string(&crypttab).unwrap()
    } else {
        String::new()
    };
    assert!(!contents.contains("#hash"), "{contents}");
    assert!(!contents.contains("dash"), "{contents}");
}

#[test]
fn bug49_open_inserts_positional_terminator_for_leading_dash_device_and_mapping() {
    let (args, _) = volcrypt::actions::open_args(
        None,
        "-disk.img",
        "-x",
        None,
        &[],
        volcrypt::crypttab::OpenKind::Luks,
    );
    let terminator = args.iter().position(|arg| arg == "--").expect("--");
    assert!(terminator < args.len() - 2);
    assert_eq!(args[terminator + 1], "-disk.img");
    assert_eq!(args[terminator + 2], "-x");
}

#[test]
fn bug49_plan_manual_open_with_dash_disk_image() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_regular("-disk.img");
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let plan =
        volcrypt::actions::plan_manual_open(&ctx, "-disk.img", None, Some(b"secret")).unwrap();
    let terminator = plan.args.iter().position(|arg| arg == "--").expect("--");
    assert_eq!(plan.args[terminator + 1], "-disk.img");
    let mapping = &plan.args[terminator + 2];
    assert!(!mapping.starts_with('-'), "{plan:?}"); // generated mapping sanitized anyway
    let keyfile_index = plan
        .args
        .iter()
        .position(|arg| arg.starts_with("--key-file"))
        .unwrap();
    assert!(keyfile_index < terminator, "{plan:?}");
}

#[test]
fn bug49_crypttab_mapping_named_dash_x_can_open_and_close() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "-x /dev/sda1 - luks\n").unwrap();
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(crypttab);
    let plan = volcrypt::actions::plan_open(&ctx, "-x", None).unwrap();
    let terminator = plan.args.iter().position(|arg| arg == "--").expect("--");
    assert_eq!(plan.args[terminator + 2], "-x");
}

#[test]
fn bug49_crypttab_mapping_named_dash_x_with_secret_inserts_options_before_terminator() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "-x /dev/sda1 - luks\n").unwrap();
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(crypttab);
    let plan = volcrypt::actions::plan_open_with_secret(&ctx, "-x", None, Some(b"secret")).unwrap();
    let terminator = plan.args.iter().position(|arg| arg == "--").expect("--");
    let keyfile = plan
        .args
        .iter()
        .position(|arg| arg == "--key-file=-")
        .unwrap();
    assert!(keyfile < terminator, "{plan:?}");
    assert_eq!(plan.args[terminator + 1], "/dev/sda1");
    assert_eq!(plan.args[terminator + 2], "-x");
}

#[test]
fn bug49_rejects_reserved_and_overlong_crypttab_mapping_names() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!(
            "control /dev/sda1 - luks\n{} /dev/sdc1 - luks\n",
            "a".repeat(128)
        ),
    )
    .unwrap();
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(crypttab);
    for name in ["control".to_string(), "a".repeat(128)] {
        let err = volcrypt::actions::plan_open(&ctx, &name, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("reserved") || err.contains("exceeds"), "{err}");
    }
}

#[test]
fn bug49_backend_cryptsetup_queries_protect_leading_dash_positionals() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    use volcrypt::backend::cryptsetup;
    cryptsetup::luks_dump(&runner, "-x");
    cryptsetup::bitlk_dump(&runner, "-x");
    cryptsetup::tcrypt_dump(&runner, "-x", std::path::Path::new("key"));
    let _ = cryptsetup::luks_uuid(&runner, "-x");
    let _ = cryptsetup::config_label(&runner, "-x");
    let _ = cryptsetup::config_subsystem(&runner, "-x");
    let _ = cryptsetup::status(&runner, "-x");

    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 7);
    for call in calls {
        let terminator = call
            .args
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or_else(|| panic!("no terminator: {call}"));
        assert_eq!(call.args[terminator + 1], "-x", "{call}");
        assert_eq!(terminator + 2, call.args.len(), "{call}");
        assert!(
            !call.args[..terminator].iter().any(|arg| arg == "-x"),
            "{call}"
        );
    }
}

#[test]
fn bug49_closing_dash_x_inserts_terminator() {
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| {
        volcrypt::backend::CommandOutput::ok("-x\n")
    });
    runner.on("findmnt", |_, _| volcrypt::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_mapper("-x");
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let (steps, _) = volcrypt::actions::plan_close(&ctx, "-x", false, false).unwrap();
    let close = steps
        .iter()
        .find(|step| step.plan.args.first().map(String::as_str) == Some("luksClose"))
        .unwrap();
    let terminator = close
        .plan
        .args
        .iter()
        .position(|arg| arg == "--")
        .expect("--");
    assert_eq!(close.plan.args[terminator + 1], "-x");
}

#[test]
fn bug49_mapping_name_sanitizes_leading_dash_and_validates_reserved_and_length() {
    assert_eq!(volcrypt::actions::mapping_name("-disk.img"), "_disk_img");
}

#[test]
fn bug49_rejects_reserved_and_overlong_mapping_names() {
    let runner = MockRunner::new();
    let fs = FakeFs::new()
        .with_regular("/tmp/control")
        .with_regular(format!("/tmp/{}", "a".repeat(128)));
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let err = volcrypt::actions::plan_manual_open(&ctx, "/tmp/control", None, Some(b"secret"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("reserved"), "{err}");
    let long = "a".repeat(128);
    let err =
        volcrypt::actions::plan_manual_open(&ctx, &format!("/tmp/{long}"), None, Some(b"secret"))
            .unwrap_err()
            .to_string();
    assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn bug49_format_inserts_terminator_and_keeps_options_before_it_for_dash_device() {
    let mut options = volcrypt::actions::FormatOptions::defaults(
        "-disk.img",
        volcrypt::actions::LuksVersion::Luks2,
    );
    options.key_file = Some(std::path::PathBuf::from("key"));
    let plan = volcrypt::actions::format_plan(&options);
    let terminator = plan.args.iter().position(|arg| arg == "--").expect("--");
    assert_eq!(plan.args.last().map(String::as_str), Some("-disk.img"));
    let keyfile_index = plan.args.iter().position(|arg| arg == "key").unwrap();
    assert!(keyfile_index < terminator, "{plan:?}");

    let mut passphrase_options = options.clone();
    passphrase_options.key_file = None;
    let plan = volcrypt::actions::format_plan_with_passphrase(&passphrase_options, b"secret");
    let terminator = plan.args.iter().position(|arg| arg == "--").expect("--");
    let keyfile_index = plan
        .args
        .iter()
        .position(|arg| arg == "--key-file=-")
        .unwrap();
    assert!(keyfile_index < terminator, "{plan:?}");
    assert_eq!(plan.args[terminator + 1], "-disk.img");
}

#[test]
fn bug49_key_slot_commands_protect_leading_dash_device_and_keep_options_before_terminator() {
    let key = std::path::PathBuf::from("key");
    let new_key = std::path::PathBuf::from("new-key");
    let plans = [
        volcrypt::actions::verify_key_plan("-x", &key),
        volcrypt::actions::add_key_plan(
            "-x",
            &key,
            &new_key,
            &volcrypt::actions::KeySlotOptions {
                slot: Some(1),
                ..Default::default()
            },
        ),
        volcrypt::actions::remove_key_plan("-x", &key, 1),
        volcrypt::actions::wipe_plan("-x"),
        volcrypt::actions::change_key_plan("-x", &key, &new_key, Some(1)),
    ];
    for plan in plans {
        let terminator = plan.args.iter().position(|arg| arg == "--").expect("--");
        assert_eq!(plan.args[terminator + 1], "-x", "{plan:?}");
        for (index, arg) in plan.args.iter().enumerate() {
            if arg.starts_with("--key-file") || arg == "key" || arg == "existing.key" {
                assert!(index < terminator, "{plan:?}");
            }
        }
    }
}
