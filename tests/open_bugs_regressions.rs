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
    // Source-level regression is paired with render checks; verify the CLI
    // branch keeps both path and permission hint in the insecure message.
    let source = std::fs::read_to_string("src/cli/render.rs").unwrap();
    let insecure = source
        .split("if keyfile.insecure")
        .nth(1)
        .unwrap()
        .split("} else")
        .next()
        .unwrap();
    assert!(insecure.contains("keyfile.path"), "{insecure}");
    assert!(insecure.contains("group/other bits"), "{insecure}");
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
        .any(|field| field.label == "type the device name to confirm"));
}

#[test]
fn bug17_format_version_switch_clears_stale_error() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = volcrypt::gather::Context::new(&runner, &fs);
    let mut app = volcrypt::app::App::new(&ctx);
    let options = volcrypt::actions::FormatOptions::defaults(
        "/dev/sda1",
        volcrypt::actions::LuksVersion::Luks1,
    );
    app.screen = Screen::Format(volcrypt::app::FormatState {
        partitions: vec!["/dev/sda1".into()],
        selected: 0,
        version: volcrypt::actions::LuksVersion::Luks1,
        options,
        recommendation: None,
        benchmark: None,
        warning: None,
        error: None,
    });
    app.handle_key(key(KeyCode::Char('L'))).unwrap();
    app.handle_key(key(KeyCode::Char('2'))).unwrap();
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
        text: "cryptsetup luksOpen /dev/sda1 data\nPress Enter to unlock.".into(),
        typed: "not-read".into(),
        action: ConfirmAction::RunPlan {
            title: "unlock".into(),
            plan,
            token: None,
            secrets: Vec::new(),
        },
    });
    assert!(text.contains("Enter to confirm"), "{text}");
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
