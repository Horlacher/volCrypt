//! End-to-end TUI flow tests for the key dialogs.
//!
//! These drive real `App::handle_key` events through the same screens a user
//! sees, so the unlock/add/remove/change workflows stay smoke-tested without an
//! interactive terminal. They also pin down that toggling a key source drops the
//! hidden field instead of leaking a stale value into the executed command.

use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use tempfile::TempDir;

use volcrypt::actions::{CommandPlan, SecretFile};
use volcrypt::app::{App, ConfirmAction, Screen};
use volcrypt::backend::CommandOutput;
use volcrypt::gather::Context;
use volcrypt::model::{
    CrypttabEntry, Device, DeviceSource, HeaderProbe, KeySlot, LuksHeader, OpenState,
};
use volcrypt::testkit::{FakeFs, MockRunner};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn press(app: &mut App<'_>, code: KeyCode) {
    app.handle_key(key(code)).expect("handle key");
}

fn type_text(app: &mut App<'_>, text: &str) {
    for ch in text.chars() {
        press(app, KeyCode::Char(ch));
    }
}

fn tab(app: &mut App<'_>) {
    press(app, KeyCode::Tab);
}

fn backtab(app: &mut App<'_>) {
    press(app, KeyCode::BackTab);
}

fn enter(app: &mut App<'_>) {
    press(app, KeyCode::Enter);
}

fn choose_next(app: &mut App<'_>) {
    press(app, KeyCode::Right);
}

fn header() -> LuksHeader {
    LuksHeader {
        version: 2,
        uuid: "LUKS-UUID".into(),
        label: None,
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("512 bits".into()),
        pbkdf: Some("argon2id".into()),
        keyslots: vec![
            KeySlot {
                id: 0,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: Some("argon2id".into()),
                iterations: None,
                memory_kib: None,
                threads: None,
            },
            KeySlot {
                id: 1,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: Some("argon2id".into()),
                iterations: None,
                memory_kib: None,
                threads: None,
            },
        ],
        tokens: Vec::new(),
        requirements: Vec::new(),
    }
}

fn device() -> Device {
    Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        source: DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: None,
        open: OpenState::Closed,
        header: HeaderProbe::Valid(header()),
        format: volcrypt::model::VolumeFormat::Luks2,
        uid: None,
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

fn keys_screen() -> Screen {
    Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(header()),
        selected: 0,
        backup_exists: false,
        backup_check: None,
    }
}

fn crypttab_context<'a>(runner: &'a MockRunner, fs: &'a FakeFs, dir: &TempDir) -> Context<'a> {
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "data /dev/sda1 - luks\n").unwrap();
    Context::new(runner, fs).with_crypttab(path)
}

fn run_plan(app: &App<'_>) -> (String, CommandPlan, Option<String>, Vec<Arc<SecretFile>>) {
    match &app.screen {
        Screen::Confirm {
            action:
                ConfirmAction::RunPlan {
                    title,
                    plan,
                    token,
                    secrets,
                    ..
                },
            ..
        } => (title.clone(), plan.clone(), token.clone(), secrets.clone()),
        other => panic!("expected a run-plan confirmation, got {other:?}"),
    }
}

fn value_after<'a>(args: &'a [String], flag: &str) -> &'a str {
    let index = args
        .iter()
        .position(|arg| arg == flag)
        .unwrap_or_else(|| panic!("missing {flag} in {args:?}"));
    args.get(index + 1)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("missing value after {flag} in {args:?}"))
}

fn is_secret_path(path: &str) -> bool {
    let path = std::path::Path::new(path);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let parent = path
        .parent()
        .and_then(|parent| parent.file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("");
    (name.starts_with("volcrypt-secret-") || name == "secret") && parent.starts_with("volcrypt-")
}

#[test]
fn unlock_flow_uses_only_the_selected_source() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];

    press(&mut app, KeyCode::Char('O'));
    tab(&mut app);
    type_text(&mut app, "typed-pass");
    backtab(&mut app);
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "/tmp/unlock.key");
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let open = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksOpen"))
        .unwrap_or_else(|| panic!("no luksOpen call: {calls:?}"));
    assert!(
        open.args
            .iter()
            .any(|arg| arg == "--key-file=/tmp/unlock.key"),
        "{:?}",
        open.args
    );
    assert_eq!(open.stdin, None, "stale passphrase leaked into the plan");

    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('O'));
    tab(&mut app);
    type_text(&mut app, "fresh-pass");
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let open = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksOpen"))
        .unwrap_or_else(|| panic!("no luksOpen call: {calls:?}"));
    assert_eq!(open.stdin.as_deref(), Some(b"fresh-pass".as_slice()));
    assert!(open.args.iter().any(|arg| arg == "--key-file=-"));
    assert!(
        !open.args.iter().any(|arg| arg.contains("/tmp/unlock.key")),
        "stale key file leaked into the plan: {:?}",
        open.args
    );
}

#[test]
fn add_key_flow_drops_a_hidden_key_file_when_switching_to_passphrase() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    tab(&mut app);
    type_text(&mut app, "/tmp/stale-existing.key");
    backtab(&mut app);
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "old-pass");
    tab(&mut app);
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 3, "{calls:?}");
    let existing_key = value_after(&calls[0].args, "--key-file");
    assert!(is_secret_path(existing_key), "{existing_key}");
    assert_ne!(existing_key, "/tmp/stale-existing.key");
    assert_eq!(calls[1].args.last().map(String::as_str), Some("-"));
    assert!(calls[1].args.contains(&"--".to_string()));
    assert_eq!(calls[1].stdin.as_deref(), Some(b"new-pass".as_slice()));
    assert_eq!(value_after(&calls[1].args, "--key-file"), existing_key);
    assert_eq!(calls[2].args[2], "--key-file=-");
    assert_eq!(calls[2].stdin.as_deref(), Some(b"new-pass".as_slice()));
    // Success is reported on the status line, not a modal message.
    assert!(
        app.status
            .as_ref()
            .is_some_and(|status| status.title.starts_with("added key to '")),
        "{:?}",
        app.status
    );
    assert!(
        !matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );
}

#[test]
fn add_key_flow_drops_a_hidden_passphrase_when_switching_to_key_file() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "stale-pass");
    backtab(&mut app);
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "/tmp/real-existing.key");
    tab(&mut app);
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(
        value_after(&calls[0].args, "--key-file"),
        "/tmp/real-existing.key"
    );
    assert!(!is_secret_path(value_after(&calls[0].args, "--key-file")));
}

#[test]
fn f2_opens_label_editor() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];

    press(&mut app, KeyCode::F(2));

    match &app.screen {
        Screen::Form(form) => assert!(
            matches!(&form.purpose, volcrypt::app::FormPurpose::EditLabel { .. }),
            "{form:?}"
        ),
        other => panic!("expected label editor, got {other:?}"),
    }
}

#[test]
fn f5_refreshes_volumes() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    press(&mut app, KeyCode::F(5));

    assert!(!runner.calls().is_empty(), "refresh issued no probes");
}

#[test]
fn enter_opens_keyslot_editor() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Enter);

    match &app.screen {
        Screen::Form(form) => assert!(
            matches!(&form.purpose, volcrypt::app::FormPurpose::ChangeKey { .. }),
            "{form:?}"
        ),
        other => panic!("expected keyslot editor, got {other:?}"),
    }
}

#[test]
fn delete_removes_selected_keyslot() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Delete);

    match &app.screen {
        Screen::Form(form) => match &form.purpose {
            volcrypt::app::FormPurpose::RemoveKey { slot, .. } => assert_eq!(*slot, 1),
            other => panic!("expected remove key form, got {other:?}"),
        },
        other => panic!("expected remove key form, got {other:?}"),
    }
}

#[test]
fn remove_key_flow_works_for_both_sources() {
    let runner = MockRunner::new();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    app.screen = keys_screen();
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('r'));
    tab(&mut app);
    type_text(&mut app, "old-pass");
    enter(&mut app);

    let (_, plan, token, secrets) = run_plan(&app);
    assert_eq!(token.as_deref(), Some("remove"));
    assert_eq!(plan.args[0], "luksKillSlot");
    assert_eq!(plan.args[1], "/dev/sda1");
    assert_eq!(plan.args[2], "1");
    let passphrase_key = value_after(&plan.args, "--key-file").to_string();
    assert!(is_secret_path(&passphrase_key), "{passphrase_key}");
    assert_eq!(secrets.len(), 1);
    assert_eq!(std::fs::read(secrets[0].path()).unwrap(), b"old-pass");

    runner.clear_calls();
    type_text(&mut app, "remove");
    enter(&mut app);
    let calls = runner.calls_for("cryptsetup");
    let kill = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksKillSlot"))
        .unwrap_or_else(|| panic!("no luksKillSlot call: {calls:?}"));
    assert_eq!(kill.args, plan.args);

    app.screen = keys_screen();
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('r'));
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "/tmp/remove.key");
    enter(&mut app);

    let (_, plan, _, secrets) = run_plan(&app);
    assert!(secrets.is_empty());
    assert_eq!(value_after(&plan.args, "--key-file"), "/tmp/remove.key");
}

fn one_slot_luks_dump() -> String {
    "\
LUKS2 header:
  Version:        2
  UUID:           LUKS-UUID
  Cipher:         aes-xts-plain64
  Cipher key:     512 bits
  PBKDF:          argon2id
  Time cost:      4
  Memory:         1048576
  Threads:        4
  Keyslots:
    0: luks2
\tPBKDF:      argon2id
\tTime cost:  8
\tMemory:     1048576
\tThreads:    4
  Tokens:
"
    .to_string()
}

fn two_slot_luks_dump() -> String {
    "\
LUKS2 header:
  Version:        2
  UUID:           LUKS-UUID
  Cipher:         aes-xts-plain64
  Cipher key:     512 bits
  PBKDF:          argon2id
  Time cost:      4
  Memory:         1048576
  Threads:        4
  Keyslots:
    0: luks2
\tPBKDF:      argon2id
\tTime cost:  8
\tMemory:     1048576
\tThreads:    4
    1: luks2
\tPBKDF:      argon2id
\tTime cost:  8
\tMemory:     1048576
\tThreads:    4
  Tokens:
"
    .to_string()
}

fn refreshed_header(app: &App<'_>) -> Option<LuksHeader> {
    app.devices
        .iter()
        .find(|row| {
            row.key == "data"
                || row.key == "/dev/sda1"
                || row.container.as_deref() == Some("/dev/sda1")
                || row.device_path.as_deref() == Some("/dev/sda1")
        })
        .and_then(|row| row.header.header().cloned())
}

#[test]
fn remove_key_success_closes_the_form_and_refreshes_the_keys_screen() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let runner = MockRunner::new();
    let before = two_slot_luks_dump();
    let after = one_slot_luks_dump();
    let removed = Arc::new(AtomicBool::new(false));
    let removed_in_mock = removed.clone();
    runner.on("cryptsetup", move |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => {
                if removed_in_mock.load(Ordering::Relaxed) {
                    CommandOutput::ok(after.clone())
                } else {
                    CommandOutput::ok(before.clone())
                }
            }
            Some("luksKillSlot") => {
                removed_in_mock.store(true, Ordering::Relaxed);
                CommandOutput::ok("")
            }
            _ => CommandOutput::ok(""),
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = keys_screen();

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('r'));
    tab(&mut app);
    type_text(&mut app, "old-pass");
    enter(&mut app);
    type_text(&mut app, "remove");
    enter(&mut app);

    assert_eq!(
        app.status.as_ref().map(|status| status.title.as_str()),
        Some("removed key slot"),
        "{:?}",
        app.screen
    );
    match &app.screen {
        Screen::Keys {
            header, selected, ..
        } => {
            assert_eq!(
                header.as_ref().map(|header| header.keyslots.len()),
                Some(1),
                "keys screen kept the stale slot table: {header:?}"
            );
            assert_eq!(*selected, 0);
            assert_eq!(*header, refreshed_header(&app));
        }
        other => panic!("expected the refreshed keys screen, got {other:?}"),
    }
}

#[test]
fn remove_key_failure_keeps_the_form_for_a_retry() {
    let runner = MockRunner::new();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(dump.clone()),
            Some("luksKillSlot") => CommandOutput::fail(1, "bad passphrase"),
            _ => CommandOutput::ok(""),
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = keys_screen();

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('r'));
    tab(&mut app);
    type_text(&mut app, "wrong-pass");
    enter(&mut app);
    type_text(&mut app, "remove");
    enter(&mut app);
    assert!(
        matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );

    press(&mut app, KeyCode::Esc);
    match &app.screen {
        Screen::Form(form) => assert!(
            matches!(
                &form.purpose,
                volcrypt::app::FormPurpose::RemoveKey { slot: 1, .. }
            ),
            "{form:?}"
        ),
        other => panic!("expected the removal form for a retry, got {other:?}"),
    }
}

#[test]
fn change_key_success_closes_the_form_and_refreshes_the_keys_screen() {
    let runner = MockRunner::new();
    let dump = one_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut dev = device();
    dev.key = "/dev/sda1".into();
    dev.header = HeaderProbe::Valid(header());
    app.devices = vec![dev];
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('e'));
    tab(&mut app);
    type_text(&mut app, "old-pass");
    tab(&mut app);
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    enter(&mut app);
    enter(&mut app);

    assert_eq!(
        app.status.as_ref().map(|status| status.title.as_str()),
        Some("edited key slot"),
        "{:?}",
        app.screen
    );
    match &app.screen {
        Screen::Keys { header, .. } => {
            assert_eq!(*header, refreshed_header(&app));
        }
        other => panic!("expected the refreshed keys screen, got {other:?}"),
    }
}

#[test]
fn wipe_success_closes_the_form_and_refreshes_the_keys_screen() {
    let runner = MockRunner::new();
    let dump = one_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('w'));
    type_text(&mut app, "/dev/sda1");
    enter(&mut app);
    type_text(&mut app, "WIPE");
    enter(&mut app);
    assert!(
        matches!(&app.screen, Screen::Message { title, .. } if title == "wipe ok"),
        "{:?}",
        app.screen
    );

    press(&mut app, KeyCode::Esc);
    match &app.screen {
        Screen::Keys {
            header, selected, ..
        } => {
            assert_eq!(header.as_ref().map(|header| header.keyslots.len()), Some(1));
            assert_eq!(*selected, 0);
            assert_eq!(*header, refreshed_header(&app));
        }
        other => panic!("expected the refreshed keys screen, got {other:?}"),
    }
}

#[test]
fn restore_header_success_closes_the_form() {
    let runner = MockRunner::new();
    let dump = one_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let backup = dir.path().join("data.bak");
    std::fs::write(&backup, b"fake header").unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];

    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "Enter must open inspect, got {:?}",
        app.screen
    );
    // R (restore) lives on the Volume header section now.
    press(&mut app, KeyCode::Tab); // Findings
    press(&mut app, KeyCode::Tab); // Container
    press(&mut app, KeyCode::Tab); // Volume header
    press(&mut app, KeyCode::Char('R'));
    type_text(&mut app, &backup.to_string_lossy());
    tab(&mut app);
    type_text(&mut app, "/dev/sda1");
    enter(&mut app);
    type_text(&mut app, "RESTORE");
    enter(&mut app);
    assert!(
        matches!(&app.screen, Screen::Message { title, .. } if title == "header restored"),
        "{:?}",
        app.screen
    );

    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "expected inspect below the form, got {:?}",
        app.screen
    );
}

#[test]
fn keys_action_from_inspect_opens_keys_for_standalone_path() {
    let runner = MockRunner::new();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let mut app = App::new(&ctx);
    let mut row = device();
    row.key = "/dev/sda1".into();
    row.name = "/dev/sda1".into();
    row.source = DeviceSource::Standalone;
    row.crypttab = None;
    app.devices = vec![row];

    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "Enter must open inspect, got {:?}",
        app.screen
    );
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char('K'));
    match &app.screen {
        Screen::Keys { device, .. } => assert_eq!(device, "/dev/sda1"),
        other => panic!("expected the keys screen, got {other:?}"),
    }
}

#[test]
fn remove_key_confirmation_escape_returns_to_the_form() {
    let runner = MockRunner::new();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = keys_screen();

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('r'));
    tab(&mut app);
    type_text(&mut app, "old-pass");
    enter(&mut app);
    press(&mut app, KeyCode::Esc);

    match &app.screen {
        Screen::Form(form) => assert!(
            matches!(
                &form.purpose,
                volcrypt::app::FormPurpose::RemoveKey { slot: 1, .. }
            ),
            "{form:?}"
        ),
        other => panic!("expected the removal form, got {other:?}"),
    }
}

#[test]
fn change_key_flow_works_for_both_sources() {
    let runner = MockRunner::new();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok(dump.clone())
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut dev = device();
    dev.key = "/dev/sda1".into();
    dev.header = HeaderProbe::Valid(header());
    app.devices = vec![dev];

    app.screen = keys_screen();
    press(&mut app, KeyCode::Char('e'));
    tab(&mut app);
    type_text(&mut app, "old-pass");
    tab(&mut app);
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    type_text(&mut app, "new-pass");
    tab(&mut app);
    enter(&mut app);

    let (_, plan, token, secrets) = run_plan(&app);
    assert_eq!(token.as_deref(), None);
    assert_eq!(plan.args[0], "luksChangeKey");
    assert!(plan.args.contains(&"/dev/sda1".to_string()));
    assert_eq!(plan.args.last().map(String::as_str), Some("-"));
    assert!(plan.args.contains(&"--".to_string()));
    assert_eq!(plan.stdin.as_deref(), Some(b"new-pass".as_slice()));
    // Prefilled from the selected key slot (keys screen selected=0 -> slot id 0).
    assert_eq!(value_after(&plan.args, "--key-slot"), "0");
    let old_key = value_after(&plan.args, "--key-file").to_string();
    assert!(is_secret_path(&old_key), "{old_key}");
    assert_eq!(secrets.len(), 1);
    assert_eq!(std::fs::read(secrets[0].path()).unwrap(), b"old-pass");

    app.screen = keys_screen();
    press(&mut app, KeyCode::Char('e'));
    tab(&mut app);
    type_text(&mut app, "stale-pass");
    backtab(&mut app);
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "/tmp/current.key");
    tab(&mut app);
    choose_next(&mut app);
    tab(&mut app);
    type_text(&mut app, "/tmp/new.key");
    tab(&mut app);
    enter(&mut app);

    let (_, plan, _, secrets) = run_plan(&app);
    assert!(secrets.is_empty(), "stale passphrase leaked into secrets");
    assert_eq!(plan.args[2], "/tmp/new.key");
    assert_eq!(value_after(&plan.args, "--key-file"), "/tmp/current.key");
    assert_eq!(value_after(&plan.args, "--key-slot"), "0");
}

fn form_labels(app: &App<'_>) -> Vec<String> {
    match &app.screen {
        Screen::Form(form) => form
            .fields
            .iter()
            .map(|field| field.label.clone())
            .collect(),
        other => panic!("expected a form, got {other:?}"),
    }
}

fn form_error(app: &App<'_>) -> String {
    match &app.screen {
        Screen::Form(form) => form.error.clone().unwrap_or_default(),
        other => panic!("expected a form, got {other:?}"),
    }
}

fn focus_field(app: &mut App<'_>, label: &str) {
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected a form");
    };
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == label)
        .unwrap_or_else(|| panic!("missing field {label}"));
    form.cursor = form.fields[form.focus].value.chars().count();
}

fn set_field(app: &mut App<'_>, label: &str, value: &str) {
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected a form");
    };
    let field = form
        .fields
        .iter_mut()
        .find(|field| field.label == label)
        .unwrap_or_else(|| panic!("missing field {label}"));
    field.value = value.into();
}

fn fill_add_key_required(app: &mut App<'_>) {
    set_field(app, "existing key file path", "/tmp/old.key");
    set_field(app, "new passphrase", "new-pass");
    set_field(app, "repeat new passphrase", "new-pass");
}

fn enable_advanced_options(app: &mut App<'_>) {
    focus_field(app, "advanced options");
    choose_next(app);
}

fn choose_argon2id(app: &mut App<'_>) {
    focus_field(app, "pbkdf");
    choose_next(app);
}

#[test]
fn add_key_advanced_toggle_shows_and_hides_pbkdf_fields() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    assert!(!form_labels(&app).contains(&"pbkdf".into()));

    enable_advanced_options(&mut app);
    assert!(form_labels(&app).contains(&"pbkdf".into()));
    // The default PBKDF still exposes a time cost: --iter-time works with it.
    assert!(form_labels(&app).contains(&"time cost (ms)".into()));
    assert!(!form_labels(&app).contains(&"memory (KiB)".into()));

    choose_argon2id(&mut app);
    let labels = form_labels(&app);
    assert!(labels.contains(&"time cost (ms)".into()));
    assert!(labels.contains(&"memory (KiB)".into()));
    assert!(labels.contains(&"parallel threads".into()));

    focus_field(&mut app, "advanced options");
    choose_next(&mut app);
    let labels = form_labels(&app);
    assert!(!labels.contains(&"pbkdf".into()));
    assert!(!labels.contains(&"time cost (ms)".into()));
}

#[test]
fn add_key_hidden_advanced_values_do_not_leak_into_the_command() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    choose_argon2id(&mut app);
    set_field(&mut app, "time cost (ms)", "1200");
    set_field(&mut app, "memory (KiB)", "4096");
    set_field(&mut app, "parallel threads", "2");

    focus_field(&mut app, "advanced options");
    choose_next(&mut app);
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let add = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksAddKey"))
        .unwrap_or_else(|| panic!("no luksAddKey call: {calls:?}"));
    for flag in [
        "--pbkdf",
        "--iter-time",
        "--pbkdf-memory",
        "--pbkdf-parallel",
        "--pbkdf-force-iterations",
    ] {
        assert!(
            !add.args.iter().any(|arg| arg == flag),
            "{flag} leaked into {:?}",
            add.args
        );
    }
}

#[test]
fn add_key_slot_under_advanced_reaches_cryptsetup() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    set_field(&mut app, "slot (empty = next)", "4");
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let add = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksAddKey"))
        .unwrap_or_else(|| panic!("no luksAddKey call: {calls:?}"));
    assert_eq!(value_after(&add.args, "--key-slot"), "4");
}

#[test]
fn add_key_passes_visible_advanced_options_to_cryptsetup() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    choose_argon2id(&mut app);
    set_field(&mut app, "time cost (ms)", "1500");
    set_field(&mut app, "memory (KiB)", "2048");
    set_field(&mut app, "parallel threads", "2");
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let add = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksAddKey"))
        .unwrap_or_else(|| panic!("no luksAddKey call: {calls:?}"));
    assert_eq!(value_after(&add.args, "--pbkdf"), "argon2id");
    assert_eq!(value_after(&add.args, "--iter-time"), "1500");
    assert_eq!(value_after(&add.args, "--pbkdf-memory"), "2048");
    assert_eq!(value_after(&add.args, "--pbkdf-parallel"), "2");
}

#[test]
fn add_key_on_a_detached_header_targets_the_header_file() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();
    let mut row = device();
    row.key = "/dev/sda1".into();
    row.crypttab = Some(CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec!["luks".into(), "header=/mnt/usb/hdr.img".into()],
    });
    app.devices = vec![row];

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    assert!(
        calls
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksAddKey")),
        "no luksAddKey call: {calls:?}"
    );
    for call in &calls {
        assert!(
            call.args
                .windows(2)
                .any(|pair| pair == ["--header", "/mnt/usb/hdr.img"]),
            "call without the detached header: {:?}",
            call.args
        );
    }
}

#[test]
fn repair_header_flow_checks_the_read_back_then_backs_up_and_repairs() {
    use std::os::unix::fs::PermissionsExt;

    const DUMP: &str =
        "LUKS header information\nVersion:        2\nUUID:           uuid-1\nCipher:         aes-xts-plain64\n";
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksHeaderBackup") {
            if let Some(pos) = args.iter().position(|arg| arg == "--header-backup-file") {
                if let Some(path) = args.get(pos + 1) {
                    std::fs::write(path, DUMP).expect("write backup fixture");
                }
            }
        }
        CommandOutput::ok(DUMP)
    });
    runner.on("dmsetup", |_, _| CommandOutput::ok(""));
    runner.on("lsblk", |_, _| CommandOutput::ok(""));
    runner.on("findmnt", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backup = dir.path().join("data.pre-repair.bak");
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = Screen::Form(volcrypt::app::Form::new(
        "Repair header metadata of data",
        volcrypt::app::FormPurpose::HeaderRepair {
            device: "data".into(),
        },
        vec![
            volcrypt::app::FormField::text("header backup path", backup.to_string_lossy()),
            volcrypt::app::FormField::text("type the device name or path to confirm", "wrong"),
        ],
    ));

    enter(&mut app);
    assert!(
        form_error(&app).contains("device path read-back did not match"),
        "mismatch must keep the form open: {:?}",
        app.screen
    );

    set_field(&mut app, "type the device name or path to confirm", "data");
    runner.clear_calls();
    enter(&mut app);
    assert!(
        matches!(
            app.screen,
            Screen::Confirm {
                action: ConfirmAction::RepairHeader { .. },
                ..
            }
        ),
        "expected the repair confirmation, got {:?}",
        app.screen
    );

    type_text(&mut app, "REPAIR");
    enter(&mut app);
    match &app.screen {
        Screen::Message { title, text } => {
            assert_eq!(title, "header repaired");
            assert!(text.contains(&backup.display().to_string()), "{text}");
        }
        other => panic!("expected the repair result message, got {other:?}"),
    }
    assert!(backup.exists(), "the pre-repair backup was written");
    let actions: Vec<String> = runner
        .calls_for("cryptsetup")
        .iter()
        .filter_map(|call| call.args.first().cloned())
        .collect();
    let backup_at = actions
        .iter()
        .position(|action| *action == "luksHeaderBackup")
        .expect("backup ran");
    let repair_at = actions
        .iter()
        .position(|action| *action == "repair")
        .expect("repair ran");
    assert!(
        backup_at < repair_at,
        "backup must run before repair: {actions:?}"
    );
}

#[test]
fn keys_screen_v_records_the_backup_verdict() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(header()),
        selected: 0,
        backup_exists: true,
        backup_check: None,
    };

    press(&mut app, KeyCode::Char('v'));

    let Screen::Keys {
        backup_exists,
        backup_check,
        ..
    } = &app.screen
    else {
        panic!("expected the keys screen, got {:?}", app.screen);
    };
    let check = backup_check.as_ref().expect("v stores a backup check");
    // The default backup path does not exist in the test environment.
    assert_eq!(check.verdict, volcrypt::model::HeaderBackupVerdict::Missing);
    assert!(!backup_exists);
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| call.args.first().map(String::as_str) == Some("luksDump")),
        "verification must not run mutating commands: {:?}",
        runner.calls_for("cryptsetup")
    );
}

#[test]
fn add_key_passes_time_cost_with_the_default_pbkdf() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    set_field(&mut app, "time cost (ms)", "3000");
    runner.clear_calls();
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let add = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksAddKey"))
        .unwrap_or_else(|| panic!("no luksAddKey call: {calls:?}"));
    assert_eq!(value_after(&add.args, "--iter-time"), "3000");
    assert!(!add.args.iter().any(|arg| arg == "--pbkdf"));
}

#[test]
fn add_key_rejects_an_invalid_slot_before_running_anything() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    set_field(&mut app, "slot (empty = next)", "not-a-slot");
    runner.clear_calls();
    enter(&mut app);

    assert!(form_error(&app).contains("slot"), "{:?}", app.screen);
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn add_key_rejects_zero_and_overflow_advanced_numbers() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    choose_argon2id(&mut app);

    set_field(&mut app, "time cost (ms)", "0");
    runner.clear_calls();
    enter(&mut app);
    assert!(
        form_error(&app).contains("time cost (ms)"),
        "{:?}",
        app.screen
    );
    assert!(runner.calls_for("cryptsetup").is_empty());

    set_field(&mut app, "time cost (ms)", "1000");
    set_field(&mut app, "parallel threads", "999999999999");
    enter(&mut app);
    assert!(
        form_error(&app).contains("parallel threads"),
        "{:?}",
        app.screen
    );
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn add_key_rejects_argon2_for_a_luks1_header() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut luks1 = device();
    if let HeaderProbe::Valid(header) = &mut luks1.header {
        header.version = 1;
    }
    app.devices = vec![luks1];
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    fill_add_key_required(&mut app);
    enable_advanced_options(&mut app);
    choose_argon2id(&mut app);
    runner.clear_calls();
    enter(&mut app);

    assert!(
        form_error(&app).contains("argon2 is only supported on LUKS2"),
        "{:?}",
        app.screen
    );
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn keys_screen_refreshes_and_clamps_when_popped() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];

    let mut stale = header();
    for id in 2..5 {
        stale.keyslots.push(KeySlot {
            id,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: None,
            memory_kib: None,
            threads: None,
        });
    }
    app.back_stack = vec![Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(stale),
        selected: 4,
        backup_exists: true,
        backup_check: None,
    }];
    app.screen = Screen::Message {
        title: "create key".into(),
        text: "ok".into(),
    };

    press(&mut app, KeyCode::Enter);

    match &app.screen {
        Screen::Keys {
            header,
            selected,
            backup_exists,
            ..
        } => {
            assert_eq!(header.as_ref().map(|header| header.keyslots.len()), Some(2));
            assert_eq!(*selected, 1);
            assert_eq!(
                *backup_exists,
                volcrypt::actions::default_header_backup_path("sda1").exists()
            );
        }
        other => panic!("expected the refreshed keys screen, got {other:?}"),
    }
}

#[test]
fn keys_screen_clears_the_table_for_an_invalid_header_when_popped() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut wiped = device();
    wiped.header = HeaderProbe::Invalid;
    app.devices = vec![wiped];
    app.back_stack = vec![Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(header()),
        selected: 1,
        backup_exists: true,
        backup_check: None,
    }];
    app.screen = Screen::Message {
        title: "wipe".into(),
        text: "ok".into(),
    };

    press(&mut app, KeyCode::Enter);

    match &app.screen {
        Screen::Keys {
            header, selected, ..
        } => {
            assert!(header.is_none());
            assert_eq!(*selected, 0);
        }
        other => panic!("expected the refreshed keys screen, got {other:?}"),
    }
}

#[test]
fn filter_applies_live_and_escape_restores_previous_filter() {
    let runner = MockRunner::new();
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_block("/dev/sdb1");
    let ctx = Context::new(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut a = device();
    a.key = "alpha".into();
    a.name = "alpha".into();
    a.source = DeviceSource::Crypttab("alpha".into());
    a.device_path = Some("/dev/sda1".into());
    let mut b = device();
    b.key = "beta".into();
    b.name = "beta".into();
    b.source = DeviceSource::Crypttab("beta".into());
    b.device_path = Some("/dev/sdb1".into());
    app.devices = vec![a, b];

    press(&mut app, KeyCode::Char('/'));
    type_text(&mut app, "beta");
    assert_eq!(app.filter, "beta");
    let visible = app.visible_indices();
    assert_eq!(visible.len(), 1);
    assert_eq!(app.devices[visible[0]].name, "beta");

    press(&mut app, KeyCode::Esc);
    assert_eq!(app.filter, "");
    assert_eq!(app.visible_indices().len(), 2);

    press(&mut app, KeyCode::Char('/'));
    type_text(&mut app, "alpha");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.filter, "alpha");
    assert!(app.filter_input.is_none());
}

#[test]
fn label_edit_flow_targets_the_container_and_runs_cryptsetup_config() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir).with_fstab(dir.path().join("fstab"));
    let mut app = App::new(&ctx);
    let mut dev = device();
    if let HeaderProbe::Valid(header) = &mut dev.header {
        header.label = Some("old".into());
    }
    app.devices = vec![dev];

    press(&mut app, KeyCode::Char('L'));
    type_text(&mut app, "-new");
    enter(&mut app);

    let plan = match &app.screen {
        Screen::Confirm {
            action: ConfirmAction::EditLabel { plan, .. },
            ..
        } => plan.clone(),
        other => panic!("expected label confirmation, got {other:?}"),
    };
    assert_eq!(plan.args, ["config", "--label", "old-new", "/dev/sda1"]);

    runner.clear_calls();
    type_text(&mut app, "label");
    enter(&mut app);
    let calls = runner.calls_for("cryptsetup");
    let config = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("config"))
        .unwrap_or_else(|| panic!("no cryptsetup config call: {calls:?}"));
    assert_eq!(config.args, plan.args);
    // Success closes the label form instead of reopening it.
    assert!(
        matches!(app.screen, Screen::Main),
        "expected the volumes screen below the form, got {:?}",
        app.screen
    );
    assert_eq!(
        app.status.as_ref().map(|status| status.title.as_str()),
        Some("updated label")
    );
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

#[test]
fn format_flow_reaches_confirm_and_the_post_format_form() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| volcrypt::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| volcrypt::backend::CommandOutput::ok(""));
    format_lsblk(&runner);
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    assert!(matches!(app.screen, Screen::Format(_)), "{:?}", app.screen);
    enter(&mut app);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "key file")
        .unwrap()
        .value = "/tmp/format.key".into();
    enter(&mut app);
    let Screen::Confirm { text, .. } = &app.screen else {
        panic!("expected confirmation, got {:?}", app.screen);
    };
    assert!(text.contains("cryptsetup luksFormat"), "{text}");
    type_text(&mut app, "FORMAT");
    enter(&mut app);

    let Screen::Form(form) = &app.screen else {
        panic!("expected post-format form, got {:?}", app.screen);
    };
    assert_eq!(form.title, "Format complete — next steps");
    assert!(form.fields.iter().any(|field| field.label == "open now"));
    assert!(form
        .fields
        .iter()
        .any(|field| field.label == "add to crypttab"));
    assert!(form.fields.iter().any(|field| field.label == "name"));
    assert_eq!(form.value_by_label("options"), "luks");
}

#[test]
fn format_target_list_jump_keys_open_the_last_block_target() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    format_lsblk(&runner);
    runner.on("findmnt", |_, _| volcrypt::backend::CommandOutput::ok(""));
    let fs = FakeFs::new();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::End);
    // End lands on the file-picker row; Up lands on the last block target.
    press(&mut app, KeyCode::Up);
    enter(&mut app);

    let Screen::Form(form) = &app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    let volcrypt::app::FormPurpose::FormatOptions { state, .. } = &form.purpose else {
        panic!("expected format options, got {:?}", form.purpose);
    };
    assert_eq!(state.target.as_ref().unwrap().display_path(), "/dev/sda1");
}

#[test]
fn format_picker_submit_then_esc_returns_to_volumes_without_a_stale_picker() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("container.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let runner = MockRunner::new();
    format_lsblk(&runner);
    let fs = FakeFs::new();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::Char('f'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected picker form, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    enter(&mut app);
    assert!(matches!(app.screen, Screen::Format(_)), "{:?}", app.screen);
    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Main),
        "Esc after picking a file should return to Volumes, got {:?}",
        app.screen
    );
}

#[test]
fn keys_screen_edit_prefills_selected_slot() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    // Select slot index 1 (slot id 1 in our fixture).
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(header()),
        selected: 1,
        backup_exists: false,
        backup_check: None,
    };
    press(&mut app, KeyCode::Char('e'));
    match &app.screen {
        Screen::Form(form) => {
            assert!(matches!(
                &form.purpose,
                volcrypt::app::FormPurpose::ChangeKey { device } if device == "/dev/sda1"
            ));
            assert_eq!(form.value_by_label("slot (empty = auto)"), "1");
            assert!(form.fields.iter().any(|f| f.label == "current passphrase"));
        }
        other => panic!("expected change-key form, got {other:?}"),
    }
}

#[test]
fn keys_screen_d_opens_the_pbkdf_form_for_luks2() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('d'));

    match &app.screen {
        Screen::Form(form) => match &form.purpose {
            volcrypt::app::FormPurpose::ConvertKeyPbkdf { slot, .. } => assert_eq!(*slot, 0),
            other => panic!("expected PBKDF conversion form, got {other:?}"),
        },
        other => panic!("expected PBKDF conversion form, got {other:?}"),
    }
}

#[test]
fn keys_screen_d_on_luks1_shows_a_luks2_error() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let mut luks1 = header();
    luks1.version = 1;
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(luks1),
        selected: 0,
        backup_exists: false,
        backup_check: None,
    };

    press(&mut app, KeyCode::Char('d'));

    match &app.screen {
        Screen::Message { title, .. } => assert!(title.contains("LUKS2"), "{title}"),
        other => panic!("expected a LUKS2 error, got {other:?}"),
    }
}

#[test]
fn keys_screen_p_no_longer_opens_the_pbkdf_form() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('P'));

    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "P must be a no-op now, got {:?}",
        app.screen
    );
}

#[test]
fn add_key_hardware_tpm2_flow_enrolls_and_reports_the_new_token() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let runner = MockRunner::new();
    let enrolled = Arc::new(AtomicBool::new(false));
    let enrolled_for_dump = enrolled.clone();
    let enrolled_for_enroll = enrolled.clone();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump")
            && args.iter().any(|a| a == "--dump-json-metadata")
        {
            return if enrolled_for_dump.load(Ordering::SeqCst) {
                CommandOutput::ok(
                    r#"{"tokens":{"3":{"type":"systemd-tpm2","keyslots":["1"]}},"keyslots":{},"segments":{},"config":{},"digests":{}}"#,
                )
            } else {
                CommandOutput::ok(
                    r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#,
                )
            };
        }
        if args.first().map(String::as_str) == Some("luksDump") {
            return CommandOutput::ok(dump.clone());
        }
        if args.first().map(String::as_str) == Some("open") {
            return CommandOutput::ok("");
        }
        CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", move |args, _| {
        if args == ["--version"] {
            return CommandOutput::ok("systemd 256 (256)\n");
        }
        enrolled_for_enroll.store(true, Ordering::SeqCst);
        CommandOutput::ok("")
    });

    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    tab(&mut app);
    type_text(&mut app, "/tmp/old.key");
    tab(&mut app);
    choose_next(&mut app);
    choose_next(&mut app);
    choose_next(&mut app);
    // tpm2 device (auto), tpm2 pcrs (7), tpm2 pin (no) - accept defaults
    tab(&mut app);
    tab(&mut app);
    tab(&mut app);
    tab(&mut app);
    // update crypttab entry (yes) -> no
    choose_next(&mut app);
    enter(&mut app);

    let Screen::Confirm { .. } = &app.screen else {
        panic!("expected confirm screen, got {:?}", app.screen);
    };
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let open = calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) == Some("open"))
        .unwrap_or_else(|| panic!("no open call: {calls:?}"));
    assert!(
        open.args
            .windows(2)
            .any(|w| w == ["--test-passphrase", "--key-file"]),
        "{:?}",
        open.args
    );
    assert!(
        open.args.iter().any(|a| a == "/tmp/old.key"),
        "{:?}",
        open.args
    );
    assert_eq!(open.args.last().map(String::as_str), Some("/dev/sda1"));

    let enroll_calls = runner.calls_for("/usr/bin/systemd-cryptenroll");
    let enroll = enroll_calls
        .iter()
        .find(|call| call.args.first().map(String::as_str) != Some("--version"))
        .unwrap_or_else(|| panic!("no enroll call: {enroll_calls:?}"));
    assert!(enroll.args.iter().any(|a| a == "--unlock-key-file"));
    assert!(enroll.args.iter().any(|a| a == "/tmp/old.key"));
    assert!(enroll.args.iter().any(|a| a == "--tpm2-device=auto"));
    assert!(enroll.args.iter().any(|a| a == "--tpm2-pcrs=7"));
    assert!(enroll.args.iter().any(|a| a == "--tpm2-with-pin=no"));
    assert_eq!(enroll.args.last().map(String::as_str), Some("/dev/sda1"));
    assert!(enroll.env.is_empty(), "{:?}", enroll.env);

    let status = app.status.as_ref().expect("status");
    assert!(
        status.title.starts_with("Enrolled tpm2 token 3"),
        "{}",
        status.title
    );
    assert!(status.title.contains("slot 1"), "{}", status.title);
    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "{:?}",
        app.screen
    );
}
