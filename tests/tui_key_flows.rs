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
use volcrypt::app::{App, ConfirmAction, Form, FormField, FormPurpose, Screen};
use volcrypt::backend::CommandOutput;
use volcrypt::gather::Context;
use volcrypt::inspect_view::{RowKey, SectionId};
use volcrypt::model::{
    CrypttabEntry, Device, DeviceSource, HeaderProbe, InspectReport, KeySlot, LuksHeader,
    LuksToken, OpenState,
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
        display: None,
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
        legacy_hint: None,
    }
}

fn token_header(slots: &[u32], tokens: &[(u32, &str, &[u32])]) -> LuksHeader {
    let mut header = header();
    header.keyslots = slots
        .iter()
        .map(|id| KeySlot {
            id: *id,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: None,
            memory_kib: None,
            threads: None,
        })
        .collect();
    header.tokens = tokens
        .iter()
        .map(|(id, kind, keyslots)| LuksToken {
            id: *id,
            kind: (*kind).into(),
            keyslots: keyslots.to_vec(),
            metadata: Default::default(),
        })
        .collect();
    header
}

fn token_keys_screen(header: LuksHeader, selected: usize) -> Screen {
    Screen::Keys {
        device: "/dev/sda1".into(),
        header: Some(header),
        selected,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    }
}

/// Text `luksDump` for a header, so the mocked live probe and the screen
/// header describe the same keyslots and token links.
fn dump_for_header(header: &LuksHeader) -> String {
    let mut out = String::from(
        "LUKS2 header:\n  Version:        2\n  UUID:           LUKS-UUID\n  \
         Label:          (no label)\n  Subsystem:      (no subsystem)\n  \
         Cipher:         aes-xts-plain64\n  Cipher key:     512 bits\n  \
         PBKDF:          argon2id\n  Time cost:      4\n  Memory:         1048576\n  \
         Threads:        4\n  Keyslots:\n",
    );
    for slot in header.keyslots.iter().filter(|slot| slot.enabled) {
        out.push_str(&format!("    {}: {}\n", slot.id, slot.kind));
        out.push_str(
            "\tPBKDF:      argon2id\n\tTime cost:  8\n\tMemory:     1048576\n\tThreads:    4\n",
        );
    }
    out.push_str("  Tokens:\n");
    for token in &header.tokens {
        out.push_str(&format!("    {}: {}\n", token.id, token.kind));
        // Real cryptsetup prints one `Keyslot:` line per linked keyslot.
        for keyslot in &token.keyslots {
            out.push_str(&format!("\tKeyslot:    {keyslot}\n"));
        }
    }
    out
}

fn token_inspect_report(header: LuksHeader) -> InspectReport {
    let mut device = device();
    device.header = HeaderProbe::Valid(header);
    InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    }
}

fn token_inspect_screen(header: LuksHeader, selected: RowKey) -> Screen {
    Screen::Inspect {
        report: Box::new(token_inspect_report(header)),
        device_key: "data".into(),
        selected,
        collapsed: Default::default(),
        loading: false,
    }
}

/// Records the mocked header state shared by a compound-removal test.
#[derive(Clone)]
struct FlowControl {
    dump: Arc<std::sync::Mutex<String>>,
    after_removal: Option<String>,
    after_kill: Option<String>,
    backup_text: Option<String>,
    export_fail: bool,
    kill_fail: Option<String>,
    token_remove_fail: bool,
}

impl FlowControl {
    fn new(header: &LuksHeader) -> Self {
        Self {
            dump: Arc::new(std::sync::Mutex::new(dump_for_header(header))),
            after_removal: None,
            after_kill: None,
            backup_text: None,
            export_fail: false,
            kill_fail: None,
            token_remove_fail: false,
        }
    }

    fn set_live(&self, header: &LuksHeader) {
        *self.dump.lock().unwrap() = dump_for_header(header);
    }
}

fn flow_runner(control: &FlowControl) -> MockRunner {
    let runner = MockRunner::new();
    let dump = control.dump.clone();
    let after_removal = control.after_removal.clone();
    let after_kill = control.after_kill.clone();
    let backup_text = control.backup_text.clone();
    let export_fail = control.export_fail;
    let kill_fail = control.kill_fail.clone();
    let token_remove_fail = control.token_remove_fail;
    runner.on("cryptsetup", move |args, _| {
        let first = args.first().map(String::as_str).unwrap_or("");
        match first {
            "luksHeaderBackup" => {
                if let Some(pos) = args.iter().position(|arg| arg == "--header-backup-file") {
                    std::fs::write(&args[pos + 1], dump.lock().unwrap().as_bytes())
                        .expect("write the mocked header backup");
                }
                CommandOutput::ok("")
            }
            "luksDump" => {
                if args.iter().any(|arg| arg == "--dump-json-metadata") {
                    return CommandOutput::fail(1, "no json");
                }
                let target = args.get(1).map(String::as_str).unwrap_or("");
                // The backup is verified by dumping its file; every other dump
                // is the live device.
                if target != "/dev/sda1" {
                    if let Some(text) = &backup_text {
                        return CommandOutput::ok(text.clone());
                    }
                    return CommandOutput::ok(dump.lock().unwrap().clone());
                }
                CommandOutput::ok(dump.lock().unwrap().clone())
            }
            "token" => match args.get(1).map(String::as_str) {
                Some("export") => {
                    if export_fail {
                        CommandOutput::fail(1, "export broke")
                    } else {
                        CommandOutput::ok(r#"{"type":"systemd-fido2","keyslots":["1"]}"#)
                    }
                }
                Some("remove") => {
                    if token_remove_fail {
                        CommandOutput::fail(1, "token remove broke")
                    } else {
                        if let Some(after) = &after_removal {
                            *dump.lock().unwrap() = after.clone();
                        }
                        CommandOutput::ok("")
                    }
                }
                _ => CommandOutput::ok(""),
            },
            "luksKillSlot" => match &kill_fail {
                Some(err) => {
                    if err.to_ascii_lowercase().contains("not active") {
                        if let Some(after) = &after_kill {
                            *dump.lock().unwrap() = after.clone();
                        }
                    }
                    CommandOutput::fail(1, err.clone())
                }
                None => {
                    if let Some(after) = &after_kill {
                        *dump.lock().unwrap() = after.clone();
                    }
                    CommandOutput::ok("")
                }
            },
            _ => CommandOutput::ok(""),
        }
    });
    runner
}

fn private_tempdir() -> TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn actions_in_order(runner: &MockRunner) -> Vec<String> {
    runner
        .calls_for("cryptsetup")
        .iter()
        .map(|call| {
            let first = call.args.first().map(String::as_str).unwrap_or("");
            if first == "token" {
                format!(
                    "token {}",
                    call.args.get(1).map(String::as_str).unwrap_or("")
                )
            } else {
                first.to_string()
            }
        })
        .collect()
}

fn assert_mutation_order(runner: &MockRunner) {
    let actions = actions_in_order(runner);
    let position = |needle: &str| {
        actions
            .iter()
            .position(|action| action == needle)
            .unwrap_or_else(|| panic!("missing {needle} in {actions:?}"))
    };
    let backup = position("luksHeaderBackup");
    let export = position("token export");
    let kill = position("luksKillSlot");
    let token_remove = position("token remove");
    assert!(
        backup < export && export < kill && kill < token_remove,
        "wrong order: {actions:?}"
    );
    assert!(
        actions[backup + 1..export].iter().any(|a| a == "luksDump"),
        "the backup was not verified before exporting: {actions:?}"
    );
}

fn crypttab_context<'a>(runner: &'a MockRunner, fs: &'a FakeFs, dir: &TempDir) -> Context<'a> {
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "data /dev/sda1 - luks\n").unwrap();
    Context::new(runner, fs)
        .with_crypttab(path)
        .with_backup_dir(dir.path().join("backups"))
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
                }
                | ConfirmAction::RunPlanWithKeyfile {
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
fn add_key_creates_a_missing_new_keyfile_before_running_cryptsetup() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    set_field(&mut app, "existing key file path", "/tmp/old.key");
    focus_field(&mut app, "new source");
    choose_next(&mut app);
    let new_key = dir.path().join("generated.key");
    set_field(&mut app, "new key file path", new_key.to_str().unwrap());
    enter(&mut app);

    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(&new_key).expect("generated keyfile");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&new_key).unwrap().len(), 64);
    assert!(runner
        .calls_for("cryptsetup")
        .iter()
        .any(|call| call.args.iter().any(|arg| arg == new_key.to_str().unwrap())));
}

#[test]
fn change_key_creates_a_missing_new_keyfile_on_confirm() {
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
    let dir = private_tempdir();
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
    choose_next(&mut app);
    let new_key = dir.path().join("changed.key");
    set_field(&mut app, "new key file path", new_key.to_str().unwrap());
    enter(&mut app);
    assert!(matches!(app.screen, Screen::Confirm { .. }));
    enter(&mut app);

    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(&new_key).expect("generated keyfile");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&new_key).unwrap().len(), 64);
}

#[test]
fn add_key_removes_the_generated_keyfile_when_a_step_fails() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok("Version:      \t2\n")
        } else {
            CommandOutput::fail(1, "bad existing key")
        }
    });
    let fs = FakeFs::new();
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = keys_screen();

    press(&mut app, KeyCode::Char('c'));
    set_field(&mut app, "existing key file path", "/tmp/old.key");
    focus_field(&mut app, "new source");
    choose_next(&mut app);
    let new_key = dir.path().join("generated.key");
    set_field(&mut app, "new key file path", new_key.to_str().unwrap());
    enter(&mut app);

    assert!(
        !new_key.exists(),
        "{} survived the failed add-key flow",
        new_key.display()
    );
    let Screen::Message { text, .. } = &app.screen else {
        panic!("expected a failure message, got {:?}", app.screen);
    };
    assert!(text.contains("was removed"), "{text}");
}

#[test]
fn change_key_removes_the_generated_keyfile_when_the_change_fails() {
    let runner = MockRunner::new();
    let dump = two_slot_luks_dump();
    runner.on("cryptsetup", move |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(dump.clone()),
            Some("luksChangeKey") => CommandOutput::fail(1, "change failed"),
            _ => CommandOutput::ok(""),
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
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
    choose_next(&mut app);
    let new_key = dir.path().join("changed.key");
    set_field(&mut app, "new key file path", new_key.to_str().unwrap());
    enter(&mut app);
    assert!(matches!(app.screen, Screen::Confirm { .. }));
    enter(&mut app);

    assert!(
        !new_key.exists(),
        "{} survived the failed change-key flow",
        new_key.display()
    );
    let Screen::Message { text, .. } = &app.screen else {
        panic!("expected a failure message, got {:?}", app.screen);
    };
    assert!(text.contains("was removed"), "{text}");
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

fn two_slot_luks_dump_with_token() -> String {
    two_slot_luks_dump().replace(
        "  Tokens:\n",
        "  Tokens:\n    0: systemd-fido2\n\tKeyslot:    0\n",
    )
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
fn compound_removal_from_a_slot_runs_backup_verify_export_kill_token() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.after_removal = Some(dump_for_header(&token_header(&[0], &[])));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    set_field(&mut app, "header backup path", &backup.to_string_lossy());
    set_field(&mut app, "passphrase", "old-pass");
    focus_field(&mut app, "passphrase");
    enter(&mut app);

    let expected_export = backup_dir.join("tokens/sda1.token-0.json");
    let Screen::Confirm {
        action:
            ConfirmAction::RemoveUnlockPath {
                slots,
                token_ids,
                exports,
                ..
            },
        ..
    } = &app.screen
    else {
        panic!("expected the compound confirmation, got {:?}", app.screen);
    };
    assert_eq!(slots, &vec![1]);
    assert_eq!(token_ids.as_slice(), [0]);
    assert_eq!(exports, &vec![(0, expected_export.clone())]);
    assert!(
        expected_export.starts_with(backup_dir.join("tokens")),
        "export should live under tokens/: {}",
        expected_export.display()
    );
    assert!(
        !expected_export.starts_with(backup_dir.join("headers")),
        "export must not live under headers/: {}",
        expected_export.display()
    );

    type_text(&mut app, "remove");
    enter(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert_eq!(title, "unlock path removed", "{text}");
    assert!(text.contains("removed slots: 1"), "{text}");
    assert!(text.contains("removed tokens: 0"), "{text}");
    assert!(text.contains(&backup.display().to_string()), "{text}");
    assert!(
        text.contains(&expected_export.display().to_string()),
        "{text}"
    );

    assert!(backup.exists(), "header backup missing");
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&expected_export).unwrap().permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);
    assert!(std::fs::read_to_string(&expected_export)
        .unwrap()
        .contains("systemd-fido2"));
    assert_mutation_order(&runner);
}

fn fill_remove_key(app: &mut App<'_>, backup: &std::path::Path) {
    set_field(app, "header backup path", &backup.to_string_lossy());
    set_field(app, "passphrase", "old-pass");
    focus_field(app, "passphrase");
    enter(app);
}

fn fill_token_only(app: &mut App<'_>, backup: &std::path::Path, confirmation: &str) {
    set_field(app, "header backup path", &backup.to_string_lossy());
    set_field(app, "confirmation", confirmation);
    focus_field(app, "confirmation");
    enter(app);
}

fn confirm_token(app: &App<'_>) -> String {
    match &app.screen {
        Screen::Confirm {
            action: ConfirmAction::RemoveUnlockPath { token, .. },
            ..
        } => token.clone(),
        other => panic!("expected a compound confirmation, got {other:?}"),
    }
}

fn type_confirm(app: &mut App<'_>) {
    let token = confirm_token(app);
    type_text(app, &token);
    enter(app);
}

fn kill_slots(runner: &MockRunner) -> Vec<u32> {
    runner
        .calls_for("cryptsetup")
        .iter()
        .filter(|call| call.args.first().map(String::as_str) == Some("luksKillSlot"))
        .map(|call| call.args[2].parse().unwrap())
        .collect()
}

#[test]
fn compound_removal_from_a_token_kills_only_its_exclusive_slots() {
    let header = token_header(&[0, 1, 2], &[(0, "systemd-fido2", &[1, 2])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(header, RowKey::Token(0));
    press(&mut app, KeyCode::Char('d'));

    let backup = backup_dir.join("headers/data.pre-token.bak");
    fill_remove_key(&mut app, &backup);
    assert_eq!(confirm_token(&app), "REMOVE TOKEN 0 SLOT 1, 2");
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert_eq!(title, "unlock path removed", "{text}");
    assert!(text.contains("removed slots: 1, 2"), "{text}");
    assert_eq!(kill_slots(&runner), vec![1, 2]);
    assert_mutation_order(&runner);
}

#[test]
fn compound_removal_aborts_before_export_when_the_backup_does_not_match() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.backup_text = Some(dump_for_header(&header).replace("LUKS-UUID", "OTHER-UUID"));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "remove failed", "{text}");
    assert!(text.contains("backup verification failed"), "{text}");
    assert!(text.contains(&backup.display().to_string()), "{text}");
    assert!(!backup_dir.join("tokens/sda1.token-0.json").exists());
    assert!(kill_slots(&runner).is_empty());
    assert!(!actions_in_order(&runner).contains(&"token remove".to_string()));
}

#[test]
fn compound_removal_aborts_before_kill_when_token_export_fails() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.export_fail = true;
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = dir.path().join("data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "remove failed", "{text}");
    assert!(text.contains("token export failed"), "{text}");
    assert!(text.contains(&backup.display().to_string()), "{text}");
    assert!(backup.exists(), "the verified backup was removed");
    assert!(kill_slots(&runner).is_empty());
    assert!(!actions_in_order(&runner).contains(&"token remove".to_string()));
}

#[test]
fn compound_removal_reports_a_preexisting_export_path_without_killing() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    let export = backup_dir.join("tokens/sda1.token-0.json");
    std::fs::create_dir_all(export.parent().unwrap()).unwrap();
    std::fs::write(&export, "already here").unwrap();
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "remove failed", "{text}");
    assert!(text.contains("refusing to overwrite"), "{text}");
    assert_eq!(std::fs::read_to_string(&export).unwrap(), "already here");
    assert!(kill_slots(&runner).is_empty());
}

#[test]
fn compound_removal_kill_failure_keeps_the_form_for_a_retry() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.kill_fail = Some("bad passphrase".into());
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = dir.path().join("data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "remove failed", "{text}");
    assert!(text.contains("tokens were not removed"), "{text}");
    assert!(text.contains(&backup.display().to_string()), "{text}");
    assert!(!actions_in_order(&runner).contains(&"token remove".to_string()));

    press(&mut app, KeyCode::Esc);
    let Screen::Form(form) = &app.screen else {
        panic!("expected the retained form, got {:?}", app.screen);
    };
    assert!(matches!(
        form.purpose,
        volcrypt::app::FormPurpose::RemoveKey { slot: 1, .. }
    ));
}

#[test]
fn compound_removal_treats_an_inactive_slot_as_already_gone() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.kill_fail = Some("Keyslot 1 is not active.".into());
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = dir.path().join("data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert_eq!(title, "unlock path removed", "{text}");
    assert!(text.contains("removed slots: -"), "{text}");
    assert!(text.contains("removed tokens: 0"), "{text}");
}

#[test]
fn compound_removal_token_failure_reports_partial_progress_and_drops_the_form() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.token_remove_fail = true;
    control.after_kill = Some(dump_for_header(&token_header(
        &[0],
        &[(0, "systemd-fido2", &[1])],
    )));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "remove partially failed", "{text}");
    assert!(text.contains("removed slots: 1"), "{text}");
    assert!(text.contains("errors: token 0"), "{text}");
    assert!(text.contains(&backup.display().to_string()), "{text}");
    let export = backup_dir.join("tokens/sda1.token-0.json");
    assert!(text.contains(&export.display().to_string()), "{text}");
    assert!(!text.contains(
        &backup_dir
            .join("headers/sda1.token-0.json")
            .display()
            .to_string()
    ));

    let row_slots = app
        .devices
        .iter()
        .find(|row| row.key == "data")
        .and_then(|row| row.header.header())
        .map(|header| {
            header
                .keyslots
                .iter()
                .map(|slot| slot.id)
                .collect::<Vec<_>>()
        });
    assert_eq!(row_slots, Some(vec![0]), "the device row was not refreshed");

    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "the stale form was kept: {:?}",
        app.screen
    );
}

#[test]
fn compound_removal_refuses_the_last_slot_at_submit_and_confirm() {
    // Submit: the live header lost the other slot after the form was built.
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));
    control.set_live(&token_header(&[1], &[(0, "systemd-fido2", &[1])]));
    let backup = dir.path().join("data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    assert!(
        form_error(&app).contains("refusing to remove the last usable key slot"),
        "{}",
        form_error(&app)
    );

    // Confirm: the header shrinks after the confirmation was built.
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));
    fill_remove_key(&mut app, &backup);
    assert!(matches!(app.screen, Screen::Confirm { .. }));
    runner.clear_calls();
    control.set_live(&token_header(&[1], &[(0, "systemd-fido2", &[1])]));
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the refusal, got {:?}", app.screen);
    };
    assert_eq!(title, "remove refused", "{text}");
    assert!(text.contains("no usable key slot"), "{text}");
    assert!(
        !actions_in_order(&runner).contains(&"luksHeaderBackup".to_string()),
        "a backup was taken before the guard"
    );
}

#[test]
fn compound_submit_refuses_when_a_kept_token_becomes_exclusive() {
    let header = token_header(&[0, 1, 2], &[(2, "systemd-tpm2", &[1, 2])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));
    control.set_live(&token_header(&[0, 1, 2], &[(2, "systemd-tpm2", &[1])]));

    set_field(&mut app, "passphrase", "old-pass");
    focus_field(&mut app, "passphrase");
    enter(&mut app);

    assert!(
        form_error(&app).contains("the token/slot mapping changed"),
        "{}",
        form_error(&app)
    );
    assert!(actions_in_order(&runner)
        .iter()
        .all(|action| action != "luksHeaderBackup" && action != "luksKillSlot"));
}

#[test]
fn compound_confirm_refuses_when_a_new_exclusive_token_appears() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = dir.path().join("data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    assert!(matches!(app.screen, Screen::Confirm { .. }));
    runner.clear_calls();
    control.set_live(&token_header(
        &[0, 1],
        &[(0, "systemd-fido2", &[1]), (1, "systemd-tpm2", &[1])],
    ));
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the refusal, got {:?}", app.screen);
    };
    assert_eq!(title, "remove refused", "{text}");
    assert!(text.contains("header changed"), "{text}");
    assert!(!actions_in_order(&runner).contains(&"luksHeaderBackup".to_string()));
}

#[test]
fn compound_removal_of_many_tokens_on_one_slot_exports_each_distinctly() {
    let header = token_header(
        &[0, 1],
        &[(0, "systemd-fido2", &[1]), (1, "systemd-tpm2", &[1])],
    );
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/custom.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);

    let Screen::Confirm {
        action: ConfirmAction::RemoveUnlockPath {
            exports, token_ids, ..
        },
        ..
    } = &app.screen
    else {
        panic!("expected the compound confirmation, got {:?}", app.screen);
    };
    assert_eq!(token_ids.as_slice(), [0, 1]);
    let expected = vec![
        (0, backup_dir.join("tokens/sda1.token-0.json")),
        (1, backup_dir.join("tokens/sda1.token-1.json")),
    ];
    assert_eq!(exports, &expected);
    for (_, path) in &expected {
        assert!(path.starts_with(backup_dir.join("tokens")));
        assert!(!path.starts_with(backup_dir.join("headers")));
    }

    type_confirm(&mut app);
    let Screen::Message { text, .. } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert!(text.contains("removed tokens: 0, 1"), "{text}");
}

#[test]
fn removing_a_token_keeps_slots_shared_with_another_token() {
    let header = token_header(
        &[0, 1, 2],
        &[(0, "systemd-fido2", &[1, 2]), (1, "systemd-tpm2", &[2])],
    );
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(header, RowKey::Token(0));
    press(&mut app, KeyCode::Char('d'));

    let Screen::Form(form) = &app.screen else {
        panic!("expected the remove form, got {:?}", app.screen);
    };
    assert!(
        form.note
            .as_deref()
            .unwrap_or("")
            .contains("Slot(s) 2 stay"),
        "note: {:?}",
        form.note
    );

    let backup = backup_dir.join("headers/data.pre-token.bak");
    fill_remove_key(&mut app, &backup);
    let Screen::Confirm { text, .. } = &app.screen else {
        panic!("expected the compound confirmation, got {:?}", app.screen);
    };
    assert!(
        text.contains("keep: slot 2 (also used by token 1)"),
        "{text}"
    );

    type_confirm(&mut app);

    let Screen::Message { text, .. } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert!(text.contains("kept slots: slot 2 (token 1)"), "{text}");
    assert!(!text.contains("kept tokens:"), "{text}");
    assert_eq!(kill_slots(&runner), vec![1]);
    let removed_tokens = actions_in_order(&runner)
        .iter()
        .filter(|action| action.as_str() == "token remove")
        .count();
    assert_eq!(removed_tokens, 1);
}

#[test]
fn removing_a_slot_shared_by_tokens_takes_the_ordinary_path_and_lists_keeps() {
    let header = token_header(
        &[0, 1, 2, 3],
        &[(0, "systemd-fido2", &[1, 2]), (1, "systemd-tpm2", &[2, 3])],
    );
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 2);
    press(&mut app, KeyCode::Char('r'));

    set_field(&mut app, "passphrase", "old-pass");
    focus_field(&mut app, "passphrase");
    enter(&mut app);

    let Screen::Confirm {
        text,
        action: ConfirmAction::RunPlan { token, .. },
        ..
    } = &app.screen
    else {
        panic!(
            "expected the ordinary removal confirmation, got {:?}",
            app.screen
        );
    };
    assert_eq!(token.as_deref(), Some("remove"));
    assert!(
        text.contains("keep: token 0 (also registered on slot 1)"),
        "{text}"
    );
    assert!(
        text.contains("token 1 (also registered on slot 3)"),
        "{text}"
    );

    runner.clear_calls();
    type_text(&mut app, "remove");
    enter(&mut app);
    let actions = actions_in_order(&runner);
    assert!(
        !actions.contains(&"luksHeaderBackup".to_string()),
        "{actions:?}"
    );
    assert!(
        !actions.contains(&"token export".to_string()),
        "{actions:?}"
    );
    assert!(actions.contains(&"luksKillSlot".to_string()), "{actions:?}");
}

#[test]
fn remove_slot_submit_refuses_when_the_slot_disappeared() {
    let header = token_header(&[0, 1], &[]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    control.set_live(&token_header(&[0], &[]));
    set_field(&mut app, "passphrase", "old-pass");
    focus_field(&mut app, "passphrase");
    enter(&mut app);

    assert!(
        form_error(&app).contains("key slot 1 no longer exists"),
        "{}",
        form_error(&app)
    );
    assert!(
        !actions_in_order(&runner).contains(&"luksKillSlot".to_string()),
        "a stale slot was killed"
    );
}

#[test]
fn remove_slot_form_notes_kept_tokens_without_exclusive_ones() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(token_header(&[0, 1, 2], &[(1, "systemd-tpm2", &[1, 2])]), 1);

    press(&mut app, KeyCode::Char('r'));

    let Screen::Form(form) = &app.screen else {
        panic!("expected the remove form, got {:?}", app.screen);
    };
    let note = form.note.as_deref().unwrap_or("");
    assert!(note.contains("does not remove the token(s)"), "{note}");
    assert!(note.contains("token 1 (systemd-tpm2)"), "{note}");
    assert!(
        !form
            .fields
            .iter()
            .any(|field| field.label == "header backup path"),
        "a kept-only removal must not promise a token export: {:?}",
        form.fields
    );
}

#[test]
fn token_only_removal_reports_kept_slots() {
    let header = token_header(
        &[0, 1, 2],
        &[(0, "systemd-fido2", &[1, 2]), (1, "systemd-tpm2", &[1, 2])],
    );
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(header, RowKey::Token(0));
    press(&mut app, KeyCode::Char('d'));

    let backup = backup_dir.join("headers/data.pre-token.bak");
    fill_token_only(&mut app, &backup, "REMOVE TOKEN 0");

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert_eq!(title, "token removed", "{text}");
    assert!(
        text.contains("its keyslot(s) stay: slot 1, slot 2"),
        "{text}"
    );

    let export = backup_dir.join("tokens/data.token-0.json");
    assert!(text.contains(&export.display().to_string()), "{text}");
    assert!(
        !text.contains(
            &backup_dir
                .join("headers/data.token-0.json")
                .display()
                .to_string()
        ),
        "export path must not be derived from the header backup dir: {text}"
    );
    assert!(
        export.exists(),
        "token export missing: {}",
        export.display()
    );
}

#[test]
fn compound_result_lists_kept_tokens() {
    let header = token_header(
        &[0, 1, 2],
        &[(0, "systemd-fido2", &[1]), (1, "systemd-tpm2", &[1, 2])],
    );
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert_eq!(title, "unlock path removed", "{text}");
    assert!(text.contains("removed tokens: 0"), "{text}");
    assert!(text.contains("kept tokens: token 1 (slot 2)"), "{text}");
}

#[test]
fn removing_a_token_bound_slot_from_the_keys_screen_refreshes_inspect() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.after_removal = Some(dump_for_header(&token_header(&[0], &[])));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.back_stack = vec![token_inspect_screen(header.clone(), RowKey::KeySlot(1))];
    app.screen = token_keys_screen(header, 1);

    press(&mut app, KeyCode::Char('r'));
    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);
    assert!(
        matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );

    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "{:?}",
        app.screen
    );
    press(&mut app, KeyCode::Esc);

    let Screen::Inspect { report, .. } = &app.screen else {
        panic!(
            "expected the refreshed inspect screen, got {:?}",
            app.screen
        );
    };
    let header = report.device.header.header().expect("valid header");
    assert!(header.tokens.is_empty(), "{header:?}");
    assert_eq!(header.keyslots.len(), 1, "{header:?}");
}

#[test]
fn token_only_removal_skips_the_key_source_when_no_enabled_slot_is_removed() {
    let header = token_header(&[0], &[(0, "systemd-fido2", &[9])]);
    let control = FlowControl::new(&header);
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(header, RowKey::Token(0));
    press(&mut app, KeyCode::Char('d'));

    let Screen::Form(form) = &app.screen else {
        panic!("expected the remove form, got {:?}", app.screen);
    };
    assert!(
        !form
            .fields
            .iter()
            .any(|field| field.label == "source" || field.label == "passphrase"),
        "{:?}",
        form.fields
    );
    assert!(form
        .fields
        .iter()
        .any(|field| field.label == "confirmation"));

    let backup = dir.path().join("data.pre-token.bak");
    fill_token_only(&mut app, &backup, "REMOVE TOKEN 0");

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the result message, got {:?}", app.screen);
    };
    assert_eq!(title, "token removed", "{text}");
    assert!(kill_slots(&runner).is_empty());
    assert!(backup.exists());
}

#[test]
fn removing_a_token_refreshes_the_inspect_view_and_its_token_column() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.after_removal = Some(dump_for_header(&token_header(&[0], &[])));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(header, RowKey::Token(0));
    press(&mut app, KeyCode::Char('d'));

    let backup = backup_dir.join("headers/data.pre-token.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);
    assert!(matches!(app.screen, Screen::Message { .. }));

    press(&mut app, KeyCode::Esc);

    let Screen::Inspect { report, .. } = &app.screen else {
        panic!(
            "expected the refreshed inspect screen, got {:?}",
            app.screen
        );
    };
    let header = report.device.header.header().expect("valid header");
    assert!(header.tokens.is_empty(), "{header:?}");
    let sections = volcrypt::inspect_view::build_sections(report, &[]);
    assert!(!sections
        .iter()
        .any(|section| section.id == volcrypt::inspect_view::SectionId::Tokens));
    let keyslots = sections
        .iter()
        .find(|section| section.id == volcrypt::inspect_view::SectionId::KeySlots)
        .expect("keyslots section");
    let slot_rows: Vec<&String> = keyslots
        .rows
        .iter()
        .filter_map(|row| match row {
            volcrypt::inspect_view::InspectRow::Item { text, .. }
                if !text.trim_start().starts_with("Slot") =>
            {
                Some(text)
            }
            _ => None,
        })
        .collect();
    assert!(!slot_rows.is_empty(), "no keyslot rows");
    for row in slot_rows {
        assert!(row.trim_end().ends_with("--"), "{row}");
    }
}

#[test]
fn removing_a_slot_refreshes_the_keys_screen_header() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.after_removal = Some(dump_for_header(&token_header(&[0], &[])));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_keys_screen(header, 1);
    press(&mut app, KeyCode::Char('r'));

    let backup = dir.path().join("data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);
    assert!(matches!(app.screen, Screen::Message { .. }));

    press(&mut app, KeyCode::Esc);

    let Screen::Keys { header, .. } = &app.screen else {
        panic!("expected the refreshed keys screen, got {:?}", app.screen);
    };
    let header = header.as_ref().expect("valid header");
    assert_eq!(header.keyslots.len(), 1, "{header:?}");
    assert!(header.tokens.is_empty(), "{header:?}");
}

#[test]
fn removing_a_token_bound_slot_refreshes_the_tokens_section() {
    let header = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let mut control = FlowControl::new(&header);
    control.after_removal = Some(dump_for_header(&token_header(&[0], &[])));
    let runner = flow_runner(&control);
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let backup_dir = dir.path().join("backups");
    let ctx = crypttab_context(&runner, &fs, &dir).with_backup_dir(backup_dir.clone());
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(header, RowKey::KeySlot(1));
    press(&mut app, KeyCode::Char('r'));

    let backup = backup_dir.join("headers/data.pre-token-remove.bak");
    fill_remove_key(&mut app, &backup);
    type_confirm(&mut app);
    assert!(matches!(app.screen, Screen::Message { .. }));

    press(&mut app, KeyCode::Esc);

    let Screen::Inspect { report, .. } = &app.screen else {
        panic!(
            "expected the refreshed inspect screen, got {:?}",
            app.screen
        );
    };
    let header = report.device.header.header().expect("valid header");
    assert!(header.tokens.is_empty(), "{header:?}");
    assert_eq!(header.keyslots.len(), 1, "{header:?}");
    let sections = volcrypt::inspect_view::build_sections(report, &[]);
    assert!(
        !sections
            .iter()
            .any(|section| section.id == SectionId::Tokens),
        "the Tokens section survived the slot removal"
    );
    let keyslots = sections
        .iter()
        .find(|section| section.id == SectionId::KeySlots)
        .expect("keyslots section");
    let slot_rows: Vec<&String> = keyslots
        .rows
        .iter()
        .filter_map(|row| match row {
            volcrypt::inspect_view::InspectRow::Item { text, .. }
                if !text.trim_start().starts_with("Slot") =>
            {
                Some(text)
            }
            _ => None,
        })
        .collect();
    assert_eq!(slot_rows.len(), 1, "{slot_rows:?}");
    assert!(slot_rows[0].trim_end().ends_with("--"), "{}", slot_rows[0]);
}

#[test]
fn importing_a_token_refreshes_the_tokens_badge_and_key_slot_column() {
    let before = token_header(&[0, 1], &[(0, "systemd-fido2", &[1])]);
    let after = token_header(
        &[0, 1],
        &[(0, "systemd-fido2", &[1]), (1, "systemd-tpm2", &[1])],
    );
    let dump = Arc::new(std::sync::Mutex::new(dump_for_header(&before)));
    let dump_for_mock = dump.clone();
    let after_dump = dump_for_header(&after);
    let runner = MockRunner::new();
    runner.on("cryptsetup", move |args, _| {
        let first = args.first().map(String::as_str).unwrap_or("");
        if first == "token" && args.get(1).map(String::as_str) == Some("import") {
            *dump_for_mock.lock().unwrap() = after_dump.clone();
            return CommandOutput::ok("");
        }
        if args.iter().any(|arg| arg == "--dump-json-metadata") {
            return CommandOutput::fail(1, "no json");
        }
        match first {
            "luksDump" => CommandOutput::ok(dump_for_mock.lock().unwrap().clone()),
            _ => CommandOutput::ok(""),
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.devices = vec![device()];
    app.screen = token_inspect_screen(before, RowKey::Section(SectionId::Tokens));

    press(&mut app, KeyCode::Char('i'));
    let json_file = dir.path().join("token.json");
    std::fs::write(&json_file, r#"{"type":"systemd-tpm2","keyslots":["1"]}"#).unwrap();
    set_field(&mut app, "json file", &json_file.to_string_lossy());
    focus_field(&mut app, "json file");
    enter(&mut app);

    let Screen::Message { title, .. } = &app.screen else {
        panic!("expected the import result, got {:?}", app.screen);
    };
    assert_eq!(title, "token imported");

    press(&mut app, KeyCode::Esc);
    let Screen::Inspect { report, .. } = &app.screen else {
        panic!(
            "expected the refreshed inspect screen, got {:?}",
            app.screen
        );
    };
    let sections = volcrypt::inspect_view::build_sections(report, &[]);
    let tokens = sections
        .iter()
        .find(|section| section.id == SectionId::Tokens)
        .expect("tokens section");
    assert_eq!(
        tokens.badge.as_ref().map(|badge| badge.text.as_str()),
        Some("2")
    );
    let slot_row = sections
        .iter()
        .find(|section| section.id == SectionId::KeySlots)
        .and_then(|section| {
            section.rows.iter().find_map(|row| match row {
                volcrypt::inspect_view::InspectRow::Item { text, .. }
                    if text.trim_start().starts_with("1 ") =>
                {
                    Some(text)
                }
                _ => None,
            })
        })
        .expect("slot 1 row");
    assert!(slot_row.contains("fido2 #0,tpm2 #1"), "{slot_row}");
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
    let Screen::Form(form) = &app.screen else {
        panic!("expected a form");
    };
    assert_eq!(
        form.value_by_label("new key file path"),
        app.settings.keyfile_dir.join("data.key").to_string_lossy()
    );
    set_field(&mut app, "new key file path", "/tmp/new.key");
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
        legacy_hint: None,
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
        legacy_hint: None,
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
                volcrypt::paths::header_backup_path(&app.ctx.backup_dir, "sda1").exists()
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
        legacy_hint: None,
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
fn keys_screen_guards_token_bound_slot_actions() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let header = token_header(
        &[0, 1, 2],
        &[(0, "systemd-fido2", &[1]), (2, "systemd-tpm2", &[1, 2])],
    );

    for (key, needle) in [
        (KeyCode::Enter, "managed from Inspect → Tokens"),
        (KeyCode::Char('e'), "managed from Inspect → Tokens"),
        (KeyCode::Char('d'), "Re-derive is not available"),
        (KeyCode::Char('t'), "Testing a key is not available"),
    ] {
        app.screen = token_keys_screen(header.clone(), 1);
        app.back_stack.clear();
        press(&mut app, key);
        match &app.screen {
            Screen::Message { title, text } => {
                assert_eq!(title, "Token-bound keyslot", "{key:?}");
                assert!(text.contains(needle), "{key:?}: {text}");
            }
            other => panic!("{key:?} opened {other:?} instead of a guard message"),
        }
    }

    app.screen = token_keys_screen(header, 1);
    app.back_stack.clear();
    press(&mut app, KeyCode::Char('r'));
    let Screen::Form(form) = &app.screen else {
        panic!("expected the remove form, got {:?}", app.screen);
    };
    match &form.purpose {
        volcrypt::app::FormPurpose::RemoveKey {
            slot,
            token_ids,
            kept_token_ids,
            ..
        } => {
            assert_eq!(*slot, 1);
            assert_eq!(token_ids.as_slice(), [0]);
            assert_eq!(kept_token_ids, &vec![(2, vec![2])]);
        }
        other => panic!("unexpected purpose {other:?}"),
    }
    assert!(
        form.note.as_deref().unwrap_or("").contains("token 2")
            && form.note.as_deref().unwrap_or("").contains("stay"),
        "note: {:?}",
        form.note
    );
}

#[test]
fn keys_screen_token_guards_survive_a_refresh_from_the_device_list() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|arg| arg == "--dump-json-metadata") {
            CommandOutput::ok(
                r#"{"tokens":{"0":{"type":"systemd-fido2","keyslots":["1"],"fido2-rp":"io.systemd.cryptsetup"}}}"#,
            )
        } else {
            CommandOutput::ok(
                "LUKS2 header:\n  Version:        2\n  UUID:           LUKS-UUID\n  Keyslots:\n    0: luks2\n\tPBKDF:      argon2id\n    1: luks2\n\tPBKDF:      pbkdf2\n\tIterations: 1000\n  Tokens:\n    0: systemd-fido2\n\tKeyslot:    1\n",
            )
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = TempDir::new().unwrap();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    for text_token in [
        // Text dump knows the link but has no handler metadata.
        volcrypt::model::LuksToken {
            id: 0,
            kind: "systemd-fido2".into(),
            keyslots: vec![1],
            metadata: Default::default(),
        },
        // Old dump: no keyslot link at all; JSON is the only source.
        volcrypt::model::LuksToken {
            id: 0,
            kind: "systemd-fido2".into(),
            keyslots: Vec::new(),
            metadata: Default::default(),
        },
    ] {
        let mut row = device();
        if let HeaderProbe::Valid(header) = &mut row.header {
            header.tokens = vec![text_token.clone()];
        }
        app.devices = vec![row];
        app.back_stack = vec![Screen::Keys {
            device: "/dev/sda1".into(),
            header: Some(token_header(&[0, 1], &[(0, "systemd-fido2", &[])])),
            selected: 1,
            backup_exists: false,
            backup_check: None,
            legacy_hint: None,
        }];
        if let Screen::Keys {
            header: Some(header),
            ..
        } = app.back_stack.last_mut().unwrap()
        {
            header.tokens = vec![text_token];
        }
        app.screen = Screen::Message {
            title: "token".into(),
            text: "ok".into(),
        };

        press(&mut app, KeyCode::Enter);

        let Screen::Keys {
            header: Some(header),
            selected,
            ..
        } = &app.screen
        else {
            panic!("expected the refreshed keys screen, got {:?}", app.screen);
        };
        assert_eq!(header.tokens[0].keyslots, vec![1]);
        assert_eq!(
            header.tokens[0]
                .metadata
                .get("fido2-rp")
                .map(String::as_str),
            Some("io.systemd.cryptsetup")
        );
        assert_eq!(*selected, 1);

        press(&mut app, KeyCode::Enter);
        match &app.screen {
            Screen::Message { title, text } => {
                assert_eq!(title, "Token-bound keyslot");
                assert!(text.contains("managed from Inspect → Tokens"), "{text}");
            }
            other => panic!("guard did not survive the refresh: {other:?}"),
        }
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
        legacy_hint: None,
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
        legacy_hint: None,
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

fn set_form_value(mut form: Form, label: &str, value: &str) -> Form {
    let labels: Vec<String> = form
        .fields
        .iter()
        .map(|field| field.label.clone())
        .collect();
    let index = labels
        .iter()
        .position(|candidate| candidate == label)
        .unwrap_or_else(|| panic!("missing field {label}: {labels:?}"));
    form.fields[index].value = value.into();
    form
}

fn token_handler_fs() -> FakeFs {
    FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            volcrypt::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            volcrypt::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            volcrypt::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            volcrypt::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
}

#[test]
fn add_key_with_hardware_authorize_adds_a_passphrase() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(two_slot_luks_dump_with_token()),
            Some("open") | Some("luksAddKey") => CommandOutput::ok(""),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            CommandOutput::ok("systemd 256 (256)\n")
        } else {
            CommandOutput::fail(1, "unexpected")
        }
    });
    let fs = token_handler_fs();
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "Create key on /dev/sda1",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    app.sync_key_form(&mut form);
    form = set_form_value(form, "existing source", "fido2");
    app.sync_key_form(&mut form);
    form = set_form_value(form, "new source", "passphrase");
    app.sync_key_form(&mut form);
    form = set_form_value(form, "new passphrase", "new-pass");
    form = set_form_value(form, "repeat new passphrase", "new-pass");
    app.screen = Screen::Form(form);
    enter(&mut app);

    let calls = runner.calls_for("cryptsetup");
    let position = |needle: &str| -> usize {
        calls
            .iter()
            .position(|call| match needle {
                "verify token" => {
                    call.args.first().map(String::as_str) == Some("open")
                        && call.args.iter().any(|arg| arg == "--token-only")
                }
                "add" => call.args.first().map(String::as_str) == Some("luksAddKey"),
                "verify new" => {
                    call.args.first().map(String::as_str) == Some("open")
                        && call.args.iter().any(|arg| arg == "--key-file=-")
                }
                _ => unreachable!(),
            })
            .unwrap_or_else(|| panic!("missing {needle}: {calls:?}"))
    };
    let verify_token = position("verify token");
    let add = position("add");
    let verify_new = position("verify new");
    assert!(verify_token < add && add < verify_new, "{calls:?}");

    let add_call = &calls[add];
    assert!(
        add_call.args.iter().any(|arg| arg == "--token-only"),
        "{:?}",
        add_call.args
    );
    assert!(
        add_call
            .args
            .iter()
            .any(|arg| arg == "--token-type=systemd-fido2"),
        "{:?}",
        add_call.args
    );
    assert_eq!(add_call.stdin.as_deref(), Some(b"new-pass".as_slice()));
    assert!(
        !add_call.args.iter().any(|arg| arg.contains("new-pass")),
        "the passphrase leaked into the arguments: {:?}",
        add_call.args
    );
    assert_eq!(
        calls[verify_new].stdin.as_deref(),
        Some(b"new-pass".as_slice())
    );
    for call in &calls {
        assert!(
            !call.args.iter().any(|arg| arg.contains("new-pass")),
            "the passphrase leaked into a cryptsetup argv: {:?}",
            call.args
        );
    }
}

#[test]
fn add_key_with_hardware_authorize_stops_when_token_verification_fails() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(two_slot_luks_dump_with_token()),
            Some("open") if args.iter().any(|arg| arg == "--token-only") => {
                CommandOutput::fail(1, "token did not unlock")
            }
            Some("open") | Some("luksAddKey") => CommandOutput::ok(""),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            CommandOutput::ok("systemd 256 (256)\n")
        } else {
            CommandOutput::fail(1, "unexpected")
        }
    });
    let fs = token_handler_fs();
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "Create key on /dev/sda1",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    app.sync_key_form(&mut form);
    form = set_form_value(form, "existing source", "fido2");
    app.sync_key_form(&mut form);
    form = set_form_value(form, "new source", "passphrase");
    app.sync_key_form(&mut form);
    form = set_form_value(form, "new passphrase", "new-pass");
    form = set_form_value(form, "repeat new passphrase", "new-pass");
    app.screen = Screen::Form(form);
    enter(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "action failed");
    assert!(text.contains("verify token"), "{text}");
    assert!(text.contains("token did not unlock"), "{text}");

    let calls = runner.calls_for("cryptsetup");
    assert!(
        !calls
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksAddKey")),
        "the key was added despite the failed verification: {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|call| call.args.iter().any(|arg| arg == "--key-file=-")),
        "the new key was verified despite the failed token check: {calls:?}"
    );
}

#[test]
fn crypttab_keyfile_with_hardware_authorize_creates_the_slot() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let runner = MockRunner::new();
    let add_fails = Arc::new(AtomicBool::new(false));
    let add_fails_for_mock = add_fails.clone();
    runner.on("cryptsetup", move |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(two_slot_luks_dump_with_token()),
            Some("open") => CommandOutput::ok(""),
            Some("luksAddKey") if add_fails_for_mock.load(Ordering::SeqCst) => {
                CommandOutput::fail(1, "add failed")
            }
            Some("luksAddKey") => CommandOutput::ok(""),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            CommandOutput::ok("systemd 256 (256)\n")
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = token_handler_fs();
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.settings.keyfile_dir = dir.path().join("keys");

    let crypttab_keyfile_form = |app: &App<'_>, name: &str| -> Form {
        let mut form = Form::new(
            "Create crypttab entry",
            FormPurpose::CrypttabEntry { original: None },
            vec![
                FormField::text("name", name),
                FormField::text("device", "/dev/sda1"),
                volcrypt::app::form::crypttab_create_keyfile_field(),
                FormField::text("key file", "-"),
                FormField::text("options", "luks"),
            ],
        );
        app.sync_key_form(&mut form);
        form = set_form_value(form, "create keyfile", "yes");
        app.sync_key_form(&mut form);
        form = set_form_value(form, "existing source", "fido2");
        app.sync_key_form(&mut form);
        form
    };

    app.screen = Screen::Form(crypttab_keyfile_form(&app, "cryptroot"));
    enter(&mut app);
    let Screen::Confirm {
        action: ConfirmAction::CreateCrypttabKeyfile { keyfile, .. },
        ..
    } = &app.screen
    else {
        panic!("expected keyfile confirmation, got {:?}", app.screen);
    };
    let keyfile = keyfile.clone();
    type_text(&mut app, "create keyfile");
    enter(&mut app);

    let Screen::Crypttab { .. } = &app.screen else {
        panic!("expected the crypttab editor, got {:?}", app.screen);
    };
    let add = runner
        .calls_for("cryptsetup")
        .into_iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksAddKey"))
        .unwrap_or_else(|| panic!("no luksAddKey call: {:?}", runner.calls()));
    assert!(
        add.args.iter().any(|arg| arg == "--token-only"),
        "{:?}",
        add.args
    );
    assert!(keyfile.exists(), "{} was not created", keyfile.display());

    add_fails.store(true, Ordering::SeqCst);
    runner.clear_calls();
    app.screen = Screen::Form(crypttab_keyfile_form(&app, "cryptroot2"));
    enter(&mut app);
    let Screen::Confirm {
        action: ConfirmAction::CreateCrypttabKeyfile { keyfile, .. },
        ..
    } = &app.screen
    else {
        panic!("expected keyfile confirmation, got {:?}", app.screen);
    };
    let keyfile = keyfile.clone();
    type_text(&mut app, "create keyfile");
    enter(&mut app);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected a failure message, got {:?}", app.screen);
    };
    assert_eq!(title, "create keyfile failed");
    assert!(
        text.contains("was removed"),
        "the generated keyfile was not reported as removed: {text}"
    );
    assert!(
        !keyfile.exists(),
        "{} survived the failed add",
        keyfile.display()
    );
}

fn run_crypttab_keyfile(
    runner: &MockRunner,
    fs: &FakeFs,
    dir: &TempDir,
    name: &str,
) -> (Screen, std::path::PathBuf) {
    let ctx = crypttab_context(runner, fs, dir);
    let mut app = App::new(&ctx);
    app.settings.keyfile_dir = dir.path().join("keys");

    let mut form = Form::new(
        "Create crypttab entry",
        FormPurpose::CrypttabEntry { original: None },
        vec![
            FormField::text("name", name),
            FormField::text("device", "/dev/sda1"),
            volcrypt::app::form::crypttab_create_keyfile_field(),
            FormField::text("key file", "-"),
            FormField::text("options", "luks"),
        ],
    );
    app.sync_key_form(&mut form);
    form = set_form_value(form, "create keyfile", "yes");
    app.sync_key_form(&mut form);
    form = set_form_value(form, "existing source", "fido2");
    app.sync_key_form(&mut form);
    app.screen = Screen::Form(form);
    enter(&mut app);

    let Screen::Confirm {
        action: ConfirmAction::CreateCrypttabKeyfile { keyfile, .. },
        ..
    } = &app.screen
    else {
        panic!("expected keyfile confirmation, got {:?}", app.screen);
    };
    let keyfile = keyfile.clone();
    type_text(&mut app, "create keyfile");
    enter(&mut app);
    (app.screen, keyfile)
}

#[test]
fn crypttab_keyfile_stops_when_token_verification_fails() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(two_slot_luks_dump_with_token()),
            Some("open") if args.iter().any(|arg| arg == "--token-only") => {
                CommandOutput::fail(1, "token did not unlock")
            }
            Some("open") | Some("luksAddKey") => CommandOutput::ok(""),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            CommandOutput::ok("systemd 256 (256)\n")
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = token_handler_fs();
    let dir = private_tempdir();
    let (screen, keyfile) = run_crypttab_keyfile(&runner, &fs, &dir, "cryptroot");

    let Screen::Message { title, text } = screen else {
        panic!("expected a failure message, got {screen:?}");
    };
    assert_eq!(title, "create keyfile failed");
    assert!(text.contains("verify token"), "{text}");
    assert!(text.contains("token did not unlock"), "{text}");
    assert!(
        !keyfile.exists(),
        "{} survived the failed verification",
        keyfile.display()
    );
    assert!(
        !runner
            .calls_for("cryptsetup")
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksAddKey")),
        "the slot was created despite the failed verification"
    );
}

#[test]
fn crypttab_keyfile_reports_the_slot_when_the_new_key_check_fails() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(two_slot_luks_dump_with_token()),
            Some("open") if !args.iter().any(|arg| arg == "--token-only") => {
                CommandOutput::fail(1, "new key did not unlock")
            }
            Some("open") | Some("luksAddKey") => CommandOutput::ok(""),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            CommandOutput::ok("systemd 256 (256)\n")
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = token_handler_fs();
    let dir = private_tempdir();
    let (screen, keyfile) = run_crypttab_keyfile(&runner, &fs, &dir, "cryptroot");

    let Screen::Message { title, text } = screen else {
        panic!("expected a failure message, got {screen:?}");
    };
    assert_eq!(title, "create keyfile failed");
    assert!(text.contains("verify new key"), "{text}");
    assert!(
        text.contains("Check existing LUKS key slots before retrying"),
        "{text}"
    );
    assert!(
        !keyfile.exists(),
        "{} was not removed after the failed verification",
        keyfile.display()
    );
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksAddKey")),
        "the add step should have run before the new-key check"
    );
}

#[test]
fn remove_slot_with_hardware_authorize_uses_wipe_slot() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(two_slot_luks_dump_with_token()),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            CommandOutput::ok("systemd 256 (256)\n")
        } else {
            CommandOutput::ok("")
        }
    });
    let fs = token_handler_fs();
    let dir = private_tempdir();
    let ctx = crypttab_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "Remove slot 1 from /dev/sda1",
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 1,
            token_ids: Vec::new(),
            kept_token_ids: Vec::new(),
        },
        Vec::new(),
    );
    app.sync_key_form(&mut form);
    form = set_form_value(form, "source", "fido2");
    app.sync_key_form(&mut form);
    form = set_form_value(form, "fido2 device", "/dev/hidraw1");
    app.screen = Screen::Form(form);
    enter(&mut app);

    let (_, plan, token, _) = run_plan(&app);
    assert_eq!(token.as_deref(), Some("remove"));
    assert!(
        plan.args.iter().any(|arg| arg == "--wipe-slot=1"),
        "{:?}",
        plan.args
    );
    assert!(
        plan.args
            .iter()
            .any(|arg| arg == "--unlock-fido2-device=/dev/hidraw1"),
        "{:?}",
        plan.args
    );

    runner.clear_calls();
    type_text(&mut app, "remove");
    enter(&mut app);
    let wipe = runner
        .calls_for("/usr/bin/systemd-cryptenroll")
        .into_iter()
        .find(|call| call.args.iter().any(|arg| arg == "--wipe-slot=1"))
        .unwrap_or_else(|| panic!("no wipe call: {:?}", runner.calls()));
    assert!(
        wipe.args
            .iter()
            .any(|arg| arg == "--unlock-fido2-device=/dev/hidraw1"),
        "{:?}",
        wipe.args
    );
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| call.args.first().map(String::as_str) != Some("luksKillSlot")),
        "the hardware remove fell back to luksKillSlot"
    );
}
