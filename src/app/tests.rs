use super::*;
use crate::actions::{FormatOptions, LuksVersion};
use crate::testkit::{FakeFs, MockRunner};
use crossterm::event::{KeyCode, KeyModifiers};

#[test]
fn run_animated_renders_multiple_ticks_and_restores_progress() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let rendered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let rendered_for_hook = rendered.clone();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_tx = std::sync::Mutex::new(Some(release_tx));
    let release_tx = std::sync::Arc::new(release_tx);
    let release_tx_for_hook = release_tx.clone();

    app.progress = Some(Box::new(move |label: &str, tick: usize| {
        rendered_for_hook
            .lock()
            .unwrap()
            .push((label.to_string(), tick));
        if !label.is_empty() && tick == 1 {
            if let Some(release) = release_tx_for_hook.lock().unwrap().take() {
                release.send(()).unwrap();
            }
        }
    }));

    let output = app.run_animated("Working...", move || {
        release_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        42
    });
    assert_eq!(output, 42);
    let rendered = rendered.lock().unwrap();
    assert!(rendered.contains(&("Working...".into(), 0)));
    assert!(rendered.contains(&("Working...".into(), 1)));
    assert!(rendered.contains(&(String::new(), 0)));
    assert!(app.progress.is_some(), "progress hook was not restored");
}

#[test]
fn ordinary_lock_closes_without_a_confirmation() {
    let runner = MockRunner::new();
    runner.on("dmsetup", |args, _| {
        if args.first().map(String::as_str) == Some("info") {
            crate::backend::CommandOutput::ok("cryptroot\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let screen = app.lock_volume("cryptroot".into()).unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    let status = app.status.as_ref().expect("status line");
    assert_eq!(status.title, "locked 'cryptroot'");
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksClose")),
        "luksClose was not run"
    );
    assert!(
        !runner.calls_for("lsblk").is_empty(),
        "devices were not re-gathered after locking"
    );
}

#[test]
fn active_mount_lock_still_requires_explicit_force_or_lazy_choice() {
    let runner = MockRunner::new();
    runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a.contains("MAJ:MIN")) {
            crate::backend::CommandOutput::ok(
                "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            )
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    runner.on("findmnt", |_, _| {
        crate::backend::CommandOutput::ok(
            "TARGET=\"/mnt\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"l\" MAJ:MIN=\"253:0\"\n",
        )
    });
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let mut fs = FakeFs::new();
    fs.dirs
        .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
    fs.links
        .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Confirm { action, .. } = app.lock_volume("cryptroot".into()).unwrap() else {
        panic!("expected confirm screen");
    };
    assert!(action.requires_token());
    let rejected = app
        .confirm_force_close("cryptroot".into(), true, "")
        .unwrap();
    assert!(matches!(rejected, Screen::Message { .. }));
    assert!(!runner.calls_for("cryptsetup").iter().any(|call| call
        .args
        .first()
        .map(String::as_str)
        == Some("luksClose")));
}

#[test]
fn lock_volume_formats_active_mounts_and_instruction() {
    let runner = MockRunner::new();
    runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a.contains("MAJ:MIN")) {
            crate::backend::CommandOutput::ok(
                "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            )
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    runner.on("findmnt", |_, _| {
        crate::backend::CommandOutput::ok(
            "TARGET=\"/\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"l\" MAJ:MIN=\"253:0\"\n\
TARGET=\"/nix\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"l\" MAJ:MIN=\"253:0\"\n\
TARGET=\"/home\" SOURCE=\"/dev/mapper/cryptroot\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"l\" MAJ:MIN=\"253:0\"\n",
        )
    });
    let mut fs = FakeFs::new();
    fs.dirs
        .insert("/dev/mapper".into(), vec!["cryptroot".into()]);
    fs.links
        .insert("/dev/mapper/cryptroot".into(), "/dev/dm-0".into());
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let screen = app.lock_volume("cryptroot".into()).unwrap();
    let Screen::Confirm { text, title, .. } = screen else {
        panic!("expected confirm screen");
    };
    assert_eq!(title, "Lock cryptroot");
    assert_eq!(
            text,
            "Active mounts:\n  /, /nix, /home\n\nType 'lazy' to lazy-unmount first, or 'force' to close anyway."
        );
}

#[test]
fn destructive_classification_covers_data_loss_actions_only() {
    assert_eq!(
        ActionItem::RestoreHeader.label(),
        "Restore header (destructive)"
    );
    assert_eq!(ActionItem::Wipe.label(), "Wipe keys (destructive)");
    assert!(ActionItem::Wipe.is_destructive());
    assert!(ActionItem::RestoreHeader.is_destructive());
    for item in [
        ActionItem::Unlock,
        ActionItem::UnlockDialog,
        ActionItem::Lock,
        ActionItem::Keys,
        ActionItem::ChangePassphrase,
        ActionItem::BackupHeader,
        ActionItem::EditCrypttab,
    ] {
        assert!(!item.is_destructive(), "{item:?}");
    }

    assert!(ConfirmAction::Wipe {
        device: "/dev/sda1".into(),
        header: crate::actions::HeaderSource::default(),
    }
    .is_destructive());
    assert!(ConfirmAction::RestoreHeader {
        device: "/dev/sda1".into(),
        input: "/tmp/header.bak".into(),
        header: crate::actions::HeaderSource::default(),
    }
    .is_destructive());
    assert!(ConfirmAction::Format {
        options: FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2),
        passphrase: None,
        target: crate::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: crate::app::format::BlockKind::Partition,
        },
        create_file_size: None,
        expected_token: Some("FORMAT".into()),
        guard_reasons: Vec::new(),
    }
    .is_destructive());
    // Creating a new container file overwrites nothing: no token, not destructive.
    let create_new = ConfirmAction::Format {
        options: FormatOptions::defaults("/tmp/new.img", LuksVersion::Luks2),
        passphrase: None,
        target: crate::app::format::FormatTarget::File {
            path: "/tmp/new.img".into(),
            exists: false,
            size_bytes: None,
        },
        create_file_size: Some(64 * 1024 * 1024),
        expected_token: None,
        guard_reasons: Vec::new(),
    };
    assert!(!create_new.is_destructive());
    assert!(!create_new.requires_token());
    assert!(ConfirmAction::RunPlan {
        title: "remove key".into(),
        plan: crate::actions::CommandPlan::new("cryptsetup", Vec::<String>::new()),
        token: Some("remove".into()),
        device: None,
        secrets: Vec::new(),
    }
    .is_destructive());
    assert!(!ConfirmAction::ForceClose {
        mapping: "cryptroot".into(),
        force: true,
    }
    .is_destructive());
    assert!(!ConfirmAction::ForceClose {
        mapping: "cryptroot".into(),
        force: false,
    }
    .requires_token());
    assert!(ConfirmAction::ForceClose {
        mapping: "cryptroot".into(),
        force: true,
    }
    .requires_token());
    assert!(ConfirmAction::ForceClose {
        mapping: "__discard__".into(),
        force: false,
    }
    .requires_token());
    assert!(!ConfirmAction::RunPlan {
        title: "change".into(),
        plan: crate::actions::CommandPlan::new("cryptsetup", Vec::<String>::new()),
        token: Some("change".into()),
        device: None,
        secrets: Vec::new(),
    }
    .is_destructive());
    // Tokenless confirmations run straight from Enter.
    assert!(!ConfirmAction::RunPlan {
        title: "unlock".into(),
        plan: crate::actions::CommandPlan::new("cryptsetup", Vec::<String>::new()),
        token: None,
        device: None,
        secrets: Vec::new(),
    }
    .is_destructive());
    assert!(!ConfirmAction::RunPlan {
        title: "unlock".into(),
        plan: crate::actions::CommandPlan::new("cryptsetup", Vec::<String>::new()),
        token: None,
        device: None,
        secrets: Vec::new(),
    }
    .requires_token());
    assert!(ConfirmAction::RunPlan {
        title: "remove key".into(),
        plan: crate::actions::CommandPlan::new("cryptsetup", Vec::<String>::new()),
        token: Some("remove".into()),
        device: None,
        secrets: Vec::new(),
    }
    .requires_token());
}

#[test]
fn header_backup_targets_container_device_not_crypttab_name() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksHeaderBackup") {
            let flag = args
                .iter()
                .position(|arg| arg == "--header-backup-file")
                .unwrap();
            std::fs::write(&args[flag + 1], b"backup").unwrap();
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(None)];

    let output = dir.path().join("data.bak");
    let form = Form::new(
        "Backup header",
        FormPurpose::HeaderBackup {
            device: "data".into(),
        },
        vec![FormField::text(
            "output path",
            output.to_string_lossy().into_owned(),
        )],
    );
    let result = app
        .submit_header_backup(form, "data".into())
        .unwrap()
        .unwrap();

    let backup = runner
        .calls_for("cryptsetup")
        .into_iter()
        .find(|call| call.args.first().map(String::as_str) == Some("luksHeaderBackup"))
        .unwrap_or_else(|| panic!("no luksHeaderBackup call: {:?}", runner.calls()));
    assert_eq!(backup.args[1], "/dev/sda1");
    assert_ne!(backup.args[1], "data");
    assert!(matches!(result, Screen::Back), "{result:?}");
    let status = app.status.as_ref().expect("status line");
    assert!(
        status.title.starts_with("backed up header to '"),
        "{}",
        status.title
    );
    let text = status.details.as_deref().expect("details");
    assert!(text.contains("luksHeaderBackup /dev/sda1"), "{text}");
    assert!(!text.contains("luksHeaderBackup data"), "{text}");
}

#[test]
fn keyslot_actions_target_the_container_device_not_the_mapper_name() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/nvme0n1p2");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.key = "cryptroot".into();
    device.name = "cryptroot".into();
    device.mapper = Some("cryptroot".into());
    device.open = OpenState::Opened;
    device.device_path = Some("/dev/nvme0n1p2".into());
    device.container = Some("/dev/nvme0n1p2".into());
    let device_row = device.clone();
    app.devices = vec![device];

    // Testing a key runs immediately and targets the LUKS container.
    let mut form = match app.test_key_form("cryptroot".into(), Some(0)) {
        Screen::Form(form) => form,
        other => panic!("expected test form, got {other:?}"),
    };
    let note = form.note.as_deref().unwrap_or_default();
    assert_eq!(note, "Tests the selected key slot (slot 0).");
    form.fields
        .iter_mut()
        .find(|field| field.label == "passphrase")
        .unwrap()
        .value = "secret".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    match screen {
        Screen::Message { title, text } => {
            assert_eq!(title, "test key passed");
            assert!(text.contains("The key unlocks key slot 0."), "{text}");
        }
        other => panic!("expected the test result dialog, got {other:?}"),
    }
    assert!(app.status.is_none(), "{:?}", app.status);
    let call = runner
        .calls_for("cryptsetup")
        .pop()
        .expect("cryptsetup call");
    assert_eq!(
        call.args.last().map(String::as_str),
        Some("/dev/nvme0n1p2"),
        "{:?}",
        call.args
    );
    assert!(
        !call.args.iter().any(|arg| arg == "cryptroot"),
        "{:?}",
        call.args
    );

    // The test-key run refreshed the device list; restore the row.
    app.devices = vec![device_row];

    // Changing a passphrase now auto-detects matching slots (item 8).
    // With no parsed header on the row, the form reports that clearly.
    let mut form = match app.change_passphrase_form("cryptroot".into()) {
        Screen::Form(form) => form,
        other => panic!("expected change form, got {other:?}"),
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "old password")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|field| field.label == "new password")
        .unwrap()
        .value = "new".into();
    form.fields
        .iter_mut()
        .find(|field| field.label == "repeat new password")
        .unwrap()
        .value = "new".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(err) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert_eq!(
        err.error.as_deref(),
        Some("no LUKS header is available for this volume")
    );
    // Restore row for remaining assertions below (none depend on a change-key plan here).
    let plan = crate::actions::change_key_plan(
        "/dev/nvme0n1p2",
        std::path::Path::new("/tmp/old"),
        std::path::Path::new("/tmp/new"),
        Some(0),
    );
    assert!(
        plan.args.contains(&"/dev/nvme0n1p2".to_string()),
        "{:?}",
        plan.args
    );
    assert!(
        !plan.args.iter().any(|arg| arg == "cryptroot"),
        "{:?}",
        plan.args
    );
}

#[test]
fn test_key_form_without_a_slot_uses_the_short_scope_note() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(form) = app.test_key_form("/dev/sda1".into(), None) else {
        panic!("expected test form");
    };
    assert_eq!(
        form.note.as_deref(),
        Some("Tests the key against all key slots.")
    );
}

#[test]
fn failed_key_test_reports_the_slot_scope_and_verdict_in_a_dialog() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        crate::backend::CommandOutput::fail(2, "No key available with this passphrase.")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(None)];

    let mut form = match app.test_key_form("data".into(), None) {
        Screen::Form(form) => form,
        other => panic!("expected test form, got {other:?}"),
    };
    let note = form.note.as_deref().unwrap_or_default();
    assert!(note.contains("all key slots"), "{note}");
    form.fields
        .iter_mut()
        .find(|field| field.label == "passphrase")
        .unwrap()
        .value = "wrong".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    match screen {
        Screen::Message { title, text } => {
            assert_eq!(title, "test key failed");
            assert!(
                text.contains("The key does not unlock all key slots."),
                "{text}"
            );
            assert!(
                text.contains("No key available with this passphrase."),
                "{text}"
            );
        }
        other => panic!("expected the test result dialog, got {other:?}"),
    }
}

#[test]
fn restore_header_targets_container_device_not_crypttab_name() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        crate::backend::CommandOutput::ok("LUKS header information\nVersion: 2\nUUID: abc-123\n")
    });
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(None)];

    let backup = std::env::temp_dir().join(format!(
        "volcrypt-test-header-{}-{}.bak",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&backup, b"fake header").unwrap();

    let form = Form::new(
        "Restore header",
        FormPurpose::HeaderRestore {
            device: "data".into(),
        },
        vec![
            FormField::text("backup path", backup.to_string_lossy().to_string()),
            FormField::text("type the device path to confirm", "/dev/sda1"),
        ],
    );
    let result = app
        .submit_header_restore(form, "data".into())
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_file(&backup);

    let Screen::Confirm { action, text, .. } = result else {
        panic!("expected confirmation, got {result:?}");
    };
    let ConfirmAction::RestoreHeader { device, .. } = action else {
        panic!("expected restore action");
    };
    assert_eq!(device, "/dev/sda1");
    assert!(!text.contains("into data?"), "{text}");
}

#[test]
fn restore_header_form_warns_before_overwriting_the_header() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(form) = app.header_restore_form("/dev/sda1".into()) else {
        panic!("expected restore form");
    };
    assert_eq!(
        form.fields
            .iter()
            .find(|field| field.label == "backup path")
            .unwrap()
            .browse_start,
        Some(crate::paths::header_backup_dir(&app.ctx.backup_dir))
    );
    let note = form.note.expect("restore warning note");
    assert!(note.contains("overwrites"), "{note}");
    assert!(note.contains("unreadable"), "{note}");
}

#[test]
fn navigation_stack_returns_to_the_parent_screen() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Keys {
            device: "/dev/sda1".into(),
            header: None,
            selected: 0,
            backup_exists: false,
            backup_check: None,
            legacy_hint: None,
        },
    );
    let form = Screen::Form(Form::new(
        "unlock",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        Vec::new(),
    ));
    let current = app.screen.clone();
    app.screen = app.navigate(&current, form);
    assert_eq!(app.back_stack.len(), 2);

    let current = app.screen.clone();
    app.screen = app.navigate(&current, Screen::Back);
    assert!(matches!(app.screen, Screen::Keys { .. }));

    let current = app.screen.clone();
    app.screen = app.navigate(&current, Screen::Back);
    assert!(matches!(app.screen, Screen::Main));
    assert!(app.back_stack.is_empty());
}

#[test]
fn dismissing_a_message_returns_to_the_screen_below_instead_of_main() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Crypttab {
            doc: CrypttabDocument::default(),
            selected: 0,
            dirty: false,
        },
    );
    let message = app.message("crypttab saved", "done");
    let current = app.screen.clone();
    app.screen = app.navigate(&current, message);
    assert_eq!(app.back_stack.len(), 2);

    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE))
        .unwrap();

    assert!(
        matches!(app.screen, Screen::Crypttab { .. }),
        "{:?}",
        app.screen
    );
    assert_eq!(app.back_stack.len(), 1);
}

#[test]
fn dismissing_a_submitted_forms_message_does_not_restore_the_form() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Keys {
            device: "/dev/sda1".into(),
            header: None,
            selected: 0,
            backup_exists: false,
            backup_check: None,
            legacy_hint: None,
        },
    );
    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Form(Form::new(
            "unlock",
            FormPurpose::Unlock {
                target: "data".into(),
            },
            Vec::new(),
        )),
    );
    let message = app.message("unlock ok", "done");
    let current = app.screen.clone();
    app.screen = app.navigate(&current, message);

    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE))
        .unwrap();

    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "{:?}",
        app.screen
    );
}

#[test]
fn dismissing_a_result_message_does_not_restore_the_consumed_confirmation() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Keys {
            device: "/dev/sda1".into(),
            header: None,
            selected: 0,
            backup_exists: false,
            backup_check: None,
            legacy_hint: None,
        },
    );
    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Confirm {
            title: "Lock".into(),
            text: "Close cryptroot?".into(),
            typed: String::new(),
            action: ConfirmAction::ForceClose {
                mapping: "cryptroot".into(),
                force: false,
            },
        },
    );
    let message = app.message("mount ok", "done");
    let current = app.screen.clone();
    app.screen = app.navigate(&current, message);
    // The confirmation already ran, so it is not kept underneath the message.
    assert_eq!(app.back_stack.len(), 2);

    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE))
        .unwrap();

    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "{:?}",
        app.screen
    );
}

#[test]
fn unprivileged_empty_tui_shows_privilege_hint() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    maybe_show_unprivileged_empty_warning(&mut app, false);

    let Screen::Message { title, text, .. } = app.screen else {
        panic!("expected warning message");
    };
    assert_eq!(title, "not running as root");
    assert!(text.contains("root or equivalent permissions"), "{text}");
    assert!(text.contains("\nRe-run with `sudo volcrypt`"), "{text}");
    assert!(text.contains("--crypttab"), "{text}");
}

#[test]
fn privilege_hint_requires_non_root_and_no_visible_info() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    maybe_show_unprivileged_empty_warning(&mut app, true);
    assert!(matches!(app.screen, Screen::Main));

    app.devices = vec![test_device(None)];
    maybe_show_unprivileged_empty_warning(&mut app, false);
    assert!(matches!(app.screen, Screen::Main));
}

#[test]
fn ctrl_o_opens_the_picker_and_writes_the_selected_path_back() {
    let runner = MockRunner::new();
    let fs = crate::testkit::RealFs;
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("data.key");
    std::fs::write(&key, b"secret").unwrap();
    app.screen = Screen::Form(Form::new(
        "Unlock",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        vec![
            FormField::text("key file path", dir.path().to_string_lossy())
                .with_browse(Browse::OpenFile),
        ],
    ));

    app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL))
        .unwrap();
    // Entries are `..` first, then data.key.
    app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE))
        .unwrap();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
        .unwrap();

    match &app.screen {
        Screen::Form(form) => {
            assert_eq!(form.fields[0].value, key.to_string_lossy());
            assert!(form.picker.is_none());
        }
        other => panic!("unexpected screen: {other:?}"),
    }
}

#[test]
fn escape_closes_the_picker_without_touching_the_field() {
    let runner = MockRunner::new();
    let fs = crate::testkit::RealFs;
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let dir = tempfile::tempdir().unwrap();
    app.screen = Screen::Form(Form::new(
        "Backup header",
        FormPurpose::HeaderBackup {
            device: "/dev/sda1".into(),
        },
        vec![FormField::text(
            "output path",
            dir.path().join("header.bak").to_string_lossy(),
        )
        .with_browse(Browse::SaveFile)],
    ));
    app.handle_key(KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE))
        .unwrap();
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE))
        .unwrap();
    match &app.screen {
        Screen::Form(form) => {
            assert!(form.picker.is_none());
            assert_eq!(
                form.fields[0].value,
                dir.path().join("header.bak").to_string_lossy()
            );
        }
        other => panic!("unexpected screen: {other:?}"),
    }
}

#[test]
fn key_forms_mark_existing_and_new_key_files_for_browsing() {
    let mut form = Form::new(
        "Create key",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    let choices = vec![SOURCE_PASSPHRASE.to_string(), SOURCE_KEY_FILE.to_string()];
    form.fields = vec![
        FormField::choice("existing source", choices.clone(), 1),
        FormField::choice("new source", choices, 1),
    ];
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let existing = form
        .fields
        .iter()
        .find(|field| field.label == "existing key file path")
        .unwrap();
    assert_eq!(existing.browse, Browse::OpenFile);
    let new = form
        .fields
        .iter()
        .find(|field| field.label == "new key file path")
        .unwrap();
    assert_eq!(new.browse, Browse::SaveFile);
}

#[test]
fn submitting_a_form_back_to_a_list_replaces_its_parent() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Crypttab {
            doc: CrypttabDocument::default(),
            selected: 0,
            dirty: false,
        },
    );
    let form = Screen::Form(Form::new(
        "entry",
        FormPurpose::CrypttabEntry { original: None },
        Vec::new(),
    ));
    let current = app.screen.clone();
    app.screen = app.navigate(&current, form);
    assert_eq!(app.back_stack.len(), 2);

    let current = app.screen.clone();
    app.screen = app.navigate(
        &current,
        Screen::Crypttab {
            doc: CrypttabDocument::default(),
            selected: 0,
            dirty: true,
        },
    );
    assert!(matches!(app.screen, Screen::Crypttab { .. }));
    assert_eq!(app.back_stack.len(), 1);
}

#[test]
fn crypttab_entry_warns_once_for_a_missing_detached_header() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let mut app = App::new(&ctx);
    let form = Form::new(
        "entry",
        FormPurpose::CrypttabEntry { original: None },
        vec![
            FormField::text("name", "data"),
            FormField::text("device", "/dev/sda1"),
            FormField::text("key file", "-"),
            FormField::text("options", "luks,header=/mnt/usb/hdr.img"),
            FormField::choice(
                CREATE_KEYFILE_LABEL,
                vec![CREATE_KEYFILE_NO.into(), CREATE_KEYFILE_YES.into()],
                0,
            ),
        ],
    );

    let screen = app.submit_crypttab_entry(form, None).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected the warning form, got {screen:?}");
    };
    assert!(form.warning_confirmed);
    assert!(
        form.error
            .as_deref()
            .is_some_and(|error| error.contains("missing")),
        "{:?}",
        form.error
    );

    // Second Enter accepts the warning and saves the entry unchanged.
    let screen = app.submit_crypttab_entry(form, None).unwrap().unwrap();
    let Screen::Crypttab { doc, .. } = screen else {
        panic!("expected the crypttab editor, got {screen:?}");
    };
    assert_eq!(
        doc.find("data").expect("entry").options,
        ["luks", "header=/mnt/usb/hdr.img"]
    );
}

#[test]
fn format_screen_opens_from_volumes_with_f() {
    let runner = MockRunner::new();
    runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a == "NAME,SIZE,TYPE,PKNAME") {
            crate::backend::CommandOutput::ok("sda 32G disk\nsda1 32G part sda\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;
    press(&mut app, KeyCode::Char('f'));
    assert!(
        matches!(app.screen, Screen::Format(_)),
        "f should open format: {:?}",
        app.screen
    );
    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Main),
        "Esc should return to volumes: {:?}",
        app.screen
    );
}

#[test]
fn tab_keys_only_cycle_volumes_and_crypttab() {
    let dir = tempfile::tempdir().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = tab_test_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;
    press(&mut app, KeyCode::Tab);
    assert!(matches!(app.screen, Screen::Crypttab { .. }));
    press(&mut app, KeyCode::Tab);
    assert!(
        matches!(app.screen, Screen::Main),
        "Tab should cycle only Volumes/Crypttab: {:?}",
        app.screen
    );
    press(&mut app, KeyCode::Char('3'));
    assert!(
        matches!(app.screen, Screen::Main),
        "3 should not open format tab: {:?}",
        app.screen
    );
}

#[test]
fn add_crypttab_entry_offers_optional_generated_keyfile_and_key_slot() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let mut device = test_device(None);
    device.name = "cryptroot".into();
    device.device_path = Some("/dev/sda2".into());

    let Screen::Form(mut form) = app.crypttab_form_for_device(&device).unwrap() else {
        panic!("expected form");
    };
    assert_eq!(form.value_by_label("key file"), "-");
    assert_eq!(form.value_by_label(CREATE_KEYFILE_LABEL), CREATE_KEYFILE_NO);
    let keyfile_position = form
        .fields
        .iter()
        .position(|field| field.label == "key file")
        .unwrap();
    let create_keyfile_position = form
        .fields
        .iter()
        .position(|field| field.label == CREATE_KEYFILE_LABEL)
        .unwrap();
    assert!(create_keyfile_position < keyfile_position);

    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == CREATE_KEYFILE_LABEL)
        .unwrap();
    cycle_form_choice(
        &mut form,
        true,
        std::path::Path::new(VOLUME_KEYS_DIR),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &crate::app::key_source::KeySourceCaps::passphrase_only(),
    );

    assert_eq!(
        form.value_by_label(CREATE_KEYFILE_LABEL),
        CREATE_KEYFILE_YES
    );
    assert_eq!(
        form.value_by_label("key file"),
        available_generated_keyfile_path_in(std::path::Path::new(VOLUME_KEYS_DIR), "cryptroot")
            .to_string_lossy()
            .as_ref()
    );
    assert_eq!(form.value_by_label("existing source"), SOURCE_PASSPHRASE);
    assert!(form
        .fields
        .iter()
        .any(|field| field.label == "existing passphrase"));

    cycle_form_choice(
        &mut form,
        true,
        std::path::Path::new(VOLUME_KEYS_DIR),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &crate::app::key_source::KeySourceCaps::passphrase_only(),
    );
    assert_eq!(form.value_by_label(CREATE_KEYFILE_LABEL), CREATE_KEYFILE_NO);
    assert_eq!(form.value_by_label("key file"), "-");
}

#[test]
fn generated_crypttab_keyfile_path_is_in_volume_keys_dir() {
    let path = generated_keyfile_path_in(std::path::Path::new(VOLUME_KEYS_DIR), "cryptroot");
    assert_eq!(path, PathBuf::from(VOLUME_KEYS_DIR).join("cryptroot.key"));
    assert_eq!(safe_keyfile_stem("crypt root/.."), "crypt_root_..");
}

#[test]
fn generated_crypttab_keyfile_path_honors_configured_dir() {
    let dir = PathBuf::from("/srv/keys");
    let path = generated_keyfile_path_in(&dir, "cryptroot");
    assert_eq!(path, dir.join("cryptroot.key"));
    let available = available_generated_keyfile_path_in(&dir, "cryptroot");
    assert_eq!(available, dir.join("cryptroot.key"));
}

#[test]
fn crypttab_key_file_fields_start_in_the_key_directory() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let expected = Some(app.settings.keyfile_dir.clone());

    let mut device = test_device(None);
    device.name = "cryptroot".into();
    device.device_path = Some("/dev/sda2".into());
    let Screen::Form(form) = app.crypttab_form_for_device(&device).unwrap() else {
        panic!("expected form");
    };
    assert_eq!(
        form.fields
            .iter()
            .find(|field| field.label == "key file")
            .unwrap()
            .browse_start,
        expected
    );

    let mut doc = CrypttabDocument::default();
    doc.upsert(crate::model::CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/data.key".into(),
        options: vec!["luks".into()],
    });
    let Screen::Form(form) = app.crypttab_form_from_doc(&doc, Some("data".into())) else {
        panic!("expected form");
    };
    assert_eq!(
        form.fields
            .iter()
            .find(|field| field.label == "key file")
            .unwrap()
            .browse_start,
        expected
    );
}

#[test]
fn generated_crypttab_keyfile_uses_the_in_memory_key_directory() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.settings.keyfile_dir = PathBuf::from("/srv/session-keys");

    let Screen::Form(mut form) = app.crypttab_form(None).unwrap() else {
        panic!("expected form");
    };
    form.fields[0].value = "cryptroot".into();
    form.fields[1].value = "/dev/sda1".into();
    form.fields
        .iter_mut()
        .find(|field| field.label == CREATE_KEYFILE_LABEL)
        .unwrap()
        .value = CREATE_KEYFILE_YES.into();
    sync_key_form(&mut form, &app.settings.keyfile_dir);
    form.fields
        .iter_mut()
        .find(|field| field.label == "existing passphrase")
        .unwrap()
        .value = "old secret".into();

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm {
        action: ConfirmAction::CreateCrypttabKeyfile { keyfile, .. },
        ..
    } = screen
    else {
        panic!("expected keyfile confirmation: {screen:?}");
    };
    assert!(
        keyfile.starts_with("/srv/session-keys"),
        "{}",
        keyfile.display()
    );
}

#[test]
fn submitting_create_keyfile_prepares_confirmation_without_mutating_yet() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.name = "cryptroot".into();
    device.device_path = Some("/dev/sda2".into());
    let Screen::Form(mut form) = app.crypttab_form_for_device(&device).unwrap() else {
        panic!("expected form");
    };

    let create = form
        .fields
        .iter_mut()
        .find(|field| field.label == CREATE_KEYFILE_LABEL)
        .unwrap();
    create.value = CREATE_KEYFILE_YES.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let keyfile_value = form.value_by_label("key file").to_string();
    let secret = form
        .fields
        .iter_mut()
        .find(|field| field.label == "existing passphrase")
        .unwrap();
    secret.value = "old secret".into();
    secret.secret = true;

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { action, text, .. } = screen else {
        panic!("expected confirmation: {screen:?}");
    };
    assert!(
        text.contains("Add new LUKS key slot on: /dev/sda2"),
        "{text}"
    );
    assert!(!text.contains("Type 'create keyfile'"), "{text}");
    let ConfirmAction::CreateCrypttabKeyfile {
        name,
        device,
        keyslot_device,
        keyfile,
        secrets,
        ..
    } = action
    else {
        panic!("wrong action");
    };
    assert_eq!(name, "cryptroot");
    assert_eq!(device, "/dev/sda2");
    assert_eq!(keyslot_device, "/dev/sda2");
    assert_eq!(keyfile.to_string_lossy(), keyfile_value);
    assert!(keyfile.to_string_lossy().starts_with(VOLUME_KEYS_DIR));
    assert_eq!(secrets.len(), 1);
    assert!(!keyfile.exists());
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn submitting_create_keyfile_requires_an_existing_key() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut form = match app.crypttab_form(None).unwrap() {
        Screen::Form(form) => form,
        _ => panic!("expected form"),
    };
    form.fields[0].value = "cryptroot".into();
    form.fields[1].value = "/dev/sda2".into();
    let create = form
        .fields
        .iter_mut()
        .find(|field| field.label == CREATE_KEYFILE_LABEL)
        .unwrap();
    create.value = CREATE_KEYFILE_YES.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert_eq!(
        form.error.as_deref(),
        Some("existing passphrase is required")
    );
}

#[test]
fn confirmed_create_keyfile_adds_verified_key_slot_and_links_crypttab() {
    use std::os::unix::fs::PermissionsExt;

    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "# keep me\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);
    let mut app = App::new(&ctx);
    let keyfile = dir.path().join("cryptroot.key");
    let existing_key = dir.path().join("existing.key");
    std::fs::write(&existing_key, b"old").unwrap();

    let screen = app
        .run_confirmed(
            ConfirmAction::CreateCrypttabKeyfile {
                name: "cryptroot".into(),
                device: "/dev/sda2".into(),
                keyslot_device: "/dev/sda2".into(),
                keyfile: keyfile.clone(),
                options: vec!["luks".into(), "header=/mnt/usb/hdr.img".into()],
                original: None,
                authorize: crate::app::confirm::AddKeyAuthorize::KeyFile(existing_key.clone()),
                secrets: Vec::new(),
                header: crate::actions::HeaderSource::from_path(Some("/mnt/usb/hdr.img")),
            },
            "create keyfile",
        )
        .unwrap();

    let Screen::Crypttab { doc, dirty, .. } = screen else {
        panic!("expected crypttab editor: {screen:?}");
    };
    assert!(dirty);
    let entry = doc.find("cryptroot").expect("crypttab entry");
    assert_eq!(entry.device, "/dev/sda2");
    assert_eq!(entry.keyfile, keyfile.to_string_lossy());
    assert_eq!(entry.options, ["luks", "header=/mnt/usb/hdr.img"]);
    assert!(doc.serialize().contains("# keep me"));

    let keyfile_bytes = std::fs::read(&keyfile).unwrap();
    assert_eq!(keyfile_bytes.len(), 64);
    assert_eq!(
        std::fs::metadata(&keyfile).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(
        calls[0].args,
        [
            "open",
            "--test-passphrase",
            "--key-file",
            existing_key.to_string_lossy().as_ref(),
            "/dev/sda2",
            "--header",
            "/mnt/usb/hdr.img",
        ]
    );
    assert_eq!(
        calls[1].args,
        [
            "luksAddKey",
            "/dev/sda2",
            keyfile.to_string_lossy().as_ref(),
            "--key-file",
            existing_key.to_string_lossy().as_ref(),
            "--header",
            "/mnt/usb/hdr.img",
        ]
    );
    assert_eq!(
        calls[2].args,
        [
            "open",
            "--test-passphrase",
            "--key-file",
            keyfile.to_string_lossy().as_ref(),
            "/dev/sda2",
            "--header",
            "/mnt/usb/hdr.img",
        ]
    );
}

#[test]
fn create_keyfile_runs_without_token_and_reports_failed_key_slot() {
    use std::os::unix::fs::PermissionsExt;

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    let keyfile = dir.path().join("cryptroot.key");
    let existing_key = dir.path().join("existing.key");

    let base_action = ConfirmAction::CreateCrypttabKeyfile {
        name: "cryptroot".into(),
        device: "/dev/sda2".into(),
        keyslot_device: "/dev/sda2".into(),
        keyfile: keyfile.clone(),
        options: vec!["luks".into()],
        original: None,
        authorize: crate::app::confirm::AddKeyAuthorize::KeyFile(existing_key.clone()),
        secrets: Vec::new(),
        header: crate::actions::HeaderSource::default(),
    };
    // Creating a keyfile is not destructive: Enter runs it, no token needed.
    assert!(!base_action.requires_token());
    assert!(!keyfile.exists());

    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("open")
            && args.iter().any(|arg| arg.ends_with("existing.key"))
        {
            crate::backend::CommandOutput::fail(1, "no existing key")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let screen = app.run_confirmed(base_action, "").unwrap();
    let Screen::Message { title, text, .. } = screen else {
        panic!("expected message");
    };
    assert_eq!(title, "create keyfile failed");
    assert!(text.contains("verify existing key"), "{text}");
    assert!(text.contains("no existing key"), "{text}");
    assert!(!keyfile.exists());
    assert!(!dir.path().join("crypttab").exists());
    assert_eq!(runner.calls_for("cryptsetup").len(), 1);
}

#[test]
fn create_keyfile_failure_does_not_remove_a_preexisting_keyfile() {
    use std::os::unix::fs::PermissionsExt;

    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    let keyfile = dir.path().join("cryptroot.key");
    let existing_key = dir.path().join("existing.key");
    std::fs::write(&keyfile, b"pre-existing key material").unwrap();
    std::fs::write(&existing_key, b"secret").unwrap();

    let screen = app
        .run_confirmed(
            ConfirmAction::CreateCrypttabKeyfile {
                name: "cryptroot".into(),
                device: "/dev/sda2".into(),
                keyslot_device: "/dev/sda2".into(),
                keyfile: keyfile.clone(),
                options: vec!["luks".into()],
                original: None,
                authorize: crate::app::confirm::AddKeyAuthorize::KeyFile(existing_key),
                secrets: Vec::new(),
                header: crate::actions::HeaderSource::default(),
            },
            "",
        )
        .unwrap();

    let Screen::Message { title, .. } = screen else {
        panic!("expected failure message, got {screen:?}");
    };
    assert_eq!(title, "create keyfile failed");
    assert_eq!(
        std::fs::read(&keyfile).unwrap(),
        b"pre-existing key material"
    );
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn failed_create_keyfile_leaves_no_keyfile_and_retry_with_correct_password_succeeds() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    let keyfile = dir.path().join("cryptroot.key");
    let existing_key = dir.path().join("existing.key");
    std::fs::write(&existing_key, b"secret").unwrap();

    let password_ok = Arc::new(AtomicBool::new(false));
    let password_ok_for_handler = password_ok.clone();
    runner.on("cryptsetup", move |args, _| {
        let is_verify_existing = args.first().map(String::as_str) == Some("open")
            && args.iter().any(|arg| arg.ends_with("existing.key"));
        if is_verify_existing && !password_ok_for_handler.load(Ordering::SeqCst) {
            crate::backend::CommandOutput::fail(1, "wrong password")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });

    let action = |keyfile: &std::path::Path, existing_key: &std::path::Path| {
        ConfirmAction::CreateCrypttabKeyfile {
            name: "cryptroot".into(),
            device: "/dev/sda2".into(),
            keyslot_device: "/dev/sda2".into(),
            keyfile: keyfile.to_path_buf(),
            options: vec!["luks".into()],
            original: None,
            authorize: crate::app::confirm::AddKeyAuthorize::KeyFile(existing_key.to_path_buf()),
            secrets: Vec::new(),
            header: crate::actions::HeaderSource::default(),
        }
    };

    // First attempt: wrong password for an existing key slot.
    let screen = app
        .run_confirmed(action(&keyfile, &existing_key), "")
        .unwrap();
    let Screen::Message { title, text, .. } = screen else {
        panic!("expected failure message, got {screen:?}");
    };
    assert_eq!(title, "create keyfile failed");
    assert!(text.contains("wrong password"), "{text}");
    assert!(
        !keyfile.exists(),
        "failed attempt left keyfile behind: {}",
        keyfile.display()
    );

    // Second attempt: correct password, same keyfile path.
    password_ok.store(true, Ordering::SeqCst);
    let screen = app
        .run_confirmed(action(&keyfile, &existing_key), "")
        .unwrap();
    let Screen::Crypttab { doc, dirty, .. } = screen else {
        panic!("expected crypttab editor on retry, got {screen:?}");
    };
    assert!(dirty);
    let entry = doc.find("cryptroot").expect("crypttab entry");
    assert_eq!(entry.keyfile, keyfile.to_string_lossy());
    let keyfile_bytes = std::fs::read(&keyfile).unwrap();
    assert_eq!(keyfile_bytes.len(), 64);
}

fn test_device(crypttab: Option<crate::model::CrypttabEntry>) -> Device {
    use crate::model::DeviceSource;
    Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: if crypttab.is_some() {
            DeviceSource::Crypttab("data".into())
        } else {
            DeviceSource::Standalone
        },
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab,
        mapper: None,
        open: OpenState::Closed,
        header: HeaderProbe::Na,
        format: crate::model::VolumeFormat::Unknown,
        uid: None,
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

#[test]
fn quick_unlock_then_upper_u_opens_the_dialog() {
    use crate::model::CrypttabEntry;

    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksOpen") {
            crate::backend::CommandOutput::ok("")
        } else {
            crate::backend::CommandOutput::fail(1, "")
        }
    });
    let fs = FakeFs::new().with_exists("/dev/sda1");
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "data\t/dev/sda1\t/keys/data.key\tluks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);
    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/data.key".into(),
        options: vec!["luks".into()],
    };
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(Some(entry))];
    assert_eq!(
        action_items_for(&app.devices[0]),
        vec![
            ActionItem::Unlock,
            ActionItem::UnlockDialog,
            ActionItem::EditCrypttab,
            ActionItem::RestoreHeader,
            ActionItem::RepairHeader,
        ]
    );

    app.handle_key(KeyEvent::new(
        KeyCode::Char('u'),
        crossterm::event::KeyModifiers::NONE,
    ))
    .unwrap();
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    let status = app.status.as_ref().expect("status line");
    assert!(status.title.starts_with("unlocked '"), "{}", status.title);
    // The details key works right after the action, without another round
    // trip: lowercase `m` is free on the volumes screen.
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE))
        .unwrap();
    assert!(
        matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );
    assert!(runner.calls_for("cryptsetup").iter().any(|call| call
        .args
        .first()
        .map(String::as_str)
        == Some("luksOpen")));

    app.screen = Screen::Main;
    app.handle_key(KeyEvent::new(
        KeyCode::Char('U'),
        crossterm::event::KeyModifiers::SHIFT,
    ))
    .unwrap();
    assert!(matches!(app.screen, Screen::Form(_)), "{:?}", app.screen);
}

#[test]
fn ctrl_chords_do_not_trigger_plain_volume_actions() {
    use crate::model::CrypttabEntry;

    let runner = MockRunner::new();
    let fs = FakeFs::new().with_exists("/dev/sda1");
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "data\t/dev/sda1\t/keys/data.key\tluks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);
    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/data.key".into(),
        options: vec!["luks".into()],
    };
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(Some(entry))];
    let before = runner.calls_for("cryptsetup").len();

    // Ctrl+O is the Volumes alias for `a`.
    app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL))
        .unwrap();
    assert!(
        matches!(&app.screen, Screen::Form(form) if matches!(form.purpose, FormPurpose::AddFilePick)),
        "Ctrl+o: {:?}",
        app.screen
    );
    assert_eq!(runner.calls_for("cryptsetup").len(), before);

    // Other chords stay ignored, especially Ctrl+U (plain `u` unlocks).
    app.screen = Screen::Main;
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL))
        .unwrap();
    assert!(
        matches!(app.screen, Screen::Main),
        "Ctrl+u: {:?}",
        app.screen
    );
    assert_eq!(
        runner.calls_for("cryptsetup").len(),
        before,
        "ctrl chords ran volume actions"
    );
}

#[test]
fn ctrl_o_on_volumes_opens_the_add_file_picker() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL))
        .unwrap();

    let Screen::Form(form) = &app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    assert!(matches!(form.purpose, FormPurpose::AddFilePick));
}

#[test]
fn ctrl_o_while_filtering_is_typed_not_a_shortcut() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;
    app.filter_input = Some(String::new());

    app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL))
        .unwrap();

    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    assert_eq!(app.filter, "o");
    assert_eq!(app.filter_input.as_deref(), Some("o"));
}

#[test]
fn standalone_device_only_offers_the_unlock_dialog() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(None)];
    assert!(!action_items_for(&app.devices[0]).contains(&ActionItem::Unlock));
    assert!(action_items_for(&app.devices[0]).contains(&ActionItem::UnlockDialog));

    app.handle_key(KeyEvent::new(
        KeyCode::Char('u'),
        crossterm::event::KeyModifiers::NONE,
    ))
    .unwrap();
    assert!(matches!(app.screen, Screen::Form(_)), "{:?}", app.screen);
}

#[test]
fn standalone_device_inspect_plain_u_opens_the_unlock_dialog() {
    use crate::inspect_view::{RowKey, SectionId};

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let device = test_device(None);
    let actions = action_items_for(&device);
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections = crate::inspect_view::build_sections(&report, &actions);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    press(&mut app, KeyCode::Char('u'));
    assert!(matches!(app.screen, Screen::Form(_)), "{:?}", app.screen);
}

#[test]
fn luks_only_actions_are_gated_by_volume_format() {
    use crate::model::{BitlkHeader, CrypttabEntry, VolumeFormat};

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let entry = CrypttabEntry {
        name: "bd".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec!["bitlk".into()],
    };
    let mut bitlk = test_device(Some(entry));
    bitlk.header = HeaderProbe::Bitlk(BitlkHeader::default());
    bitlk.format = VolumeFormat::Bitlk;
    app.devices = vec![bitlk];
    let items = action_items_for(&app.devices[0]);
    for item in [
        ActionItem::Keys,
        ActionItem::BackupHeader,
        ActionItem::RestoreHeader,
        ActionItem::Wipe,
        ActionItem::ChangePassphrase,
    ] {
        assert!(
            !items.contains(&item),
            "{item:?} offered for BitLocker: {items:?}"
        );
    }
    assert!(items.contains(&ActionItem::UnlockDialog));
    assert!(items.contains(&ActionItem::EditCrypttab));

    // A damaged LUKS header keeps the recovery actions reachable.
    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda2".into(),
        keyfile: "-".into(),
        options: vec!["luks".into()],
    };
    app.devices = vec![test_device(Some(entry))];
    let items = action_items_for(&app.devices[0]);
    assert!(items.contains(&ActionItem::RestoreHeader), "{items:?}");
}

#[test]
fn missing_header_file_suppresses_header_mutations_but_keeps_restore() {
    use crate::model::{CrypttabEntry, Severity, Warning};

    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec!["luks".into(), "header=/mnt/usb/hdr.img".into()],
    };
    let mut device = test_device(Some(entry));
    device.header = HeaderProbe::Valid(luks_header(2, None, None));
    device.warnings.push(Warning {
        code: "missing-header-file".into(),
        severity: Severity::Error,
        message: "detached header /mnt/usb/hdr.img is missing".into(),
    });

    let items = action_items_for(&device);
    for item in [
        ActionItem::Keys,
        ActionItem::BackupHeader,
        ActionItem::ChangePassphrase,
        ActionItem::Wipe,
        ActionItem::EditLabel,
        ActionItem::RepairHeader,
    ] {
        assert!(!items.contains(&item), "{item:?} in {items:?}");
    }
    for item in [
        ActionItem::RestoreHeader,
        ActionItem::EditCrypttab,
        ActionItem::UnlockDialog,
    ] {
        assert!(items.contains(&item), "{item:?} missing from {items:?}");
    }
}

#[test]
fn header_source_for_is_default_on_device_and_fails_only_for_a_malformed_option() {
    use crate::model::CrypttabEntry;

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let entry = |name: &str, options: &[&str]| CrypttabEntry {
        name: name.into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: options.iter().map(|option| (*option).to_string()).collect(),
    };
    let mut on_device = test_device(Some(entry("on", &["luks"])));
    on_device.key = "on".into();
    let mut invalid = test_device(Some(entry("bad", &["luks", "header=relative.img"])));
    invalid.key = "bad".into();
    let mut detached = test_device(Some(entry("det", &["luks", "header=/mnt/usb/hdr.img"])));
    detached.key = "det".into();
    app.devices = vec![on_device, invalid, detached];

    assert_eq!(
        app.header_source_for("on").unwrap(),
        crate::actions::HeaderSource::default()
    );
    let err = app.header_source_for("bad").unwrap_err();
    assert!(err.to_string().contains("relative.img"), "{err}");
    assert_eq!(
        app.header_source_for("det").unwrap().detached,
        Some(PathBuf::from("/mnt/usb/hdr.img"))
    );
    assert_eq!(
        app.header_source_for("not-listed").unwrap(),
        crate::actions::HeaderSource::default()
    );
}

#[test]
fn convert_action_is_offered_only_for_a_valid_luks1_header() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    assert!(!action_items_for(&device).contains(&ActionItem::ConvertToLuks2));

    let luks1 = crate::model::LuksHeader {
        version: 1,
        uuid: "uuid-1".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    };
    device.header = HeaderProbe::Valid(luks1.clone());
    assert!(action_items_for(&device).contains(&ActionItem::ConvertToLuks2));
    assert!(ActionItem::ConvertToLuks2.is_destructive());
    assert_eq!(
        ActionItem::ConvertToLuks2.label(),
        "Upgrade header to LUKS2 (destructive)"
    );

    device.header = HeaderProbe::Valid(crate::model::LuksHeader {
        version: 2,
        ..luks1
    });
    assert!(!action_items_for(&device).contains(&ActionItem::ConvertToLuks2));
    app.devices = vec![device];
}

#[test]
fn convert_form_only_asks_to_close_an_open_volume() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let mut device = test_device(None);
    device.key = "/tmp/verify1.img".into();

    let note = |device: &Device| match app.header_convert_form(device) {
        Screen::Form(form) => form.note.unwrap_or_default(),
        other => panic!("expected convertible form, got {other:?}"),
    };

    assert!(
        !note(&device).contains("Close the volume first"),
        "a closed volume must not be told to close"
    );

    device.open = OpenState::Opened;
    assert!(
        note(&device).contains("Close the volume first"),
        "an open volume must be told to close first"
    );
}

#[test]
fn repair_action_is_offered_for_an_unreadable_luks_header() {
    let entry = crate::model::CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "-".into(),
        options: vec!["luks".into()],
    };
    let mut device = test_device(Some(entry));
    device.header = HeaderProbe::Invalid;
    assert!(device.luks_capable());
    let items = action_items_for(&device);
    assert!(items.contains(&ActionItem::RepairHeader), "{items:?}");
    assert!(ActionItem::RepairHeader.is_destructive());
    assert_eq!(
        ActionItem::RepairHeader.label(),
        "Repair header metadata (destructive)"
    );

    let mut plain = test_device(None);
    plain.header = HeaderProbe::Invalid;
    assert!(!plain.luks_capable());
    assert!(!action_items_for(&plain).contains(&ActionItem::RepairHeader));
}

#[test]
fn reencrypting_volume_offers_only_resume() {
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(crate::model::LuksHeader {
        version: 2,
        uuid: "uuid-1".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: vec!["online-reencrypt-v2".into()],
    });
    assert!(device.reencrypting());
    assert_eq!(action_items_for(&device), vec![ActionItem::ResumeReencrypt]);
    assert!(ActionItem::ResumeReencrypt.is_destructive());
}

#[test]
fn crypttab_editor_delete_key_removes_selected_entry() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let doc = CrypttabDocument::parse("root\tUUID=abc\tnone\tluks\n");
    app.screen = Screen::Crypttab {
        doc,
        selected: 0,
        dirty: false,
    };

    app.handle_key(KeyEvent::new(
        KeyCode::Delete,
        crossterm::event::KeyModifiers::NONE,
    ))
    .unwrap();

    let Screen::Crypttab { doc, dirty, .. } = &app.screen else {
        panic!("expected crypttab editor, got {:?}", app.screen);
    };
    assert!(doc.entries().is_empty());
    assert!(*dirty);
}

#[test]
fn h_opens_help() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.handle_key(KeyEvent::new(
        KeyCode::Char('h'),
        crossterm::event::KeyModifiers::NONE,
    ))
    .unwrap();
    assert!(matches!(app.screen, Screen::Help { .. }));
}

#[test]
fn key_forms_expose_explicit_source_selection() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    assert_eq!(form.value_by_label("existing source"), "key file");
    assert!(form
        .fields
        .iter()
        .any(|f| f.label == "existing key file path"));
    assert!(!form.fields.iter().any(|f| f.label == "existing passphrase"));
    assert!(!form
        .fields
        .iter()
        .any(|f| f.label == "repeat existing passphrase"));
    assert_eq!(form.value_by_label("new source"), "passphrase");
    assert!(form.fields.iter().any(|f| f.label == "new passphrase"));
    assert!(form
        .fields
        .iter()
        .any(|f| f.label == "repeat new passphrase"));
    assert!(!form.fields.iter().any(|f| f.label == "new key file path"));

    let header = crate::model::LuksHeader {
        version: 2,
        uuid: "uuid".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: vec![
            crate::model::KeySlot {
                id: 0,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
            crate::model::KeySlot {
                id: 2,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
        ],
        tokens: vec![],
        requirements: vec![],
    };
    let removal = crate::actions::removal_from_slot(&header, 2);
    let Screen::Form(form) = app.remove_key_form("/dev/sda1".into(), 2, &removal, &header) else {
        panic!("expected form");
    };
    assert_eq!(form.value_by_label("source"), "passphrase");
    assert!(form.fields.iter().any(|f| f.label == "passphrase"));
    assert!(!form.fields.iter().any(|f| f.label == "key file path"));
    assert!(!form.fields.iter().any(|f| f.label == "repeat passphrase"));

    let Screen::Form(form) = app.change_key_form("/dev/sda1".into(), Some(2)) else {
        panic!("expected form");
    };
    assert_eq!(form.value_by_label("current source"), "passphrase");
    assert!(form.fields.iter().any(|f| f.label == "current passphrase"));
    assert!(!form
        .fields
        .iter()
        .any(|f| f.label == "repeat current passphrase"));
    assert_eq!(form.value_by_label("new source"), "passphrase");
    assert!(form.fields.iter().any(|f| f.label == "new passphrase"));
    assert!(form
        .fields
        .iter()
        .any(|f| f.label == "repeat new passphrase"));
    assert_eq!(form.value_by_label("slot (empty = auto)"), "2");

    // Token-bound remove form shows kept shared tokens in the note.
    let header = crate::model::LuksHeader {
        version: 2,
        uuid: "uuid".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: vec![
            crate::model::KeySlot {
                id: 0,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
            crate::model::KeySlot {
                id: 1,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
            crate::model::KeySlot {
                id: 2,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
        ],
        tokens: vec![
            crate::model::LuksToken {
                id: 0,
                kind: "systemd-tpm2".into(),
                keyslots: vec![1],
                metadata: Default::default(),
            },
            crate::model::LuksToken {
                id: 2,
                kind: "systemd-fido2".into(),
                keyslots: vec![1, 2],
                metadata: Default::default(),
            },
        ],
        requirements: vec![],
    };
    let removal = crate::actions::removal_from_slot(&header, 1);
    let Screen::Form(form) = app.remove_key_form("/dev/sda1".into(), 1, &removal, &header) else {
        panic!("expected form");
    };
    let note = form.note.as_deref().unwrap_or("");
    assert!(note.contains("removes token 0"), "note: {note}");
    assert!(note.contains("token 2"), "note: {note}");
    assert!(note.contains("stay"), "note: {note}");

    let Screen::Form(form) = app.change_passphrase_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    assert!(form.fields.iter().any(|f| f.label == "old password"));
    assert!(form.fields.iter().any(|f| f.label == "new password"));
    assert!(form.fields.iter().any(|f| f.label == "repeat new password"));
    assert!(!form.fields.iter().any(|f| f.label == "current source"));
    assert!(!form.fields.iter().any(|f| f.label == "slot (empty = auto)"));
}

#[test]
fn key_form_rejects_mixed_or_missing_source_input() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "remove",
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 1,
            token_ids: vec![],
            kept_token_ids: vec![],
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let next = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = next else {
        panic!("expected form")
    };
    assert_eq!(form.error.as_deref(), Some("passphrase is required"));

    let form = Form::new(
        "remove",
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 1,
            token_ids: vec![],
            kept_token_ids: vec![],
        },
        vec![
            FormField::choice("source", vec!["passphrase".into(), "key file".into()], 0),
            FormField::secret("passphrase"),
            FormField::text("key file path", "/tmp/key"),
        ],
    );
    let next = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = next else {
        panic!("expected form")
    };
    assert_eq!(
        form.error.as_deref(),
        Some("provide either a passphrase or a key file, not both")
    );

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing source")
    {
        field.value = "passphrase".into();
    }
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(form.fields.iter().any(|f| f.label == "existing passphrase"));
    let next = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = next else {
        panic!("expected form")
    };
    assert_eq!(
        form.error.as_deref(),
        Some("existing passphrase is required")
    );
}

#[test]
fn new_passphrase_must_match_and_be_non_empty() {
    assert!(validate_new_passphrase("secret", "secret").is_ok());
    assert_eq!(
        validate_new_passphrase("", ""),
        Err("new passphrase must not be empty")
    );
    assert_eq!(
        validate_new_passphrase("secret", "other"),
        Err("new passphrase and repeat do not match")
    );
}

fn labels(form: &Form) -> Vec<&str> {
    form.fields.iter().map(|f| f.label.as_str()).collect()
}

#[test]
fn sync_key_form_sets_fields_per_purpose_and_source() {
    let mut remove = Form::new(
        "remove",
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 2,
            token_ids: vec![],
            kept_token_ids: vec![],
        },
        Vec::new(),
    );
    sync_key_form(&mut remove, std::path::Path::new(VOLUME_KEYS_DIR));
    assert_eq!(labels(&remove), vec!["source", "passphrase"]);
    assert!(!remove.fields.iter().any(|f| f.label.contains("repeat")));

    let mut add = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut add, std::path::Path::new(VOLUME_KEYS_DIR));
    assert_eq!(
        labels(&add),
        vec![
            "existing source",
            "existing key file path",
            "new source",
            "new passphrase",
            "repeat new passphrase",
            "advanced options",
        ]
    );

    // Toggle add-key existing to passphrase and new to key file.
    add.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    add.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    sync_key_form(&mut add, std::path::Path::new(VOLUME_KEYS_DIR));
    assert_eq!(
        labels(&add),
        vec![
            "existing source",
            "existing passphrase",
            "new source",
            "new key file path",
            "advanced options",
        ]
    );
    assert!(!add
        .fields
        .iter()
        .any(|f| f.label == "repeat new passphrase"));
    assert!(!add
        .fields
        .iter()
        .any(|f| f.label == "existing key file path"));
}

#[test]
fn sync_key_form_preserves_values_and_clamps_focus() {
    let mut form = Form::new(
        "change",
        FormPurpose::ChangePassphrase {
            device: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    // Fill values.
    form.fields
        .iter_mut()
        .find(|f| f.label == "old password")
        .unwrap()
        .value = "old-secret".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new password")
        .unwrap()
        .value = "new-secret".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "repeat new password")
        .unwrap()
        .value = "new-secret".into();

    form.focus = form
        .fields
        .iter()
        .position(|f| f.label == "repeat new password")
        .unwrap();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));

    assert_eq!(form.value_by_label("old password"), "old-secret");
    assert_eq!(form.value_by_label("new password"), "new-secret");
    assert_eq!(form.value_by_label("repeat new password"), "new-secret");
    assert_eq!(form.fields[form.focus].label, "repeat new password");

    // Force an out-of-range focus and ensure clamping.
    form.focus = 99;
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(form.focus < form.fields.len());
    assert_eq!(form.cursor, form.fields[form.focus].value.chars().count());
}

#[test]
fn sync_change_key_form_keeps_source_selection_and_slot() {
    let mut form = Form::new(
        "change",
        FormPurpose::ChangeKey {
            device: "/dev/sda1".into(),
        },
        vec![FormField::text("slot (empty = auto)", "3")],
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));

    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "key file".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));

    assert_eq!(form.value_by_label("slot (empty = auto)"), "3");
    assert!(form
        .fields
        .iter()
        .any(|f| f.label == "current key file path"));
    assert!(!form.fields.iter().any(|f| f.label == "current passphrase"));
    assert!(form.fields.iter().any(|f| f.label == "new key file path"));
    assert!(!form
        .fields
        .iter()
        .any(|f| f.label == "repeat new passphrase"));
}

#[test]
fn add_key_slot_lives_in_the_advanced_group_and_survives_toggles() {
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(!form.fields.iter().any(|f| f.label == "slot (empty = next)"));
    assert!(!form.fields.iter().any(|f| f.label == ADVANCED_PBKDF_LABEL));

    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_OPTIONS_LABEL)
        .unwrap()
        .value = ADVANCED_OPTIONS_YES.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let labels: Vec<&str> = form.fields.iter().map(|f| f.label.as_str()).collect();
    let slot = labels
        .iter()
        .position(|label| *label == "slot (empty = next)")
        .unwrap();
    let pbkdf = labels
        .iter()
        .position(|label| *label == ADVANCED_PBKDF_LABEL)
        .unwrap();
    assert!(
        slot < pbkdf,
        "slot must come first in the group: {labels:?}"
    );
    assert_eq!(form.fields[slot].group, Some("advanced"));
    assert_eq!(form.fields[pbkdf].group, Some("advanced"));

    // Changing the PBKDF choice rebuilds the form but keeps the typed slot.
    form.fields[slot].value = "4".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_PBKDF_LABEL)
        .unwrap()
        .value = PBKDF_ARGON2ID.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert_eq!(form.value_by_label("slot (empty = next)"), "4");

    // Collapsing advanced drops the hidden values.
    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_OPTIONS_LABEL)
        .unwrap()
        .value = CREATE_KEYFILE_NO.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(!form.fields.iter().any(|f| f.label == "slot (empty = next)"));
}

#[test]
fn convert_key_status_line_tracks_benchmark_and_advanced_choices() {
    let mut form = Form::new(
        "re-derive",
        FormPurpose::ConvertKeyPbkdf {
            device: "/dev/sda1".into(),
            slot: 0,
            current: Some(crate::model::KeySlot {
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
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let (current, target) = convert_key_status_lines(&form).unwrap();
    assert_eq!(current, "current: pbkdf2, t=100000");
    assert!(target.contains("argon2id tuned for"), "{target}");

    // Benchmark off + explicit pbkdf2 shows the parsed choice.
    form.fields
        .iter_mut()
        .find(|f| f.label == "benchmark")
        .unwrap()
        .value = "no".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_OPTIONS_LABEL)
        .unwrap()
        .value = ADVANCED_OPTIONS_YES.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_PBKDF_LABEL)
        .unwrap()
        .value = PBKDF_PBKDF2.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let (_, target) = convert_key_status_lines(&form).unwrap();
    assert_eq!(target, "target : pbkdf2 (default iterations)");

    // Invalid advanced values produce the fix-it state instead of a panic.
    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_PBKDF_LABEL)
        .unwrap()
        .value = PBKDF_ARGON2ID.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == ADVANCED_TIME_LABEL)
        .unwrap()
        .value = "0".into();
    let (_, target) = convert_key_status_lines(&form).unwrap();
    assert_eq!(target, "target : fix the advanced PBKDF values");
}

#[test]
fn convert_key_form_only_warns_about_grub_when_the_slot_is_not_argon2id() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let slot = |pbkdf: &str| crate::model::KeySlot {
        id: 0,
        kind: "luks2".into(),
        enabled: true,
        pbkdf: Some(pbkdf.into()),
        iterations: Some(100_000),
        memory_kib: None,
        threads: None,
    };

    let Screen::Form(form) = app.convert_key_form("/dev/sda1".into(), 0, Some(slot("pbkdf2")))
    else {
        panic!("expected convert form");
    };
    assert!(
        form.note.as_deref().unwrap_or_default().contains("GRUB"),
        "{:?}",
        form.note
    );

    let Screen::Form(form) = app.convert_key_form("/dev/sda1".into(), 0, Some(slot("argon2id")))
    else {
        panic!("expected convert form");
    };
    assert!(
        !form.note.as_deref().unwrap_or_default().contains("GRUB"),
        "{:?}",
        form.note
    );
}

fn luks_with_slots(memory_kib: &[Option<u64>]) -> LuksHeader {
    let mut header = luks_header(2, None, None);
    header.keyslots = memory_kib
        .iter()
        .enumerate()
        .map(|(id, memory)| crate::model::KeySlot {
            id: id as u32,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: Some(4),
            memory_kib: *memory,
            threads: Some(4),
        })
        .collect();
    header
}

fn device_with_slots(memory_kib: &[Option<u64>]) -> Device {
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(luks_with_slots(memory_kib));
    device.format = crate::model::VolumeFormat::Luks2;
    device
}

#[test]
fn change_passphrase_form_shows_cost_note_for_multiple_slots() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.settings.target_unlock_secs = 6.0;
    app.devices = vec![device_with_slots(&[Some(64 * 1024), Some(128 * 1024)])];

    let Screen::Form(form) = app.change_passphrase_form("data".into()) else {
        panic!("expected change form");
    };
    let note = form.note.unwrap_or_default();
    assert!(
        note.contains(
            "Tests 2 key slots - each runs the full key derivation (tuned for a ~6s unlock per slot, ~12s total). This can take a while."
        ),
        "{note}"
    );
    assert!(!note.contains("Largest slot:"), "{note}");
    assert!(
        note.contains("Finds every key slot unlocked by the old password"),
        "{note}"
    );
}

#[test]
fn change_passphrase_form_shows_argon2_memory_cost_note() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(1_048_576)])];

    let Screen::Form(form) = app.change_passphrase_form("data".into()) else {
        panic!("expected change form");
    };
    let note = form.note.unwrap_or_default();
    assert!(
        note.contains(
            "Tests 1 key slot - it runs the full key derivation (tuned for a ~2s unlock)."
        ),
        "{note}"
    );
    assert!(
        note.contains("Largest slot: Argon2 with 1024 MiB - one test can take seconds."),
        "{note}"
    );
}

#[test]
fn change_passphrase_form_hides_cost_note_for_single_ordinary_slot() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(64 * 1024)])];

    let Screen::Form(form) = app.change_passphrase_form("data".into()) else {
        panic!("expected change form");
    };
    let note = form.note.unwrap_or_default();
    assert_eq!(
        note,
        "Finds every key slot unlocked by the old password and updates them. Other slots are unchanged. Hardware tokens are not supported here; use the token's own dialog."
    );
    assert!(!note.contains("Tests"), "{note}");
}

#[test]
fn change_passphrase_confirm_reports_detected_matches_and_names_slots_in_progress() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(64 * 1024), Some(64 * 1024)])];

    let progress = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress_for_hook = progress.clone();
    app.progress = Some(Box::new(move |label: &str, _tick: usize| {
        if !label.is_empty() {
            progress_for_hook.lock().unwrap().push(label.to_string());
        }
    }));

    let Screen::Form(mut form) = app.change_passphrase_form("data".into()) else {
        panic!("expected change form");
    };
    fill_field(&mut form, "old password", "old");
    fill_field(&mut form, "new password", "new");
    fill_field(&mut form, "repeat new password", "new");
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected confirm, got {screen:?}");
    };
    assert!(
        text.contains("Tested 2 key slot(s); 2 matched. Will change 2 sequentially."),
        "{text}"
    );
    assert!(!text.contains("Will test"), "{text}");
    assert!(text.contains("Changes key slot(s) 0, 1"), "{text}");
    assert!(
        text.contains("The old password stops working for those slots"),
        "{text}"
    );
    assert!(text.contains("Every enabled slot is affected"), "{text}");

    let labels = progress.lock().unwrap().clone();
    for expected in [
        "Checking key slot 0 (1/2)...",
        "Checking key slot 1 (2/2)...",
    ] {
        assert!(
            labels.iter().any(|label| label == expected),
            "{expected} missing from {labels:?}"
        );
    }

    app.run_confirmed(action, "").unwrap();
    let labels = progress.lock().unwrap().clone();
    for expected in [
        "Changing passphrase for slot 0...",
        "Changing passphrase for slot 1...",
    ] {
        assert!(
            labels.iter().any(|label| label == expected),
            "{expected} missing from {labels:?}"
        );
    }
}

fn slot_of(args: &[String]) -> Option<u32> {
    args.windows(2)
        .find(|pair| pair[0] == "--key-slot")
        .and_then(|pair| pair[1].parse().ok())
}

fn submit_change_passphrase(app: &mut App<'_>, old: &str, new: &str, repeat: &str) -> Screen {
    let Screen::Form(mut form) = app.change_passphrase_form("data".into()) else {
        panic!("expected change form");
    };
    fill_field(&mut form, "old password", old);
    fill_field(&mut form, "new password", new);
    fill_field(&mut form, "repeat new password", repeat);
    app.submit_form(form).unwrap().unwrap()
}

#[test]
fn change_passphrase_with_no_matching_slot_reports_an_error() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        crate::backend::CommandOutput::fail(2, "No key available with this passphrase.")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(1024), Some(1024)])];

    let Screen::Form(err) = submit_change_passphrase(&mut app, "wrong", "new", "new") else {
        panic!("expected form error");
    };
    assert_eq!(
        err.error.as_deref(),
        Some("Current password does not unlock any key slot on this device.")
    );
    assert!(runner
        .calls_for("cryptsetup")
        .iter()
        .all(|call| call.args.iter().any(|arg| arg == "--test-passphrase")));
}

#[test]
fn change_passphrase_reports_a_verification_command_error() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        crate::backend::CommandOutput::fail(1, "Device /dev/sda1 is not a valid LUKS device.")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(1024), Some(1024)])];

    let Screen::Form(err) = submit_change_passphrase(&mut app, "old", "new", "new") else {
        panic!("expected form error");
    };
    assert_eq!(
        err.error.as_deref(),
        Some("Key slot verification failed: Device /dev/sda1 is not a valid LUKS device.")
    );
}

#[test]
fn change_passphrase_updates_the_only_matching_slot() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|arg| arg == "--test-passphrase") && slot_of(args) == Some(1) {
            crate::backend::CommandOutput::fail(2, "No key available with this passphrase.")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(1024), Some(1024)])];

    let Screen::Confirm { action, .. } = submit_change_passphrase(&mut app, "old", "new", "new")
    else {
        panic!("expected confirm");
    };
    let ConfirmAction::ChangePassphrase { slots, .. } = &action else {
        panic!("expected ChangePassphrase, got {action:?}");
    };
    assert_eq!(slots, &vec![0]);
    let screen = app.run_confirmed(action, "").unwrap();

    let changes: Vec<_> = runner
        .calls_for("cryptsetup")
        .into_iter()
        .filter(|call| call.args.first().map(String::as_str) == Some("luksChangeKey"))
        .collect();
    assert_eq!(changes.len(), 1);
    assert_eq!(slot_of(&changes[0].args), Some(0));
    let Screen::Message { title, text } = &screen else {
        panic!("expected result message, got {screen:?}");
    };
    assert_eq!(title, "passphrase changed");
    assert_eq!(text, "Updated key slot 0.");
}

#[test]
fn change_passphrase_updates_every_matching_slot_in_order() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(1024), Some(1024)])];

    let Screen::Confirm { action, .. } = submit_change_passphrase(&mut app, "old", "new", "new")
    else {
        panic!("expected confirm");
    };
    let ConfirmAction::ChangePassphrase { slots, .. } = &action else {
        panic!("expected ChangePassphrase, got {action:?}");
    };
    assert_eq!(slots, &vec![0, 1]);
    let screen = app.run_confirmed(action, "").unwrap();

    let changed: Vec<u32> = runner
        .calls_for("cryptsetup")
        .iter()
        .filter(|call| call.args.first().map(String::as_str) == Some("luksChangeKey"))
        .filter_map(|call| slot_of(&call.args))
        .collect();
    assert_eq!(changed, vec![0, 1]);
    let Screen::Message { text, .. } = &screen else {
        panic!("expected result message, got {screen:?}");
    };
    assert!(text.contains("Updated key slot(s) 0, 1."), "{text}");
    assert!(text.contains("consider removing duplicates"), "{text}");
}

#[test]
fn change_passphrase_partial_failure_names_the_changed_slots() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksChangeKey") && slot_of(args) == Some(1) {
            crate::backend::CommandOutput::fail(1, "change failed")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![device_with_slots(&[Some(1024), Some(1024)])];

    let Screen::Confirm { action, .. } = submit_change_passphrase(&mut app, "old", "new", "new")
    else {
        panic!("expected confirm");
    };
    let screen = app.run_confirmed(action, "").unwrap();

    let Screen::Message { title, text } = &screen else {
        panic!("expected result message, got {screen:?}");
    };
    assert_eq!(title, "change passphrase failed");
    assert!(
        text.contains("Updated before failure: slot(s) 0."),
        "{text}"
    );
    assert!(text.contains("--key-slot 1"), "{text}");
    assert!(text.contains("change failed"), "{text}");
}

#[test]
fn change_passphrase_rejects_mismatched_repeat() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Form(err) = submit_change_passphrase(&mut app, "old", "new", "other") else {
        panic!("expected form error");
    };
    assert_eq!(err.error.as_deref(), Some("New passwords do not match."));
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn submit_validation_rejects_missing_mixed_and_mismatch() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    // Add-key: missing new key file when source is key file.
    let mut add = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut add, std::path::Path::new(VOLUME_KEYS_DIR));
    add.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    add.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    sync_key_form(&mut add, std::path::Path::new(VOLUME_KEYS_DIR));
    add.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    let Screen::Form(err) = app.submit_form(add).unwrap().unwrap() else {
        panic!("expected form");
    };
    assert_eq!(err.error.as_deref(), Some("new key file path is required"));

    // Add-key: new passphrase mismatch.
    let mut add = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut add, std::path::Path::new(VOLUME_KEYS_DIR));
    add.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut add, std::path::Path::new(VOLUME_KEYS_DIR));
    add.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    add.fields
        .iter_mut()
        .find(|f| f.label == "new passphrase")
        .unwrap()
        .value = "a".into();
    add.fields
        .iter_mut()
        .find(|f| f.label == "repeat new passphrase")
        .unwrap()
        .value = "b".into();
    let Screen::Form(err) = app.submit_form(add).unwrap().unwrap() else {
        panic!("expected form");
    };
    assert_eq!(
        err.error.as_deref(),
        Some("new passphrase and repeat do not match")
    );

    // Change-passphrase: missing old password.
    let mut change = Form::new(
        "change",
        FormPurpose::ChangePassphrase {
            device: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    sync_key_form(&mut change, std::path::Path::new(VOLUME_KEYS_DIR));
    let Screen::Form(err) = app.submit_form(change).unwrap().unwrap() else {
        panic!("expected form");
    };
    assert_eq!(err.error.as_deref(), Some("Old password is required."));

    // Change-passphrase: missing new passphrase.
    let mut change = Form::new(
        "change",
        FormPurpose::ChangePassphrase {
            device: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    sync_key_form(&mut change, std::path::Path::new(VOLUME_KEYS_DIR));
    change
        .fields
        .iter_mut()
        .find(|f| f.label == "old password")
        .unwrap()
        .value = "old".into();
    let Screen::Form(err) = app.submit_form(change).unwrap().unwrap() else {
        panic!("expected form");
    };
    assert_eq!(err.error.as_deref(), Some("New password is required."));

    // Edit keyslot: mixed current-source input is rejected.
    let mut edit = Form::new(
        "change",
        FormPurpose::ChangeKey {
            device: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    sync_key_form(&mut edit, std::path::Path::new(VOLUME_KEYS_DIR));
    edit.fields
        .iter_mut()
        .find(|f| f.label == "current passphrase")
        .unwrap()
        .value = "secret".into();
    edit.fields
        .push(FormField::text("current key file path", "/tmp/k"));
    let Screen::Form(err) = app.submit_form(edit).unwrap().unwrap() else {
        panic!("expected form");
    };
    assert_eq!(
        err.error.as_deref(),
        Some("provide either a passphrase or a key file, not both")
    );
}

#[test]
fn unlock_submission_runs_immediately_after_key_or_passphrase() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "data /dev/sda1 - luks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(&crypttab_path);
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(None)];

    let Screen::Form(mut form) = app.unlock_form("data".into()) else {
        panic!("expected unlock form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "passphrase")
        .unwrap()
        .value = "secret".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    let status = app.status.as_ref().expect("status line");
    assert_eq!(status.title, "unlocked volume");
    let text = status.details.as_deref().expect("details");
    assert!(text.contains("cryptsetup"), "{text}");
    assert!(!text.contains("Press Enter to unlock"), "{text}");
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksOpen")),
        "unlock did not run"
    );
}

#[test]
fn keyfile_unlock_submission_runs_immediately_without_another_confirmation() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "data /dev/sda1 - luks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(&crypttab_path);
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(None)];

    let Screen::Form(mut form) = app.unlock_form("data".into()) else {
        panic!("expected unlock form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "source")
        .unwrap()
        .value = SOURCE_KEY_FILE.into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "key file path")
        .unwrap()
        .value = "/tmp/unlock.key".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    assert!(app.status.is_some(), "unlock result was not reported");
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
}

#[test]
fn settings_crypttab_path_change_is_used_by_subsequent_reads() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    std::fs::write(&first, "first\t/dev/sda1\t-\tluks\n").unwrap();
    std::fs::write(&second, "second\t/dev/sdb1\t-\tluks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(first.clone());
    let mut app = App::new(&ctx);

    assert_eq!(app.ctx.crypttab_path, first);
    assert!(crate::crypttab::find_by_name(&app.ctx.entries().unwrap(), "first").is_some());

    let form = Form::new(
        "crypttab path",
        FormPurpose::SettingsCrypttab,
        vec![FormField::text("path", second.to_string_lossy())],
    );
    let screen = app.submit_form(form).unwrap();
    assert!(matches!(screen, Some(Screen::Back)));

    assert_eq!(app.ctx.crypttab_path, second);
    let entries = app.ctx.entries().unwrap();
    assert!(crate::crypttab::find_by_name(&entries, "second").is_some());
    assert!(crate::crypttab::find_by_name(&entries, "first").is_none());
}

#[test]
fn settings_toggles_update_context_workers() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    assert_eq!(app.ctx.workers, 4);
    let color = app.settings.color;

    app.screen = Screen::Settings {
        selected: 1,
        picker: None,
    };
    press(&mut app, KeyCode::Right);
    assert_eq!(app.ctx.workers, 8);

    app.screen = Screen::Settings {
        selected: 2,
        picker: None,
    };
    press(&mut app, KeyCode::Right);
    assert_eq!(app.settings.color, !color);

    // The old jump-and-mutate letters are gone from the settings screen.
    let color = app.settings.color;
    let workers = app.ctx.workers;
    app.screen = Screen::Settings {
        selected: 0,
        picker: None,
    };
    for code in [
        KeyCode::Char('w'),
        KeyCode::Char('c'),
        KeyCode::Char('d'),
        KeyCode::Char('p'),
    ] {
        press(&mut app, code);
        assert!(
            matches!(app.screen, Screen::Settings { selected: 0, .. }),
            "{code:?} moved the settings selection: {:?}",
            app.screen
        );
    }
    assert_eq!(app.settings.color, color);
    assert_eq!(app.ctx.workers, workers);
}

#[test]
fn settings_key_dir_warns_for_typed_values_and_after_edits() {
    let runner = MockRunner::new();
    let unsafe_dir = crate::backend::PathMetadata {
        is_symlink: false,
        is_dir: true,
        mode: 0o755,
        uid: unsafe { libc::geteuid() },
        has_posix_acl: false,
    };
    let first = PathBuf::from("/outside/first");
    let second = PathBuf::from("/outside/second");
    let mut fs = FakeFs::new()
        .with_metadata("/outside/first", unsafe_dir)
        .with_metadata("/outside/second", unsafe_dir);
    fs.dirs.insert("/outside/first".into(), Vec::new());
    fs.dirs.insert("/outside/second".into(), Vec::new());
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let default = app.settings.keyfile_dir.clone();

    let form = Form::new(
        "key directory",
        FormPurpose::SettingsKeyDir,
        vec![FormField::text("path", first.to_string_lossy())],
    );
    let Screen::Form(mut form) = app.submit_form(form).unwrap().unwrap() else {
        panic!("expected warning form");
    };
    assert!(form.warning_confirmed);
    assert!(form.error.as_deref().unwrap().contains("warning:"));
    assert_eq!(app.settings.keyfile_dir, default);

    // Editing the value drops the confirmation...
    form.focus = 0;
    form.cursor = form.fields[0].value.chars().count();
    let len = form.fields[0].value.chars().count();
    for _ in 0..len {
        app.handle_form_key(
            &mut form,
            KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
        )
        .unwrap();
    }
    for c in second.to_string_lossy().chars() {
        app.handle_form_key(
            &mut form,
            KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE),
        )
        .unwrap();
    }
    assert!(!form.warning_confirmed);

    // ...so the new unsafe value warns again before it is accepted.
    let Screen::Form(form) = app.submit_form(form).unwrap().unwrap() else {
        panic!("expected a warning for the edited path");
    };
    assert!(form.warning_confirmed);
    let screen = app.submit_form(form).unwrap().unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    assert_eq!(app.settings.keyfile_dir, second);
}

#[test]
fn settings_key_dir_rejects_a_non_directory() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_regular("/srv/not-a-dir");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let default = app.settings.keyfile_dir.clone();

    let form = Form::new(
        "key directory",
        FormPurpose::SettingsKeyDir,
        vec![FormField::text("path", "/srv/not-a-dir")],
    );
    let Screen::Form(form) = app.submit_form(form).unwrap().unwrap() else {
        panic!("expected form error");
    };
    assert!(form
        .error
        .as_deref()
        .unwrap()
        .contains("exists but is not a directory"));
    assert_eq!(app.settings.keyfile_dir, default);
}

#[test]
fn settings_picker_selection_warns_for_an_unsafe_directory() {
    let runner = MockRunner::new();
    let key_dir = PathBuf::from("/outside/keys");
    let mut fs = FakeFs::new().with_metadata(
        "/outside/keys",
        crate::backend::PathMetadata {
            is_symlink: false,
            is_dir: true,
            mode: 0o755,
            uid: unsafe { libc::geteuid() },
            has_posix_acl: false,
        },
    );
    fs.dirs.insert("/outside/keys".into(), Vec::new());
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    app.screen = Screen::Settings {
        selected: 3,
        picker: Some(crate::picker::Picker::open(
            &key_dir.to_string_lossy(),
            crate::picker::Browse::SelectDir,
            None,
            &fs,
        )),
    };
    press(&mut app, KeyCode::Char('x'));
    let Screen::Form(form) = &app.screen else {
        panic!("expected warning form: {:?}", app.screen);
    };
    assert!(form.warning_confirmed);
    assert!(form.error.as_deref().unwrap().contains("warning:"));
    assert_ne!(app.settings.keyfile_dir, key_dir);

    press(&mut app, KeyCode::Enter);
    assert_eq!(app.settings.keyfile_dir, key_dir);
}

#[test]
fn settings_right_on_backup_dir_row_opens_the_form() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let configured = app.settings.backup_dir.clone();
    app.screen = Screen::Settings {
        selected: 4,
        picker: None,
    };

    press(&mut app, KeyCode::Right);

    let Screen::Form(form) = &app.screen else {
        panic!("expected backup-directory form, got {:?}", app.screen);
    };
    assert!(matches!(form.purpose, FormPurpose::SettingsBackupDir));
    assert_eq!(form.value(0), configured.to_string_lossy().as_ref());
}

#[test]
fn settings_backup_dir_submit_updates_settings_and_context() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.inspect_cache.insert(
        "data".into(),
        crate::app::InspectCacheEntry {
            report: lazy_report("data"),
            generation: 1,
        },
    );
    let target = dir.path().join("backups");

    let form = Form::new(
        "backup directory",
        FormPurpose::SettingsBackupDir,
        vec![FormField::text("path", target.to_string_lossy())],
    );
    let screen = match app.submit_form(form).unwrap() {
        Some(Screen::Form(form)) => app.submit_form(form).unwrap(),
        other => other,
    };
    assert!(matches!(screen, Some(Screen::Back)), "{screen:?}");
    assert_eq!(app.settings.backup_dir, target);
    assert_eq!(app.ctx.backup_dir, target);
    assert!(
        app.inspect_cache.is_empty(),
        "inspect data still uses the old backup directory"
    );
}

#[test]
fn settings_backup_dir_warns_before_accepting_an_unsafe_directory() {
    let runner = MockRunner::new();
    let unsafe_dir = crate::backend::PathMetadata {
        is_symlink: false,
        is_dir: true,
        mode: 0o755,
        uid: unsafe { libc::geteuid() },
        has_posix_acl: false,
    };
    let mut fs = FakeFs::new().with_metadata("/outside/backups", unsafe_dir);
    fs.dirs.insert("/outside/backups".into(), Vec::new());
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let default = app.settings.backup_dir.clone();

    let form = Form::new(
        "backup directory",
        FormPurpose::SettingsBackupDir,
        vec![FormField::text("path", "/outside/backups")],
    );
    let Screen::Form(form) = app.submit_form(form).unwrap().unwrap() else {
        panic!("expected warning form");
    };
    assert!(form.warning_confirmed);
    assert!(form.error.as_deref().unwrap().contains("warning:"));
    assert_eq!(app.settings.backup_dir, default);
    assert_eq!(app.ctx.backup_dir, default);

    let screen = app.submit_form(form).unwrap().unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    assert_eq!(app.settings.backup_dir, PathBuf::from("/outside/backups"));
    assert_eq!(app.ctx.backup_dir, PathBuf::from("/outside/backups"));
}

#[test]
fn settings_backup_dir_rejects_a_non_directory() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_regular("/srv/not-a-dir");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let default = app.settings.backup_dir.clone();

    let form = Form::new(
        "backup directory",
        FormPurpose::SettingsBackupDir,
        vec![FormField::text("path", "/srv/not-a-dir")],
    );
    let Screen::Form(form) = app.submit_form(form).unwrap().unwrap() else {
        panic!("expected form error");
    };
    assert!(form
        .error
        .as_deref()
        .unwrap()
        .contains("exists but is not a directory"));
    assert_eq!(app.settings.backup_dir, default);
    assert_eq!(app.ctx.backup_dir, default);
}

#[test]
fn settings_picker_backup_dir_selection_assigns_settings_and_context() {
    let runner = MockRunner::new();
    let fs = crate::testkit::RealFs;
    let dir = tempfile::tempdir().unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.inspect_cache.insert(
        "data".into(),
        crate::app::InspectCacheEntry {
            report: lazy_report("data"),
            generation: 1,
        },
    );

    app.screen = Screen::Settings {
        selected: 4,
        picker: Some(crate::picker::Picker::open(
            &dir.path().to_string_lossy(),
            crate::picker::Browse::SelectDir,
            None,
            &fs,
        )),
    };
    press(&mut app, KeyCode::Char('x'));
    if matches!(app.screen, Screen::Form(_)) {
        press(&mut app, KeyCode::Enter);
    }

    assert_eq!(app.settings.backup_dir, dir.path().to_path_buf());
    assert_eq!(app.ctx.backup_dir, dir.path().to_path_buf());
    assert!(
        app.inspect_cache.is_empty(),
        "inspect data still uses the old backup directory"
    );
}

#[test]
fn settings_picker_crypttab_selection_clears_parked_tab_and_refreshes() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    runner.on_ok("lsblk", "");
    let fs = crate::testkit::RealFs;
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    std::fs::write(&first, "first\t/dev/sda1\t-\tluks\n").unwrap();
    std::fs::write(&second, "second\t/dev/sdb1\t-\tluks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(first);
    let mut app = App::new(&ctx);
    app.crypttab_tab = Some(CrypttabTabState {
        doc: CrypttabDocument::parse("first\t/dev/sda1\t-\tluks\n"),
        selected: 0,
        dirty: true,
    });
    app.screen = Screen::Settings {
        selected: 5,
        picker: Some(crate::picker::Picker::open(
            &second.to_string_lossy(),
            crate::picker::Browse::OpenFile,
            None,
            &fs,
        )),
    };

    press(&mut app, KeyCode::Enter);

    assert_eq!(app.ctx.crypttab_path, second);
    assert!(
        app.crypttab_tab.is_none(),
        "parked tab from the previous path survived"
    );
    assert!(
        app.devices.iter().any(|device| device.name == "second"),
        "volume table was not refreshed from the new path: {:?}",
        app.devices.iter().map(|d| &d.name).collect::<Vec<_>>()
    );
    assert!(
        !app.devices.iter().any(|device| device.name == "first"),
        "volume table still shows entries from the old path"
    );
}

#[test]
fn key_dir_check_warns_about_symlinks() {
    let mut fs = FakeFs::new().with_metadata(
        "/srv/link",
        crate::backend::PathMetadata {
            is_symlink: true,
            is_dir: false,
            mode: 0o755,
            uid: unsafe { libc::geteuid() },
            has_posix_acl: false,
        },
    );
    // is_dir follows the link, as on a real filesystem.
    fs.dirs.insert("/srv/link".into(), Vec::new());

    let warnings =
        crate::app::settings::private_dir_check(std::path::Path::new("/srv/link"), &fs).unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("symbolic link")),
        "{warnings:?}"
    );
}

#[test]
fn key_dir_check_warns_about_symlinks_on_real_fs() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let warnings = crate::app::settings::private_dir_check(&link, &crate::testkit::RealFs).unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("symbolic link")),
        "{warnings:?}"
    );
}

#[test]
fn key_dir_check_warns_about_owner_permissions_and_acls_on_fake_fs() {
    let euid = unsafe { libc::geteuid() };
    let mut fs = FakeFs::new().with_metadata(
        "/srv/keys",
        crate::backend::PathMetadata {
            is_symlink: false,
            is_dir: true,
            mode: 0o755,
            uid: euid + 1,
            has_posix_acl: true,
        },
    );
    fs.dirs.insert("/srv/keys".into(), Vec::new());

    let warnings =
        crate::app::settings::private_dir_check(std::path::Path::new("/srv/keys"), &fs).unwrap();
    for needle in ["owned by uid", "permissions are 0755", "POSIX ACLs"] {
        assert!(
            warnings.iter().any(|warning| warning.contains(needle)),
            "{needle} missing: {warnings:?}"
        );
    }

    // A private directory owned by the current user draws no privacy warnings.
    let mut fs = FakeFs::new().with_metadata(
        "/srv/private",
        crate::backend::PathMetadata {
            is_symlink: false,
            is_dir: true,
            mode: 0o700,
            uid: euid,
            has_posix_acl: false,
        },
    );
    fs.dirs.insert("/srv/private".into(), Vec::new());
    let warnings =
        crate::app::settings::private_dir_check(std::path::Path::new("/srv/private"), &fs).unwrap();
    for needle in [
        "symbolic link",
        "owned by uid",
        "permissions are",
        "POSIX ACLs",
    ] {
        assert!(
            !warnings.iter().any(|warning| warning.contains(needle)),
            "{needle} warned for a private directory: {warnings:?}"
        );
    }
}

#[test]
fn key_dir_check_rejects_root_untrusted_paths() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let warnings =
        crate::app::settings::private_dir_check(dir.path(), &crate::testkit::RealFs).unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("would not be trusted")),
        "{warnings:?}"
    );
}

#[test]
fn ctrl_o_opens_the_picker_on_all_settings_path_rows() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    for row in [3usize, 4, 5] {
        app.screen = Screen::Settings {
            selected: row,
            picker: None,
        };
        app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL))
            .unwrap();
        match &app.screen {
            Screen::Settings {
                picker: Some(picker),
                ..
            } => {
                let expected = match row {
                    3 | 4 => crate::picker::Browse::SelectDir,
                    5 => crate::picker::Browse::OpenFile,
                    _ => unreachable!(),
                };
                assert_eq!(picker.mode, expected, "row {row}");
            }
            other => panic!("row {row}: expected picker, got {other:?}"),
        }
    }
}

fn luks_header(version: u8, label: Option<&str>, subsystem: Option<&str>) -> LuksHeader {
    LuksHeader {
        version,
        uuid: "uuid".into(),
        label: label.map(str::to_string),
        subsystem: subsystem.map(str::to_string),
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    }
}

#[test]
fn label_action_is_gated_to_luks2_headers() {
    use crate::model::{BitlkHeader, TcryptHeader, VolumeFormat};

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut luks2 = test_device(None);
    luks2.header = HeaderProbe::Valid(luks_header(2, Some("data"), None));
    luks2.format = VolumeFormat::Luks2;
    app.devices = vec![luks2];
    assert!(action_items_for(&app.devices[0]).contains(&ActionItem::EditLabel));

    let mut luks1 = test_device(None);
    luks1.header = HeaderProbe::Valid(luks_header(1, None, None));
    luks1.format = VolumeFormat::Luks1;
    app.devices = vec![luks1];
    assert!(!action_items_for(&app.devices[0]).contains(&ActionItem::EditLabel));

    let mut bitlk = test_device(None);
    bitlk.header = HeaderProbe::Bitlk(BitlkHeader::default());
    bitlk.format = VolumeFormat::Bitlk;
    app.devices = vec![bitlk];
    assert!(!action_items_for(&app.devices[0]).contains(&ActionItem::EditLabel));

    let mut tcrypt = test_device(None);
    tcrypt.header = HeaderProbe::Tcrypt(TcryptHeader::default());
    tcrypt.format = VolumeFormat::Tcrypt;
    app.devices = vec![tcrypt];
    assert!(!action_items_for(&app.devices[0]).contains(&ActionItem::EditLabel));

    let mut plain = test_device(None);
    plain.header = HeaderProbe::Plain;
    plain.format = VolumeFormat::Plain;
    app.devices = vec![plain];
    assert!(!action_items_for(&app.devices[0]).contains(&ActionItem::EditLabel));

    // A damaged header stays disabled even when crypttab declares LUKS.
    let mut damaged = test_device(None);
    damaged.header = HeaderProbe::Invalid;
    damaged.format = VolumeFormat::Luks2;
    app.devices = vec![damaged];
    assert!(!action_items_for(&app.devices[0]).contains(&ActionItem::EditLabel));
}

#[test]
fn crypttab_name_from_label_sanitizes_and_caps() {
    assert_eq!(
        crypttab_name_from_label("My Backup / Data"),
        Some("My-Backup-Data".into())
    );
    assert_eq!(
        crypttab_name_from_label("--a__b..c--"),
        Some("a__b..c".into())
    );
    assert_eq!(crypttab_name_from_label("λ データ"), None);
    assert_eq!(crypttab_name_from_label(""), None);
    assert_eq!(crypttab_name_from_label("---"), None);
    let long = "x".repeat(100);
    assert_eq!(crypttab_name_from_label(&long).unwrap().len(), 64);
}

#[test]
fn crypttab_name_defaults_from_label_and_avoids_collisions() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "Backup-Data\t/dev/sdb1\t-\tluks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(path);
    let app = App::new(&ctx);

    let mut device = test_device(None);
    device.name = "data".into();
    device.device_path = Some("/dev/sda1".into());
    device.header = HeaderProbe::Valid(luks_header(2, Some("Backup Data"), None));
    device.format = crate::model::VolumeFormat::Luks2;

    let Screen::Form(form) = app.crypttab_form_for_device(&device).unwrap() else {
        panic!("expected form");
    };
    assert_eq!(form.value_by_label("name"), "Backup-Data-2");
    assert!(form.title.contains("Backup Data"), "{}", form.title);
    assert_eq!(form.value_by_label("device"), "/dev/sda1");
    assert_eq!(form.value_by_label("options"), "luks");
}

#[test]
fn crypttab_name_defaults_from_display_name_not_mapper_uuid() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(path);
    let app = App::new(&ctx);

    let mut device = test_device(None);
    device.name = "luks-39a2a7bf-903b-4db9-bbdb-d9c9b5450f3e".into();
    device.display = Some("cachy@sda1".into());
    device.device_path = Some("/dev/sda1".into());
    device.header = HeaderProbe::Valid(luks_header(2, None, None));
    device.format = crate::model::VolumeFormat::Luks2;

    let Screen::Form(form) = app.crypttab_form_for_device(&device).unwrap() else {
        panic!("expected form");
    };
    let name = form.value_by_label("name");
    assert_eq!(name, "cachy-sda1");
    assert!(
        !name.starts_with("luks-"),
        "crypttab name must not be derived from a luks-<uuid> mapper: {name}"
    );
}

#[test]
fn edit_label_form_prefills_and_rejects_too_long_values() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(luks_header(2, Some("old"), Some("crypt")));
    device.format = crate::model::VolumeFormat::Luks2;
    app.devices = vec![device];

    let Screen::Form(mut form) = app.edit_label_form("data".into()) else {
        panic!("expected form");
    };
    assert_eq!(form.value_by_label("label"), "old");
    assert_eq!(form.fields.len(), 1);
    assert!(
        form.note
            .as_deref()
            .unwrap_or("")
            .contains("Subsystem: crypt"),
        "{:?}",
        form.note
    );

    form.fields
        .iter_mut()
        .find(|field| field.label == "label")
        .unwrap()
        .value = "x".repeat(49);
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(
        form.error.as_deref().unwrap_or("").contains("48"),
        "{:?}",
        form.error
    );
}

#[test]
fn edit_label_form_leaves_unset_value_empty_with_placeholder() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(luks_header(2, None, None));
    device.format = crate::model::VolumeFormat::Luks2;
    app.devices = vec![device];

    let Screen::Form(form) = app.edit_label_form("data".into()) else {
        panic!("expected form");
    };
    let label = form
        .fields
        .iter()
        .find(|field| field.label == "label")
        .unwrap();
    assert_eq!(label.value, "");
    assert_eq!(label.placeholder.as_deref(), Some("(no label)"));
    assert_eq!(form.fields.len(), 1);
    assert!(
        form.note
            .as_deref()
            .unwrap_or("")
            .contains("(no subsystem)"),
        "{:?}",
        form.note
    );
}

#[test]
fn edit_label_confirmation_warns_about_label_references() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "data\tLABEL=old\t-\tluks\n").unwrap();
    let fstab = dir.path().join("fstab");
    std::fs::write(&fstab, "LABEL=old /mnt/data ext4 defaults 0 2\n").unwrap();
    let ctx = Context::new(&runner, &fs)
        .with_crypttab(crypttab)
        .with_fstab(fstab);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(luks_header(2, Some("old"), None));
    device.format = crate::model::VolumeFormat::Luks2;
    app.devices = vec![device];

    let Screen::Form(mut form) = app.edit_label_form("data".into()) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|field| field.label == "label")
        .unwrap()
        .value = "new".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected confirm: {screen:?}");
    };
    assert!(
        text.contains("crypttab entry 'data' uses LABEL=old"),
        "{text}"
    );
    assert!(
        text.contains("fstab mount '/mnt/data' uses LABEL=old"),
        "{text}"
    );
    assert!(text.contains("old -> new"), "{text}");
    assert!(matches!(action, ConfirmAction::EditLabel { .. }));
}

#[test]
fn crypttab_saved_changes_do_not_trigger_discard_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "root\tUUID=abc\tnone\tluks\n").unwrap();

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = Context::new(&runner, &fs)
        .with_crypttab(crypttab_path.clone())
        .with_backup_dir(dir.path().join("backups"));
    let mut app = App::new(&ctx);
    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::read(&crypttab_path).unwrap(),
        selected: 0,
        dirty: false,
    };

    // Make an unsaved change, then save it.
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE))
        .unwrap();
    let Screen::Crypttab { dirty, .. } = &app.screen else {
        panic!("expected crypttab editor, got {:?}", app.screen);
    };
    assert!(*dirty);

    app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE))
        .unwrap();
    assert!(
        matches!(app.screen, Screen::Crypttab { .. }),
        "{:?}",
        app.screen
    );
    assert_eq!(
        app.status.as_ref().map(|status| status.title.as_str()),
        Some("saved crypttab")
    );

    // The editor must not report unsaved changes.
    let Screen::Crypttab { dirty, .. } = &app.screen else {
        panic!("expected crypttab editor, got {:?}", app.screen);
    };
    assert!(!*dirty, "saved changes still marked dirty");

    // Leaving a clean editor goes straight back, without the discard prompt.
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE))
        .unwrap();
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
}

#[test]
fn status_survives_keys_inside_the_grace_window_and_clears_after() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.set_status(StatusKind::Success, "unlocked 'data'", None);

    app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE))
        .unwrap();
    assert!(
        app.status.is_some(),
        "a key inside the grace window cleared the status"
    );

    app.status.as_mut().unwrap().shown_at = std::time::Instant::now() - STATUS_MIN_DISPLAY;
    app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE))
        .unwrap();
    assert!(
        app.status.is_none(),
        "a key after the grace window kept the status"
    );
}

#[test]
fn details_key_reopens_the_full_output_and_keeps_the_status() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.set_status(
        StatusKind::Success,
        "unlocked 'data'",
        Some("$ cryptsetup luksOpen data\n\nCommand successful.".into()),
    );
    app.status.as_mut().unwrap().shown_at = std::time::Instant::now() - STATUS_MIN_DISPLAY;

    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE))
        .unwrap();

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected details message, got {:?}", app.screen);
    };
    assert_eq!(title, "unlocked 'data'");
    assert!(text.contains("Command successful."), "{text}");
    assert!(app.status.is_some(), "M cleared the status");
}

#[test]
fn help_never_clears_the_status() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.set_status(StatusKind::Success, "unlocked 'data'", None);
    app.status.as_mut().unwrap().shown_at = std::time::Instant::now() - STATUS_MIN_DISPLAY;

    app.handle_key(KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE))
        .unwrap();

    assert!(
        matches!(app.screen, Screen::Help { .. }),
        "{:?}",
        app.screen
    );
    assert!(app.status.is_some(), "help cleared the status");
}

#[test]
fn next_success_replaces_and_restamps_the_status() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.set_status(StatusKind::Success, "unlocked 'data'", None);
    app.status.as_mut().unwrap().shown_at = std::time::Instant::now() - STATUS_MIN_DISPLAY;
    let previous = app.status.as_ref().unwrap().shown_at;

    app.set_status(StatusKind::Success, "locked 'data'", None);

    let status = app.status.as_ref().expect("status");
    assert_eq!(status.title, "locked 'data'");
    assert!(status.shown_at > previous, "status was not re-stamped");
}

#[test]
fn failure_modal_clears_the_status_immediately() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        crate::backend::CommandOutput::fail(1, "boom")
    });
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.set_status(StatusKind::Success, "unlocked 'data'", None);
    app.screen = Screen::Confirm {
        title: "Unlock".into(),
        text: String::new(),
        typed: String::new(),
        action: ConfirmAction::RunPlan {
            title: "unlock".into(),
            plan: crate::actions::CommandPlan::new("cryptsetup", vec!["open".into()]),
            token: None,
            device: None,
            secrets: Vec::new(),
        },
    };

    // Inside the grace window, so only the modal transition can clear it.
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
        .unwrap();

    assert!(
        matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );
    assert!(app.status.is_none(), "failure modal kept the status");
}

#[test]
fn destructive_success_stays_modal_without_a_status() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.set_status(StatusKind::Success, "unlocked 'data'", None);
    app.screen = Screen::Confirm {
        title: "Wipe keys".into(),
        text: "This erases ALL key slots.".into(),
        typed: "WIPE".into(),
        action: ConfirmAction::Wipe {
            device: "/dev/sda1".into(),
            header: crate::actions::HeaderSource::default(),
        },
    };

    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
        .unwrap();

    assert!(
        matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );
    assert!(app.status.is_none(), "wipe success kept a status line");
}

fn press(app: &mut App<'_>, code: KeyCode) {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
        .unwrap();
}

fn test_context<'a>(
    runner: &'a MockRunner,
    fs: &'a dyn crate::backend::FsProbe,
) -> (tempfile::TempDir, Context<'a>) {
    let dir = tempfile::tempdir().unwrap();
    let ctx = Context::new(runner, fs)
        .with_crypttab(dir.path().join("crypttab"))
        .with_backup_dir(dir.path().join("backups"));
    (dir, ctx)
}

fn tab_test_context<'a>(
    runner: &'a MockRunner,
    fs: &'a FakeFs,
    dir: &tempfile::TempDir,
) -> Context<'a> {
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(
        &crypttab_path,
        "data /dev/sda1 - luks\ndelete-me /dev/sdb1 - luks\n",
    )
    .unwrap();
    runner.on_ok("lsblk", "");
    Context::new(runner, fs)
        .with_crypttab(crypttab_path)
        .with_backup_dir(dir.path().join("backups"))
}

#[test]
fn tab_keys_cycle_tabs_and_number_keys_jump_directly() {
    let dir = tempfile::tempdir().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = tab_test_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    assert_eq!(app.current_tab(), Some(Tab::Volumes));

    press(&mut app, KeyCode::Tab);
    assert!(
        matches!(app.screen, Screen::Crypttab { .. }),
        "{:?}",
        app.screen
    );
    assert!(app.back_stack.is_empty(), "tab switch pushed a parent");

    press(&mut app, KeyCode::Char('3'));
    assert!(
        matches!(app.screen, Screen::Crypttab { .. }),
        "3 must not open format tab: {:?}",
        app.screen
    );

    press(&mut app, KeyCode::Tab);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);

    press(&mut app, KeyCode::BackTab);
    assert!(
        matches!(app.screen, Screen::Crypttab { .. }),
        "{:?}",
        app.screen
    );

    press(&mut app, KeyCode::Char('1'));
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    assert!(app.back_stack.is_empty());
}

#[test]
fn switching_tabs_preserves_unsaved_crypttab_edits() {
    let dir = tempfile::tempdir().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = tab_test_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let crypttab_path = ctx.crypttab_path.clone();
    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::read(&crypttab_path).unwrap(),
        selected: 0,
        dirty: false,
    };

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('d'));
    let Screen::Crypttab {
        doc,
        selected,
        dirty,
    } = &app.screen
    else {
        panic!("expected crypttab editor, got {:?}", app.screen);
    };
    assert!(*dirty);
    assert_eq!(doc.entries().len(), 1);
    assert_eq!(*selected, 0);

    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Char('1'));
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    assert!(app.crypttab_dirty(), "parked edits were lost");

    press(&mut app, KeyCode::Char('2'));
    let Screen::Crypttab {
        doc,
        selected,
        dirty,
    } = &app.screen
    else {
        panic!("expected crypttab editor, got {:?}", app.screen);
    };
    assert!(*dirty, "restored edits lost their dirty flag");
    assert_eq!(doc.entries().len(), 1);
    assert_eq!(doc.entries()[0].name, "data");
    assert_eq!(*selected, 0);
}

#[test]
fn dirty_crypttab_esc_prompts_but_tab_switch_parks_instead() {
    let dir = tempfile::tempdir().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = tab_test_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let crypttab_path = ctx.crypttab_path.clone();
    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::read(&crypttab_path).unwrap(),
        selected: 0,
        dirty: true,
    };

    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Confirm { ref title, .. } if title == "Discard changes?"),
        "dirty Esc did not prompt: {:?}",
        app.screen
    );

    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Crypttab { dirty: true, .. }),
        "cancel did not return to the dirty editor: {:?}",
        app.screen
    );

    press(&mut app, KeyCode::Tab);
    assert!(
        matches!(app.screen, Screen::Main),
        "tab switch prompted instead of parking: {:?}",
        app.screen
    );
    assert!(app.crypttab_dirty(), "parked edits were lost");
}

#[test]
fn quitting_with_parked_dirty_crypttab_asks_to_discard() {
    let dir = tempfile::tempdir().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = tab_test_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    let crypttab_path = ctx.crypttab_path.clone();
    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::read(&crypttab_path).unwrap(),
        selected: 0,
        dirty: true,
    };

    press(&mut app, KeyCode::Char('1'));
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);

    let flow = app
        .handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE))
        .unwrap();
    assert_eq!(flow, Flow::Continue, "quit ignored parked dirty edits");
    assert!(
        matches!(app.screen, Screen::Confirm { ref title, .. } if title == "Discard changes?"),
        "expected discard confirmation, got {:?}",
        app.screen
    );

    for ch in "discard".chars() {
        press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    assert!(app.crypttab_tab.is_none(), "discarded edits stayed parked");

    let flow = app
        .handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE))
        .unwrap();
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn help_opens_per_view_and_returns_to_the_origin() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let help_keys = [KeyCode::F(1), KeyCode::Char('h'), KeyCode::Char('?')];

    app.screen = Screen::Main;
    for code in help_keys {
        press(&mut app, code);
        assert!(
            matches!(
                app.screen,
                Screen::Help {
                    scroll: 0,
                    view: HelpView::Volumes
                }
            ),
            "help key on volumes did not open volumes help: {:?}",
            app.screen
        );
        press(&mut app, KeyCode::Esc);
        assert!(
            matches!(app.screen, Screen::Main),
            "Esc did not return from volumes help: {:?}",
            app.screen
        );
    }

    // Every key that opens help also closes it.
    for close in [
        KeyCode::Esc,
        KeyCode::Char('q'),
        KeyCode::Char('h'),
        KeyCode::Char('?'),
        KeyCode::F(1),
    ] {
        press(&mut app, KeyCode::Char('h'));
        assert!(
            matches!(app.screen, Screen::Help { .. }),
            "{:?}",
            app.screen
        );
        press(&mut app, close);
        assert!(
            matches!(app.screen, Screen::Main),
            "{close:?} inside help did not close it: {:?}",
            app.screen
        );
    }

    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::default(),
        selected: 0,
        dirty: true,
    };
    for code in help_keys {
        press(&mut app, code);
        assert!(
            matches!(
                app.screen,
                Screen::Help {
                    view: HelpView::Crypttab,
                    ..
                }
            ),
            "help key on crypttab did not open crypttab help: {:?}",
            app.screen
        );
        press(&mut app, KeyCode::Esc);
        assert!(
            matches!(app.screen, Screen::Crypttab { dirty: true, .. }),
            "closing crypttab help lost the dirty edit: {:?}",
            app.screen
        );
    }

    app.screen = Screen::Format(FormatState {
        targets: vec![
            crate::app::format::TargetRow {
                target: crate::app::format::FormatTarget::Block {
                    path: "/dev/sda1".into(),
                    kind: crate::app::format::BlockKind::Partition,
                },
                size: Some("1G".into()),
                identity: None,
                warnings: vec![],
                probed: true,
                pkname: Some("sda".into()),
            },
            crate::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(crate::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: crate::app::format::BlockKind::Partition,
        }),
    });
    for code in help_keys {
        press(&mut app, code);
        assert!(
            matches!(
                app.screen,
                Screen::Help {
                    view: HelpView::Format,
                    ..
                }
            ),
            "help key on format did not open format help: {:?}",
            app.screen
        );
        press(&mut app, KeyCode::Esc);
        assert!(
            matches!(app.screen, Screen::Format(_)),
            "closing format help did not return to the wizard: {:?}",
            app.screen
        );
    }

    app.screen = Screen::Inspect {
        report: Box::new(crate::model::InspectReport {
            device: test_device(None),
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: crate::inspect_view::RowKey::Section(crate::inspect_view::SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };
    for code in help_keys {
        press(&mut app, code);
        assert!(
            matches!(
                app.screen,
                Screen::Help {
                    view: HelpView::Inspect,
                    ..
                }
            ),
            "help key on inspect did not open inspect help: {:?}",
            app.screen
        );
        press(&mut app, KeyCode::Esc);
        assert!(
            matches!(app.screen, Screen::Inspect { .. }),
            "closing inspect help did not return to inspect: {:?}",
            app.screen
        );
    }

    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: None,
        selected: 2,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };
    for code in help_keys {
        press(&mut app, code);
        assert!(
            matches!(
                app.screen,
                Screen::Help {
                    view: HelpView::Keys,
                    ..
                }
            ),
            "help key on keys did not open keys help: {:?}",
            app.screen
        );
        press(&mut app, KeyCode::Esc);
        assert!(
            matches!(app.screen, Screen::Keys { selected: 2, .. }),
            "closing keys help did not return to the keys screen: {:?}",
            app.screen
        );
    }

    app.screen = Screen::Settings {
        selected: 1,
        picker: None,
    };
    for code in help_keys {
        press(&mut app, code);
        assert!(
            matches!(
                app.screen,
                Screen::Help {
                    view: HelpView::Settings,
                    ..
                }
            ),
            "help key on settings did not open settings help: {:?}",
            app.screen
        );
        press(&mut app, KeyCode::Esc);
        assert!(
            matches!(
                app.screen,
                Screen::Settings {
                    selected: 1,
                    picker: None
                }
            ),
            "closing settings help did not return to settings: {:?}",
            app.screen
        );
    }

    // Modified help keys are not help keys.
    app.screen = Screen::Main;
    for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
        app.handle_key(KeyEvent::new(KeyCode::Char('h'), modifiers))
            .unwrap();
        assert!(
            matches!(app.screen, Screen::Main),
            "modified h opened help: {:?}",
            app.screen
        );
    }
}

#[test]
fn help_does_not_open_while_typing() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    // Volume filter: h/? are filter text, F1 is ignored.
    app.screen = Screen::Main;
    app.filter = "da".into();
    app.filter_input = Some("da".into());
    press(&mut app, KeyCode::Char('h'));
    assert!(
        matches!(app.screen, Screen::Main) && app.filter_input.as_deref() == Some("dah"),
        "h while filtering did not type into the filter: {:?} {:?}",
        app.screen,
        app.filter_input
    );
    press(&mut app, KeyCode::Char('?'));
    assert!(
        matches!(app.screen, Screen::Main) && app.filter_input.as_deref() == Some("dah?"),
        "? while filtering did not type into the filter: {:?} {:?}",
        app.screen,
        app.filter_input
    );
    press(&mut app, KeyCode::F(1));
    assert!(
        matches!(app.screen, Screen::Main),
        "F1 while filtering opened help: {:?}",
        app.screen
    );
    app.filter_input = None;
    app.filter.clear();

    // Form fields (including F1, which would park and sanitize secrets).
    for (code, typed) in [
        (KeyCode::Char('h'), "h"),
        (KeyCode::Char('?'), "?"),
        (KeyCode::F(1), ""),
    ] {
        app.screen = Screen::Form(Form::new(
            "Unlock",
            FormPurpose::Unlock {
                target: "data".into(),
            },
            vec![FormField::secret("passphrase")],
        ));
        app.back_stack.clear();
        press(&mut app, code);
        let Screen::Form(form) = &app.screen else {
            panic!("help key in a form changed the screen: {:?}", app.screen);
        };
        assert_eq!(
            form.fields[0].value, typed,
            "{code:?} in a form should type (or do nothing), not open help"
        );
    }

    // The picker inside a form: h still goes to the parent directory.
    let dir = tempfile::tempdir().unwrap();
    let mut form = Form::new(
        "Unlock",
        FormPurpose::Unlock {
            target: "data".into(),
        },
        vec![
            FormField::text("key file path", dir.path().to_string_lossy())
                .with_browse(Browse::OpenFile),
        ],
    );
    form.picker = Some(crate::picker::Picker::open(
        &dir.path().to_string_lossy(),
        Browse::OpenFile,
        None,
        &crate::testkit::RealFs,
    ));
    app.screen = Screen::Form(form);
    app.back_stack.clear();
    for code in [KeyCode::F(1), KeyCode::Char('h'), KeyCode::Char('?')] {
        press(&mut app, code);
        assert!(
            matches!(&app.screen, Screen::Form(form) if form.picker.is_some()),
            "{code:?} in the picker opened help: {:?}",
            app.screen
        );
    }

    // Token confirmation: h/? type into the token.
    app.screen = Screen::Confirm {
        title: "Wipe keys".into(),
        text: "Type 'wipe' to confirm.".into(),
        typed: String::new(),
        action: ConfirmAction::Wipe {
            device: "/dev/sda1".into(),
            header: crate::actions::HeaderSource::default(),
        },
    };
    app.back_stack.clear();
    for code in [KeyCode::Char('h'), KeyCode::Char('?'), KeyCode::F(1)] {
        press(&mut app, code);
        assert!(
            matches!(&app.screen, Screen::Confirm { .. }),
            "{code:?} in a confirmation opened help: {:?}",
            app.screen
        );
    }
    let Screen::Confirm { typed, .. } = &app.screen else {
        panic!("expected confirmation, got {:?}", app.screen);
    };
    assert_eq!(typed, "h?", "F1 must not type into the token either");

    // Result messages have no help page; any key dismisses them.
    app.screen = Screen::Message {
        title: "done".into(),
        text: "ok".into(),
    };
    app.back_stack.clear();
    press(&mut app, KeyCode::Char('h'));
    assert!(
        matches!(app.screen, Screen::Main),
        "h on a message opened help instead of dismissing it: {:?}",
        app.screen
    );
}

#[test]
fn format_target_screen_esc_returns_to_volumes() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;
    app.back_stack.clear();
    // simulate format screen on top of main
    app.back_stack.push(Screen::Main);
    app.screen = Screen::Format(FormatState {
        targets: vec![
            crate::app::format::TargetRow {
                target: crate::app::format::FormatTarget::Block {
                    path: "/dev/sda1".into(),
                    kind: crate::app::format::BlockKind::Partition,
                },
                size: Some("1G".into()),
                identity: None,
                warnings: vec![],
                probed: true,
                pkname: Some("sda".into()),
            },
            crate::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(crate::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: crate::app::format::BlockKind::Partition,
        }),
    });
    press(&mut app, KeyCode::Esc);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
}

#[test]
fn inspect_f_does_nothing_and_actions_never_offer_format() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(luks_header(2, Some("data"), None));
    device.format = crate::model::VolumeFormat::Luks2;
    app.devices = vec![device.clone()];
    app.selected = 0;
    app.screen = Screen::Inspect {
        report: Box::new(crate::model::InspectReport {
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
        selected: crate::inspect_view::RowKey::Section(crate::inspect_view::SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };

    press(&mut app, KeyCode::Char('f'));
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "f inside inspect changed the screen: {:?}",
        app.screen
    );
    let labels: Vec<&str> = action_items_for(&app.devices[0])
        .iter()
        .map(|item| item.label())
        .collect();
    assert!(
        !labels.iter().any(|label| label.contains("Format")),
        "{labels:?}"
    );
}

#[test]
fn inspect_navigation_folds_jumps_and_survives_report_change() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    let mount = |target: &str| crate::model::MountPoint {
        target: target.into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("btrfs".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:2".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    };
    device.mounts = vec![mount("/home"), mount("/var/log")];
    let report = crate::model::InspectReport {
        device: device.clone(),
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections =
        crate::inspect_view::build_sections(&report, &crate::app::action_items_for(&report.device));
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    let selected = |app: &App| match &app.screen {
        Screen::Inspect { selected, .. } => selected.clone(),
        other => panic!("expected inspect, got {other:?}"),
    };
    // j/k walk selectable rows, skipping the capacity-group header.
    let mut visited = Vec::new();
    for _ in 0..20 {
        press(&mut app, KeyCode::Char('j'));
        visited.push(selected(&app));
    }
    assert!(
        !visited
            .iter()
            .any(|k| matches!(k, RowKey::CapacityGroup { .. })),
        "{visited:?}"
    );
    let home = visited.iter().position(|k| {
        *k == RowKey::Mount {
            target: "/home".into(),
        }
    });
    let log = visited.iter().position(|k| {
        *k == RowKey::Mount {
            target: "/var/log".into(),
        }
    });
    assert!(home.is_some() && log.is_some() && home < log, "{visited:?}");
    // Tab jumps to the next section header.
    press(&mut app, KeyCode::Tab);
    let after_tab = selected(&app);
    assert!(matches!(after_tab, RowKey::Section(_)), "{after_tab:?}");
    // Space folds the header section; E/C expand/collapse all.
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char(' '));
    assert!(match &app.screen {
        Screen::Inspect { collapsed, .. } => collapsed.contains(&SectionId::Overview),
        _ => false,
    });
    press(&mut app, KeyCode::Char('E'));
    assert!(match &app.screen {
        Screen::Inspect { collapsed, .. } => collapsed.is_empty(),
        _ => false,
    });
    press(&mut app, KeyCode::Char('C'));
    assert!(match &app.screen {
        Screen::Inspect { collapsed, .. } => collapsed.contains(&SectionId::Overview),
        _ => false,
    });
    press(&mut app, KeyCode::Char('E'));
    // Selection survives a report replacement by RowKey: drop the mounts,
    // move down, and selection falls back to a still-visible row.
    if let Screen::Inspect { report, .. } = &mut app.screen {
        report.device.mounts.clear();
    }
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(
        selected(&app),
        RowKey::Field(SectionId::Overview, "state"),
        "{:?}",
        app.screen
    );
    press(&mut app, KeyCode::Esc);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
}

#[test]
fn stale_worker_result_cannot_overwrite_a_newer_synchronous_report() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    app.screen = Screen::Inspect {
        report: Box::new(lazy_report("before")),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: true,
    };
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: 1,
    });
    // A synchronous probe finishes first and caches a newer generation.
    app.cache_insert("data".into(), lazy_report("newer"), 5);
    app.clear_pending_inspect_probe();
    assert!(!app.apply_inspect_result("data", 1, Ok(lazy_report("stale"))));
    assert_eq!(
        app.inspect_cache.get("data").unwrap().report.device.name,
        "newer"
    );
    // Defense in depth: the cache generation guard rejects the old result
    // even when its request is pending again.
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: 1,
    });
    assert!(!app.apply_inspect_result("data", 1, Ok(lazy_report("stale-2"))));
    assert_eq!(
        app.inspect_cache.get("data").unwrap().report.device.name,
        "newer"
    );
    match &app.screen {
        Screen::Inspect {
            report, loading, ..
        } => {
            assert_eq!(report.device.name, "before");
            assert!(*loading, "a rejected result must not clear loading");
        }
        other => panic!("expected inspect, got {other:?}"),
    }
}

#[test]
fn probe_error_after_mapper_loss_returns_to_main_with_status() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: 3,
    });
    app.screen = Screen::Inspect {
        report: Box::new(lazy_report("cached")),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: true,
    };
    app.back_stack = vec![Screen::Main];
    app.set_status(StatusKind::Success, "locked 'data'", None);
    assert!(app.apply_inspect_result("data", 3, Err(anyhow::anyhow!("mapper gone"))));
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    assert!(app.back_stack.is_empty());
    assert!(
        app.status
            .as_ref()
            .is_some_and(|status| status.title == "locked 'data'"),
        "{:?}",
        app.status
    );
}

#[test]
fn duplicate_warning_codes_navigate_to_distinct_rows() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.warnings = vec![
        crate::model::Warning {
            code: "thin-pool-nearly-full".into(),
            severity: crate::model::Severity::Warn,
            message: "pool a is 92% full".into(),
        },
        crate::model::Warning {
            code: "thin-pool-nearly-full".into(),
            severity: crate::model::Severity::Warn,
            message: "pool b is 94% full".into(),
        },
    ];
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections = crate::inspect_view::build_sections(&report, &[]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Findings),
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    let selected = |app: &App| match &app.screen {
        Screen::Inspect { selected, .. } => selected.clone(),
        other => panic!("expected inspect, got {other:?}"),
    };
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(
        selected(&app),
        RowKey::Finding {
            code: "thin-pool-nearly-full".into(),
            ordinal: 0
        }
    );
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(
        selected(&app),
        RowKey::Finding {
            code: "thin-pool-nearly-full".into(),
            ordinal: 1
        }
    );
}

#[test]
fn edit_crypttab_from_inspect_targets_the_inspected_device() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(
        &crypttab_path,
        "alpha /dev/sda1 - luks\nbeta /dev/sdb1 - luks\n",
    )
    .unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);
    let mut app = App::new(&ctx);
    let entry = |name: &str, device: &str| crate::model::CrypttabEntry {
        name: name.into(),
        device: device.into(),
        keyfile: "-".into(),
        options: vec!["luks".into()],
    };
    let a = test_device(Some(entry("alpha", "/dev/sda1")));
    let b = test_device(Some(entry("beta", "/dev/sdb1")));
    app.devices = vec![a.clone(), b];
    app.selected = 1; // the main table points at beta
    let report = crate::model::InspectReport {
        device: a,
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
        device_key: "alpha".into(),
        selected: RowKey::Section(SectionId::Crypttab),
        collapsed: Default::default(),
        loading: false,
    };
    press(&mut app, KeyCode::Char('c'));
    match &app.screen {
        Screen::Form(form) => assert_eq!(form.value_by_label("name"), "alpha"),
        other => panic!("expected crypttab form, got {other:?}"),
    }
}

#[test]
fn newly_appeared_section_starts_collapsed() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    let report = lazy_report("before");
    let sections = crate::inspect_view::build_sections(&report, &[]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: true,
    };
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: 2,
    });
    let mut fresh = lazy_report("after");
    fresh.lvm = Some(crate::model::LvmReport {
        vgs: vec![crate::model::VgInfo {
            name: "vg0".into(),
            size: "100g".into(),
            free: "20g".into(),
            lv_count: 1,
        }],
        lvs: Vec::new(),
        pools: Vec::new(),
    });
    assert!(app.apply_inspect_result("data", 2, Ok(fresh)));
    match &app.screen {
        Screen::Inspect { collapsed, .. } => {
            assert!(collapsed.contains(&SectionId::Lvm), "{collapsed:?}");
            assert!(!collapsed.contains(&SectionId::Overview), "{collapsed:?}");
        }
        other => panic!("expected inspect, got {other:?}"),
    }
}

#[test]
fn sync_inspect_replacement_reconciles_new_sections() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    let old_report = lazy_report("before");
    let old_sections = crate::inspect_view::build_sections(&old_report, &[]);
    let collapsed = crate::inspect_view::default_collapsed(&old_sections);
    let mut fresh = lazy_report("after");
    fresh.lvm = Some(crate::model::LvmReport {
        vgs: vec![crate::model::VgInfo {
            name: "vg0".into(),
            size: "100g".into(),
            free: "20g".into(),
            lv_count: 1,
        }],
        lvs: Vec::new(),
        pools: Vec::new(),
    });
    app.inspect_cache.insert(
        "data".into(),
        crate::app::InspectCacheEntry {
            report: fresh,
            generation: 1,
        },
    );
    let screen = app.inspect_after_action(
        "data".into(),
        RowKey::Section(SectionId::Overview),
        collapsed,
        &old_report,
    );
    match screen {
        Screen::Inspect { collapsed, .. } => {
            assert!(collapsed.contains(&SectionId::Lvm), "{collapsed:?}");
            assert!(!collapsed.contains(&SectionId::Overview), "{collapsed:?}");
        }
        other => panic!("expected inspect, got {other:?}"),
    }
}

#[test]
fn findings_section_folds_at_open_unless_warnings_exist() {
    use crate::inspect_view::SectionId;
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    app.devices = vec![device];
    app.selected = 0;

    let mut open_inspect_with = |report: crate::model::InspectReport| {
        app.inspect_cache.insert(
            "data".into(),
            crate::app::InspectCacheEntry {
                report,
                generation: 1,
            },
        );
        press(&mut app, KeyCode::Enter);
        let folded = match &app.screen {
            Screen::Inspect { collapsed, .. } => collapsed.contains(&SectionId::Findings),
            other => panic!("expected inspect, got {other:?}"),
        };
        app.screen = Screen::Main;
        folded
    };

    assert!(
        open_inspect_with(lazy_report("data")),
        "a finding-free report must start with Findings folded"
    );
    let mut warned = lazy_report("data");
    warned.device.warnings = vec![crate::model::Warning {
        code: "missing-keyfile".into(),
        severity: crate::model::Severity::Warn,
        message: "keyfile is missing".into(),
    }];
    assert!(
        !open_inspect_with(warned),
        "a report with warnings must start with Findings open"
    );
}

#[test]
fn collapse_all_normalizes_the_selection() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.mounts = vec![crate::model::MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections = crate::inspect_view::build_sections(&report, &[]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Mount {
            target: "/data".into(),
        },
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    press(&mut app, KeyCode::Char('C'));
    let selected = |app: &App| match &app.screen {
        Screen::Inspect { selected, .. } => selected.clone(),
        other => panic!("expected inspect, got {other:?}"),
    };
    assert_eq!(selected(&app), RowKey::Section(SectionId::Overview));
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(selected(&app), RowKey::Section(SectionId::Findings));
}

#[test]
fn busy_unmount_offers_lazy_or_force_confirmation() {
    use crate::inspect_view::RowKey;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let runner = MockRunner::new();
    let calls = AtomicUsize::new(0);
    runner.on("umount", move |_, _| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            crate::backend::CommandOutput::fail(32, "target is busy")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.mounts = vec![crate::model::MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections = crate::inspect_view::build_sections(&report, &[]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Mount {
            target: "/data".into(),
        },
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    press(&mut app, KeyCode::Char('u'));
    assert!(
        matches!(
            &app.screen,
            Screen::Confirm {
                action: ConfirmAction::Unmount { .. },
                ..
            }
        ),
        "{:?}",
        app.screen
    );
    for ch in "lazy".chars() {
        press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Enter);
    let calls = runner.calls_for("umount");
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[1].args.contains(&"-l".to_string()), "{:?}", calls[1]);
}

#[test]
fn browse_q_cancels_outside_filter_input() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    let mut fs = FakeFs::new();
    fs.dirs.insert("/data".into(), Vec::new());
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.mounts = vec![crate::model::MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections = crate::inspect_view::build_sections(&report, &[]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Mount {
            target: "/data".into(),
        },
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    press(&mut app, KeyCode::Enter); // browse
    assert!(
        matches!(app.screen, Screen::Browse { .. }),
        "{:?}",
        app.screen
    );
    // While the filter is being typed, `q` is text, not cancel.
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Char('q'));
    assert!(
        matches!(&app.screen, Screen::Browse { picker, .. } if picker.filter_input.as_deref() == Some("q")),
        "{:?}",
        app.screen
    );
    press(&mut app, KeyCode::Esc); // leave filter input
    press(&mut app, KeyCode::Char('q')); // now cancel
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "{:?}",
        app.screen
    );
}

#[test]
fn inspect_down_from_filesystem_and_findings_headers_reaches_next_section() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    // No mounts and no findings: Filesystem renders "nothing mounted" (or
    // available rows) and Findings renders "no findings" placeholder rows.
    let mut device = test_device(None);
    device.open = OpenState::Opened;
    device.mapper = Some("data".into());
    device.fs = Some(crate::model::FsInfo {
        fstype: "ext4".into(),
        uuid: None,
        label: None,
    });
    device.backing = Some(crate::model::LsblkInfo {
        model: Some("SSD".into()),
        ..Default::default()
    });
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: vec![crate::model::FstabRef {
            spec: "UUID=fs-1".into(),
            target: "/data".into(),
            fstype: "ext4".into(),
            options: "defaults".into(),
        }],
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections =
        crate::inspect_view::build_sections(&report, &crate::app::action_items_for(&report.device));
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Filesystem),
        collapsed: crate::inspect_view::default_collapsed(&sections),
        loading: false,
    };
    let selected = |app: &App| match &app.screen {
        Screen::Inspect { selected, .. } => selected.clone(),
        other => panic!("expected inspect, got {other:?}"),
    };
    // Down from the Filesystem header must pass the "not mounted"
    // placeholder (here the unmounted fstab target is the first
    // available row) and keep moving, not loop in place.
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(
        selected(&app),
        RowKey::Available {
            source: "UUID=fs-1:/data".into()
        },
        "down from Filesystem header: {:?}",
        app.screen
    );
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(
        selected(&app),
        RowKey::Section(SectionId::Fstab),
        "down past available row: {:?}",
        app.screen
    );
    // Down from the Findings header must pass "no findings" and land on
    // the next section header.
    if let Screen::Inspect { selected, .. } = &mut app.screen {
        *selected = RowKey::Section(SectionId::Findings);
    }
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(
        selected(&app),
        RowKey::Section(SectionId::Container),
        "down from Findings header: {:?}",
        app.screen
    );
    // And j/k keep making progress through the rest of the page.
    press(&mut app, KeyCode::Char('E'));
    let mut visited = Vec::new();
    for _ in 0..30 {
        press(&mut app, KeyCode::Char('j'));
        visited.push(selected(&app));
    }
    assert!(
        visited
            .iter()
            .any(|k| matches!(k, RowKey::Section(SectionId::Fstab))),
        "walk should reach past Container: {visited:?}"
    );
    assert!(
        visited.windows(2).any(|w| w[0] != w[1]),
        "selection must keep moving: {visited:?}"
    );
}

#[test]
fn enter_on_mount_row_unmounts_and_fstab_row_mounts() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    runner.on("umount", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("mount", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            crate::backend::CommandOutput::ok("  type: LUKS2\n  device: /dev/sda1\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_mapper("data").with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.mounts = vec![crate::model::MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.devices = vec![device.clone()];
    app.selected = 0;
    let make_screen = |device: Device, selected: RowKey| Screen::Inspect {
        report: Box::new(crate::model::InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: vec![crate::model::FstabRef {
                spec: "UUID=fs-1".into(),
                target: "/mnt/data".into(),
                fstype: "ext4".into(),
                options: "defaults".into(),
            }],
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
    // `u` on the mount row unmounts (non-destructive, context action).
    app.screen = make_screen(
        device.clone(),
        RowKey::Mount {
            target: "/data".into(),
        },
    );
    press(&mut app, KeyCode::Char('u'));
    let umount_calls = runner.calls_for("umount");
    assert_eq!(umount_calls.len(), 1, "{umount_calls:?}");
    assert_eq!(umount_calls[0].args, vec!["--", "/data"]);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "expected return to inspect, got {:?}",
        app.screen
    );
    assert_eq!(
        app.status.as_ref().map(|s| s.title.as_str()),
        Some("unmounted '/data'")
    );
    // Enter on the mount row browses (primary, read-only).
    app.screen = make_screen(
        device.clone(),
        RowKey::Mount {
            target: "/data".into(),
        },
    );
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(&app.screen, Screen::Browse { title, .. } if title == "Browse /data"),
        "expected browse on Enter, got {:?}",
        app.screen
    );
    // Enter on the fstab row mounts.
    app.screen = make_screen(
        device,
        RowKey::Fstab {
            target: "/mnt/data".into(),
        },
    );
    press(&mut app, KeyCode::Enter);
    let mount_calls = runner.calls_for("mount");
    assert_eq!(mount_calls.len(), 1, "{mount_calls:?}");
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "{:?}",
        app.screen
    );
}

#[test]
fn enter_opens_inspect_and_i_is_gone() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            crate::backend::CommandOutput::ok("  type: LUKS2\n  device: /dev/sda1\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_mapper("data").with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    app.devices = vec![device];
    app.selected = 0;
    press(&mut app, KeyCode::Char('i'));
    assert!(matches!(app.screen, Screen::Main), "i: {:?}", app.screen);
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "Enter: {:?}",
        app.screen
    );
}

fn lazy_report(name: &str) -> crate::model::InspectReport {
    let mut device = test_device(None);
    device.key = "data".into();
    device.name = name.into();
    device.open = OpenState::Opened;
    device.mapper = Some(name.into());
    crate::model::InspectReport {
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

fn install_probe<'a>(app: &mut App<'a>) -> std::sync::mpsc::Receiver<crate::app::InspectJob<'a>> {
    let (request_tx, request_rx) = std::sync::mpsc::channel::<crate::app::InspectJob<'a>>();
    let (_result_tx, result_rx) = std::sync::mpsc::channel::<crate::app::InspectResult>();
    app.inspect_probe = Some(crate::app::InspectProbe {
        pending: None,
        request_tx,
        result_rx,
    });
    request_rx
}

#[test]
fn cache_hit_open_queues_background_probe() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            crate::backend::CommandOutput::ok("  type: LUKS2\n  device: /dev/sda1\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_mapper("data").with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    app.devices = vec![device];
    app.selected = 0;
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Inspect { loading: false, .. }),
        "{:?}",
        app.screen
    );
    assert!(app.inspect_cache.contains_key("data"));
    assert!(app.inspect_probe.as_ref().unwrap().pending.is_none());
    let calls_before = runner.calls_for("cryptsetup").len();
    app.screen = Screen::Main;
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Inspect { loading: true, .. }),
        "{:?}",
        app.screen
    );
    assert_eq!(
        runner.calls_for("cryptsetup").len(),
        calls_before,
        "hit must not probe synchronously"
    );
    let pending = app.inspect_probe.as_ref().unwrap().pending.clone().unwrap();
    assert_eq!(pending.device_key, "data");
}

#[test]
fn probe_job_snapshots_the_context_at_queue_time() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let request_rx = install_probe(&mut app);
    app.ctx.workers = 9;
    assert!(app.queue_inspect_probe("data"));
    let job = request_rx.try_recv().expect("job queued");
    assert_eq!(job.request.device_key, "data");
    assert_eq!(job.ctx.workers, 9, "worker sees the settings at send time");
}

#[test]
fn apply_stale_and_other_device_results_are_dropped() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: 5,
    });
    app.screen = Screen::Inspect {
        report: Box::new(lazy_report("before")),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Filesystem),
        collapsed: [SectionId::Filesystem].into_iter().collect(),
        loading: true,
    };
    assert!(!app.apply_inspect_result("data", 4, Ok(lazy_report("old"))));
    assert_eq!(
        app.inspect_probe
            .as_ref()
            .unwrap()
            .pending
            .as_ref()
            .unwrap()
            .generation,
        5
    );
    assert!(!app.apply_inspect_result("other", 5, Ok(lazy_report("other"))));
    assert!(app.inspect_probe.as_ref().unwrap().pending.is_some());
    assert!(app.apply_inspect_result("data", 5, Ok(lazy_report("fresh"))));
    assert!(app.inspect_probe.as_ref().unwrap().pending.is_none());
    match &app.screen {
        Screen::Inspect {
            report,
            collapsed,
            selected,
            loading,
            ..
        } => {
            assert_eq!(report.device.name, "fresh");
            assert!(collapsed.contains(&SectionId::Filesystem), "folds survive");
            assert_eq!(
                *selected,
                RowKey::Section(SectionId::Filesystem),
                "selection survives"
            );
            assert!(!loading);
        }
        other => panic!("expected inspect, got {other:?}"),
    }
    assert_eq!(app.inspect_cache.get("data").unwrap().generation, 5);
}

#[test]
fn invalidating_the_cache_drops_in_flight_results() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    let generation = app.fresh_generation();
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation,
    });

    app.invalidate_inspect_cache(None);
    assert!(!app.apply_inspect_result("data", generation, Ok(lazy_report("stale"))));
    assert!(
        app.inspect_cache.is_empty(),
        "stale result refilled the cache"
    );

    let fresh = app.fresh_generation();
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: fresh,
    });
    assert!(app.apply_inspect_result("data", fresh, Ok(lazy_report("fresh"))));
    assert_eq!(
        app.inspect_cache.get("data").unwrap().report.device.name,
        "fresh"
    );
}

#[test]
fn probe_failure_keeps_cached_report() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    app.inspect_probe.as_mut().unwrap().pending = Some(crate::app::InspectRequest {
        device_key: "data".into(),
        generation: 3,
    });
    app.screen = Screen::Inspect {
        report: Box::new(lazy_report("good")),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: true,
    };
    assert!(app.apply_inspect_result("data", 3, Err(anyhow::anyhow!("boom"))));
    match &app.screen {
        Screen::Inspect {
            report, loading, ..
        } => {
            assert_eq!(report.device.name, "good");
            assert!(!loading);
        }
        other => panic!("expected inspect, got {other:?}"),
    }
    assert!(
        app.status
            .as_ref()
            .is_some_and(|s| s.title.contains("inspect refresh failed")),
        "{:?}",
        app.status
    );
}

#[test]
fn action_invalidates_cache_and_queues_probe() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    runner.on("umount", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            crate::backend::CommandOutput::ok("  type: LUKS2\n  device: /dev/sda1\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_mapper("data").with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    install_probe(&mut app);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.mounts = vec![crate::model::MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.devices = vec![device];
    app.selected = 0;
    press(&mut app, KeyCode::Enter);
    assert!(app.inspect_cache.contains_key("data"));
    // The mock probe returns no mounts; rebuild the fixture screen with one.
    let fixture_device = app.devices[0].clone();
    if let Screen::Inspect {
        report, selected, ..
    } = &mut app.screen
    {
        **report = crate::model::InspectReport {
            device: fixture_device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        };
        *selected = RowKey::Mount {
            target: "/data".into(),
        };
    }
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(runner.calls_for("umount").len(), 1);
    assert!(
        !app.inspect_cache.contains_key("data"),
        "action invalidates cache"
    );
    assert_eq!(
        app.inspect_probe
            .as_ref()
            .unwrap()
            .pending
            .as_ref()
            .map(|p| p.device_key.as_str()),
        Some("data")
    );
    assert!(
        matches!(app.screen, Screen::Inspect { loading: true, .. }),
        "{:?}",
        app.screen
    );
}

#[test]
fn inspect_cache_is_bounded_lru() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    for i in 0..17u64 {
        app.cache_insert(format!("k{i}"), lazy_report("x"), i);
    }
    assert_eq!(app.inspect_cache.len(), 16);
    assert!(!app.inspect_cache.contains_key("k0"));
    assert!(app.inspect_cache.contains_key("k16"));
    app.cache_touch("k1");
    app.cache_insert("k17".into(), lazy_report("x"), 17);
    assert!(app.inspect_cache.contains_key("k1"));
    assert!(!app.inspect_cache.contains_key("k2"));
}

#[test]
fn refresh_keeps_the_cache_and_quick_unlock_invalidates_it() {
    use crate::model::CrypttabEntry;

    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksOpen") {
            crate::backend::CommandOutput::ok("")
        } else {
            crate::backend::CommandOutput::fail(1, "")
        }
    });
    let fs = FakeFs::new().with_exists("/dev/sda1");
    let dir = tempfile::tempdir().unwrap();
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "data\t/dev/sda1\t/keys/data.key\tluks\n").unwrap();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);
    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/data.key".into(),
        options: vec!["luks".into()],
    };
    let mut app = App::new(&ctx);
    app.devices = vec![test_device(Some(entry))];
    app.cache_insert("data".into(), lazy_report("data"), 1);
    app.refresh();
    assert!(
        app.inspect_cache.contains_key("data"),
        "refresh() must not clear the cache"
    );
    app.devices = vec![test_device(Some(CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/data.key".into(),
        options: vec!["luks".into()],
    }))];
    app.selected = 0;
    press(&mut app, KeyCode::Char('u'));
    assert!(
        !app.inspect_cache.contains_key("data"),
        "quick unlock invalidates the entry"
    );
}

#[test]
fn compound_removal_invalidates_the_inspect_cache_under_the_row_key() {
    use crate::inspect_view::RowKey;
    use std::os::unix::fs::PermissionsExt;

    let dump = "\
LUKS2 header:
  Version:        2
  UUID:           LUKS-UUID
  Keyslots:
    0: luks2
\tPBKDF:      argon2id
    1: luks2
\tPBKDF:      pbkdf2
\tIterations: 1000
  Tokens:
    0: systemd-fido2
\tKeyslot:    1
"
    .to_string();
    let runner = MockRunner::new();
    let dump_for_mock = dump;
    runner.on("cryptsetup", move |args, _| {
        let first = args.first().map(String::as_str).unwrap_or("");
        if first == "luksHeaderBackup" {
            if let Some(pos) = args.iter().position(|arg| arg == "--header-backup-file") {
                std::fs::write(&args[pos + 1], dump_for_mock.as_bytes()).unwrap();
            }
            return crate::backend::CommandOutput::ok("");
        }
        if args.iter().any(|arg| arg == "--dump-json-metadata") {
            return crate::backend::CommandOutput::fail(1, "no json");
        }
        match first {
            "luksDump" => crate::backend::CommandOutput::ok(dump_for_mock.clone()),
            "token" => match args.get(1).map(String::as_str) {
                Some("export") => crate::backend::CommandOutput::ok("{\"type\":\"systemd-fido2\"}"),
                _ => crate::backend::CommandOutput::ok(""),
            },
            _ => crate::backend::CommandOutput::ok(""),
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (dir, ctx) = test_context(&runner, &fs);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut app = App::new(&ctx);

    let mut report = luks_inspect_report("data", &[0, 1]);
    if let HeaderProbe::Valid(header) = &mut report.device.header {
        header.tokens.push(crate::model::LuksToken {
            id: 0,
            kind: "systemd-fido2".into(),
            keyslots: vec![1],
            metadata: Default::default(),
        });
    }
    app.cache_insert("data".into(), report.clone(), 1);
    app.back_stack = vec![Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Token(0),
        collapsed: Default::default(),
        loading: false,
    }];

    let backup = dir.path().join("data.pre-token.bak");
    let screen = app
        .confirm_remove_unlock_path(
            "/dev/sda1".into(),
            vec![1],
            vec![0],
            backup,
            vec![(0, dir.path().join("data.token-0.json"))],
            crate::actions::enroll::UnlockSource::KeyFile(dir.path().join("key")),
            Vec::new(),
            crate::actions::HeaderSource::default(),
            "remove".into(),
            "remove",
        )
        .unwrap();
    assert!(matches!(screen, Screen::Message { .. }), "{screen:?}");
    assert!(
        !app.inspect_cache.contains_key("data"),
        "the row-key entry survived a compound removal"
    );
}

#[test]
fn replace_inspect_report_moves_a_vanished_row_to_its_section_header() {
    use crate::inspect_view::{RowKey, SectionId};
    let with_tokens = |ids: &[u32]| {
        let mut report = luks_inspect_report("data", &[0, 1]);
        if let HeaderProbe::Valid(header) = &mut report.device.header {
            header.tokens = ids
                .iter()
                .map(|id| crate::model::LuksToken {
                    id: *id,
                    kind: "systemd-fido2".into(),
                    keyslots: vec![1],
                    metadata: Default::default(),
                })
                .collect();
        }
        report
    };
    let old = with_tokens(&[0]);
    let new = with_tokens(&[1]);
    let mut collapsed = Default::default();
    let mut selected = RowKey::Token(0);

    App::replace_inspect_report(&old, &new, &mut collapsed, &mut selected);

    assert_eq!(selected, RowKey::Section(SectionId::Tokens));
}

#[test]
fn crypttab_save_clears_the_whole_cache() {
    let dir = tempfile::tempdir().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let ctx = tab_test_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);
    press(&mut app, KeyCode::Tab);
    assert!(matches!(app.screen, Screen::Crypttab { .. }));
    app.cache_insert("a".into(), lazy_report("a"), 1);
    app.cache_insert("b".into(), lazy_report("b"), 2);
    press(&mut app, KeyCode::Char('s'));
    assert!(
        app.inspect_cache.is_empty(),
        "entries can be renamed, so a save clears all"
    );
}

#[test]
fn browse_mount_opens_picker_navigates_and_returns() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            crate::backend::CommandOutput::ok("  type: LUKS2\n  device: /dev/sda1\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let mut fs = FakeFs::new().with_mapper("data").with_block("/dev/sda1");
    fs.dirs.insert(
        "/data".into(),
        vec!["sub".into(), "file.txt".into(), ".hidden".into()],
    );
    fs.dirs.insert("/data/sub".into(), vec!["inner.txt".into()]);
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.mounts = vec![crate::model::MountPoint {
        target: "/data".into(),
        source: "/dev/mapper/data".into(),
        fstype: Some("ext4".into()),
        options: None,
        label: None,
        uuid: None,
        df: None,
        capacity_key: Some("fs:8:1".into()),
        fsroot: None,
        stack: Vec::new(),
        stack_nodes: Vec::new(),
    }];
    app.devices = vec![device.clone()];
    app.selected = 0;
    app.screen = Screen::Inspect {
        report: Box::new(crate::model::InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: vec![crate::model::FstabRef {
                spec: "UUID=fs-1".into(),
                target: "/mnt/other".into(),
                fstype: "ext4".into(),
                options: "defaults".into(),
            }],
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
    // `o` is no longer bound; it does nothing on a mount row.
    if let Screen::Inspect { selected, .. } = &mut app.screen {
        *selected = RowKey::Fstab {
            target: "/mnt/other".into(),
        };
    }
    press(&mut app, KeyCode::Char('o'));
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "o on fstab: {:?}",
        app.screen
    );
    if let Screen::Inspect { selected, .. } = &mut app.screen {
        *selected = RowKey::Mount {
            target: "/data".into(),
        };
    }
    press(&mut app, KeyCode::Char('o'));
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "o on mount row should be a no-op: {:?}",
        app.screen
    );
    press(&mut app, KeyCode::Enter);
    let browse_cwd = |app: &App| match &app.screen {
        Screen::Browse { picker, .. } => picker.cwd.clone(),
        other => panic!("expected browse, got {other:?}"),
    };
    assert!(
        matches!(&app.screen, Screen::Browse { title, .. } if title == "Browse /data"),
        "{:?}",
        app.screen
    );
    assert_eq!(browse_cwd(&app), std::path::PathBuf::from("/data"));
    // Down to `sub`, Enter into it; `h` goes back up (not help).
    press(&mut app, KeyCode::Char('j'));
    press(&mut app, KeyCode::Enter);
    assert_eq!(browse_cwd(&app), std::path::PathBuf::from("/data/sub"));
    press(&mut app, KeyCode::Char('h'));
    assert!(
        matches!(app.screen, Screen::Browse { .. }),
        "h: {:?}",
        app.screen
    );
    assert_eq!(browse_cwd(&app), std::path::PathBuf::from("/data"));
    // Hidden toggle and live filter work in browse.
    press(&mut app, KeyCode::Char('.'));
    assert!(matches!(&app.screen, Screen::Browse { picker, .. } if picker.show_hidden));
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::Char('i'));
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(&app.screen, Screen::Browse { picker, .. } if picker.filter == "fi"),
        "{:?}",
        app.screen
    );
    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "Esc: {:?}",
        app.screen
    );
}

#[test]
fn available_row_opens_picker_and_mounts_chosen_dir() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    runner.on("mount", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            crate::backend::CommandOutput::ok("  type: LUKS2\n  device: /dev/sda1\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_mapper("data").with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    app.devices = vec![device.clone()];
    app.selected = 0;
    app.screen = Screen::Inspect {
        report: Box::new(crate::model::InspectReport {
            device,
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: None,
            available: vec![crate::model::AvailableMount {
                source: "/dev/vg0/home".into(),
                fstype: Some("ext4".into()),
                uuid: None,
                label: None,
                size: Some("50G".into()),
            }],
            header_backup: None,
            container_file: None,
        }),
        device_key: "data".into(),
        selected: RowKey::Available {
            source: "/dev/vg0/home".into(),
        },
        collapsed: Default::default(),
        loading: false,
    };
    // Enter on the available row opens the mount-target picker.
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(&app.screen, Screen::Browse { title, mount_source, .. }
            if title == "Mount /dev/vg0/home"
                && mount_source.as_deref() == Some("/dev/vg0/home")),
        "{:?}",
        app.screen
    );
    // Choosing the current (/mnt) directory mounts the LV there.
    press(&mut app, KeyCode::Char('x'));
    let mount_calls = runner.calls_for("mount");
    assert_eq!(mount_calls.len(), 1, "{mount_calls:?}");
    assert_eq!(
        mount_calls[0].args,
        vec!["--", "/dev/vg0/home", "/mnt"],
        "{mount_calls:?}"
    );
    // Success returns straight to Inspect (not back into the picker)
    // with the mount result on the status line.
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "expected inspect after successful mount, got {:?}",
        app.screen
    );
    assert!(
        app.status
            .as_ref()
            .map(|s| s.title.as_str())
            .is_some_and(|title| title.contains("mounted '/mnt' from /dev/vg0/home")),
        "status: {:?}",
        app.status.as_ref().map(|s| &s.title)
    );
}

#[test]
fn inspect_destructive_row_keys_open_typed_flows() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.mapper = Some("data".into());
    device.open = OpenState::Opened;
    device.header = HeaderProbe::Valid(luks_header(2, Some("data"), None));
    device.format = crate::model::VolumeFormat::Luks2;
    app.devices = vec![device.clone()];
    app.selected = 0;
    let report = crate::model::InspectReport {
        device,
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let original_report = report.clone();
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };
    // Enter on the Overview header folds, never runs a destructive action.
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "{:?}",
        app.screen
    );
    press(&mut app, KeyCode::Enter);
    // w is no longer on the Overview header (wipe lives on the Keys screen).
    press(&mut app, KeyCode::Char('w'));
    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "w should be no-op on Overview: {:?}",
        app.screen
    );
    // R opens its existing (typed-confirmation) form from the Volume header.
    app.screen = Screen::Inspect {
        report: Box::new(original_report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::VolumeHeader),
        collapsed: Default::default(),
        loading: false,
    };
    press(&mut app, KeyCode::Char('R'));
    assert!(matches!(app.screen, Screen::Form(_)), "R: {:?}", app.screen);
}

fn luks_inspect_report(name: &str, slots: &[u32]) -> crate::model::InspectReport {
    let mut device = test_device(None);
    device.key = name.into();
    device.name = name.into();
    device.mapper = Some(name.into());
    device.open = OpenState::Opened;
    device.format = crate::model::VolumeFormat::Luks2;
    let mut header = luks_header(2, Some(name), None);
    header.keyslots = slots
        .iter()
        .map(|id| crate::model::KeySlot {
            id: *id,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: Some(1000),
            memory_kib: Some(1024),
            threads: Some(4),
        })
        .collect();
    device.header = HeaderProbe::Valid(header);
    crate::model::InspectReport {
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

#[test]
fn inspect_enter_on_keyslot_row_opens_prefilled_change_key_form() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let report = luks_inspect_report("data", &[0, 1]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::KeySlot(1),
        collapsed: Default::default(),
        loading: false,
    };
    app.back_stack = vec![Screen::Main];

    press(&mut app, KeyCode::Enter);

    let Screen::Form(form) = &app.screen else {
        panic!("expected Form, got {:?}", app.screen);
    };
    assert!(matches!(
        &form.purpose,
        FormPurpose::ChangeKey { device } if device == "data"
    ));
    assert_eq!(form.value_by_label("slot (empty = auto)"), "1");
    assert_eq!(form.value_by_label("current source"), "passphrase");
    assert!(form.fields.iter().any(|f| f.label == "current passphrase"));
    assert!(!form.fields.iter().any(|f| f.label == "old password"));
}

#[test]
fn inspect_escape_from_keyslot_edit_returns_to_inspect() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let report = luks_inspect_report("data", &[0, 1]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::KeySlot(1),
        collapsed: Default::default(),
        loading: false,
    };
    app.back_stack = vec![Screen::Main];

    press(&mut app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Form(_)), "{:?}", app.screen);
    press(&mut app, KeyCode::Esc);

    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "{:?}",
        app.screen
    );
    assert!(matches!(app.back_stack.as_slice(), [Screen::Main]));
}

fn inspect_report_with_token(kind: &str, keyslots: &[u32]) -> crate::model::InspectReport {
    let mut report = luks_inspect_report("data", &[0, 1]);
    if let crate::model::HeaderProbe::Valid(header) = &mut report.device.header {
        header.tokens.push(crate::model::LuksToken {
            id: 0,
            kind: kind.into(),
            keyslots: keyslots.to_vec(),
            metadata: Default::default(),
        });
    }
    report
}

#[test]
fn inspect_enter_on_token_row_shows_handler_fields_without_leaking_secrets() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    let long_salt = "A".repeat(80);
    let long_key = "B".repeat(80);
    let long_blob = "C".repeat(80);
    runner.on("cryptsetup", move |args, _| {
        if args.iter().any(|arg| arg == "--dump-json-metadata") {
            crate::backend::CommandOutput::ok(
                serde_json::json!({
                    "tokens": {"0": {
                        "type": "systemd-tpm2",
                        "keyslots": ["1"],
                        "tpm2-pin": true,
                        "tpm2_pcrlock": true,
                        "tpm2_salt": long_salt,
                        "tpm2-blob": [long_blob],
                        "pkcs11-key": long_key,
                        "fido2-pin": "1234",
                        "fido2-pin-retries": 3,
                    }}
                })
                .to_string(),
            )
        } else {
            crate::backend::CommandOutput::ok("LUKS2 header:\n  Version: 2\n  UUID: uuid\n")
        }
    });
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Inspect {
        report: Box::new(inspect_report_with_token("systemd-tpm2", &[1])),
        device_key: "data".into(),
        selected: RowKey::Token(0),
        collapsed: Default::default(),
        loading: false,
    };
    app.back_stack = vec![Screen::Main];

    press(&mut app, KeyCode::Enter);

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected the token dialog, got {:?}", app.screen);
    };
    assert_eq!(title, "Token 0");
    for needle in [
        "type    : systemd-tpm2",
        "keyslots: 1",
        "TPM2 PIN: yes",
        "TPM2 PCR lock: yes",
        "TPM2 salt: AAAAAAAAAAAAAAAA… (80 chars)",
        "TPM2 blob: CCCCCCCCCCCCCCCC… (80 chars)",
        "PKCS#11 key: BBBBBBBBBBBBBBBB… (80 chars)",
        "fido2-pin: <redacted>",
        "fido2-pin-retries: 3",
    ] {
        assert!(text.contains(needle), "missing {needle:?}:\n{text}");
    }
    assert!(!text.contains(&"A".repeat(80)), "{text}");
    assert!(!text.contains(&"B".repeat(80)), "{text}");
    assert!(!text.contains(&"C".repeat(80)), "{text}");
    assert!(!text.contains("1234"), "{text}");
}

#[test]
fn inspect_token_dialog_says_metadata_is_unavailable_without_a_json_dump() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|arg| arg == "--dump-json-metadata") {
            crate::backend::CommandOutput::fail(1, "unsupported")
        } else {
            crate::backend::CommandOutput::ok(
                "LUKS2 header:\n  Version:        2\n  UUID:           LUKS-UUID\n  Keyslots:\n    0: luks2\n\tPBKDF:      argon2id\n  Tokens:\n    0: systemd-fido2\n\tKeyslot:    0\n",
            )
        }
    });
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Inspect {
        report: Box::new(inspect_report_with_token("systemd-fido2", &[0])),
        device_key: "data".into(),
        selected: RowKey::Token(0),
        collapsed: Default::default(),
        loading: false,
    };
    app.back_stack = vec![Screen::Main];

    press(&mut app, KeyCode::Enter);

    let Screen::Message { text, .. } = &app.screen else {
        panic!("expected the token dialog, got {:?}", app.screen);
    };
    assert!(text.contains("metadata: unavailable"), "{text}");
}

#[test]
fn inspect_c_on_keyslots_header_opens_add_key_form() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let report = luks_inspect_report("data", &[0, 1]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::KeySlots),
        collapsed: Default::default(),
        loading: false,
    };

    press(&mut app, KeyCode::Char('c'));

    let Screen::Form(form) = &app.screen else {
        panic!("expected Form, got {:?}", app.screen);
    };
    assert!(matches!(
        &form.purpose,
        FormPurpose::AddKey { device, .. } if device == "data"
    ));
}

#[test]
fn inspect_r_on_keyslot_row_opens_remove_key_form() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let report = luks_inspect_report("data", &[0, 1]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::KeySlot(1),
        collapsed: Default::default(),
        loading: false,
    };

    press(&mut app, KeyCode::Char('r'));

    let Screen::Form(form) = &app.screen else {
        panic!("expected Form, got {:?}", app.screen);
    };
    assert!(matches!(
        &form.purpose,
        FormPurpose::RemoveKey { device, slot: 1, .. } if device == "data"
    ));
}

#[test]
fn inspect_r_on_last_keyslot_row_refuses_without_form() {
    use crate::inspect_view::RowKey;
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let report = luks_inspect_report("data", &[0]);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::KeySlot(0),
        collapsed: Default::default(),
        loading: false,
    };

    press(&mut app, KeyCode::Char('r'));

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected Message, got {:?}", app.screen);
    };
    assert_eq!(title, "refusing to remove the last key");
    assert_eq!(
        text,
        "This is the only usable key slot. Create another key first."
    );
}

#[test]
fn keys_screen_r_opens_the_restore_form_without_a_parsed_header() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Keys {
        device: "data".into(),
        header: None,
        selected: 0,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };

    press(&mut app, KeyCode::Char('R'));

    let Screen::Form(form) = &app.screen else {
        panic!("expected restore form, got {:?}", app.screen);
    };
    assert!(matches!(
        &form.purpose,
        FormPurpose::HeaderRestore { device } if device == "data"
    ));
}

#[test]
fn keys_screen_r_refuses_while_reencrypting() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    let mut header = luks_header(2, None, None);
    header.requirements = vec!["online-reencrypt".into()];
    device.header = HeaderProbe::Valid(header);
    app.devices = vec![device];
    app.screen = Screen::Keys {
        device: "data".into(),
        header: None,
        selected: 0,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };

    press(&mut app, KeyCode::Char('R'));

    let Screen::Message { title, text } = &app.screen else {
        panic!("expected a guard message, got {:?}", app.screen);
    };
    assert_eq!(title, "reencryption in progress");
    assert!(
        text.contains("Resume it before restoring a header."),
        "{text}"
    );
}

#[test]
fn keys_screen_refresh_replaces_the_header_snapshot_after_restore() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.header = HeaderProbe::Valid(luks_header(2, None, None));
    app.devices = vec![device];
    let mut screen = Screen::Keys {
        device: "data".into(),
        header: None,
        selected: 5,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };

    app.refresh_keys_screen(&mut screen);

    let Screen::Keys {
        header,
        selected,
        backup_check,
        ..
    } = &screen
    else {
        panic!("expected keys screen");
    };
    assert!(header.is_some(), "header snapshot was not refreshed");
    assert_eq!(*selected, 0);
    assert!(backup_check.is_none());
}

#[test]
fn keys_screen_r_with_empty_keyslots_is_noop() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Keys {
        device: "data".into(),
        header: Some(luks_header(2, Some("data"), None)),
        selected: 0,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };

    press(&mut app, KeyCode::Char('r'));

    assert!(
        matches!(app.screen, Screen::Keys { .. }),
        "r with no slots should be a no-op, got {:?}",
        app.screen
    );
}

#[test]
fn keys_screen_r_with_no_header_is_noop() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Keys {
        device: "data".into(),
        header: None,
        selected: 0,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };

    press(&mut app, KeyCode::Char('r'));

    assert!(
        matches!(app.screen, Screen::Keys { ref header, .. } if header.is_none()),
        "r with no header should be a no-op, got {:?}",
        app.screen
    );
}

#[test]
fn inspect_r_on_non_slot_row_still_refreshes() {
    use crate::inspect_view::{RowKey, SectionId};
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_mapper("data");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let report = luks_inspect_report("data", &[0, 1]);
    install_probe(&mut app);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: RowKey::Section(SectionId::Overview),
        collapsed: Default::default(),
        loading: false,
    };

    press(&mut app, KeyCode::Char('r'));

    assert!(
        matches!(app.screen, Screen::Inspect { .. }),
        "{:?}",
        app.screen
    );
    assert!(
        app.inspect_probe.as_ref().unwrap().pending.is_some(),
        "r on a non-slot row should queue a refresh"
    );
}

// ---------------------------------------------------------------------------
// Format wizard
// ---------------------------------------------------------------------------

fn format_targets_lsblk(runner: &MockRunner, rows: &str) {
    let rows = rows.to_string();
    runner.on("lsblk", move |args, _| {
        if args.iter().any(|arg| arg == "NAME,SIZE,TYPE,PKNAME") {
            crate::backend::CommandOutput::ok(rows.clone())
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
}

fn format_mount_source(runner: &MockRunner, source: &str, mount: &str) {
    let source = source.to_string();
    let mount = mount.to_string();
    runner.on("findmnt", move |args, _| {
        if args.iter().any(|arg| arg == &source) {
            crate::backend::CommandOutput::ok(format!("{mount}\n"))
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
}

fn format_identity_lsblk(runner: &MockRunner, path: &str, fstype: &str, label: &str, uuid: &str) {
    let path = path.to_string();
    let fstype = fstype.to_string();
    let label = label.to_string();
    let uuid = uuid.to_string();
    runner.on("lsblk", move |args, _| {
        if args.iter().any(|arg| arg == &path) {
            let field = args
                .iter()
                .find(|arg| matches!(arg.as_str(), "FSTYPE" | "LABEL" | "UUID"));
            match field.map(String::as_str) {
                Some("FSTYPE") => crate::backend::CommandOutput::ok(format!("{fstype}\n")),
                Some("LABEL") if !label.is_empty() => {
                    crate::backend::CommandOutput::ok(format!("{label}\n"))
                }
                Some("UUID") if !uuid.is_empty() => {
                    crate::backend::CommandOutput::ok(format!("{uuid}\n"))
                }
                _ => crate::backend::CommandOutput::ok(""),
            }
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
}

fn format_disk_state() -> FormatState {
    FormatState {
        targets: vec![
            crate::app::format::TargetRow {
                target: crate::app::format::FormatTarget::Block {
                    path: "/dev/sda".into(),
                    kind: crate::app::format::BlockKind::Disk,
                },
                size: Some("32G".into()),
                identity: Some("gpt".into()),
                warnings: Vec::new(),
                probed: false,
                pkname: None,
            },
            crate::app::format::TargetRow {
                target: crate::app::format::FormatTarget::Block {
                    path: "/dev/sda1".into(),
                    kind: crate::app::format::BlockKind::Partition,
                },
                size: Some("32G".into()),
                identity: Some("ext4".into()),
                warnings: Vec::new(),
                probed: true,
                pkname: Some("sda".into()),
            },
            crate::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults("/dev/sda", LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(crate::app::format::FormatTarget::Block {
            path: "/dev/sda".into(),
            kind: crate::app::format::BlockKind::Disk,
        }),
    }
}

fn fill_field(form: &mut Form, label: &str, value: &str) {
    form.fields
        .iter_mut()
        .find(|field| field.label == label)
        .unwrap_or_else(|| panic!("missing field {label:?}"))
        .value = value.to_string();
}

#[test]
fn format_preselects_closed_volume_container() {
    let runner = MockRunner::new();
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.container = Some("/dev/sda1".into());
    device.device_path = None;
    device.open = crate::model::OpenState::Closed;
    app.devices = vec![device];
    app.selected = 0;
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    let Screen::Format(state) = &app.screen else {
        panic!("expected format, got {:?}", app.screen);
    };
    assert_eq!(
        state.selected_row().unwrap().target.display_path(),
        "/dev/sda1"
    );
}

#[test]
fn format_does_not_preselect_an_opened_mapper_and_shows_a_note() {
    let runner = MockRunner::new();
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut device = test_device(None);
    device.open = crate::model::OpenState::Opened;
    device.mapper = Some("data".into());
    app.devices = vec![device];
    app.selected = 0;
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    let Screen::Format(state) = &app.screen else {
        panic!("expected format, got {:?}", app.screen);
    };
    assert_ne!(
        state.selected_row().unwrap().target.display_path(),
        "/dev/sda1"
    );
    assert!(
        state
            .error
            .as_deref()
            .is_some_and(|note| note.contains("Opened mapper")),
        "{:?}",
        state.error
    );
}

#[test]
fn format_disk_probe_surfaces_a_mounted_child_guard() {
    let runner = MockRunner::new();
    format_mount_source(&runner, "/dev/sda1", "/boot");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut state = format_disk_state();

    app.probe_format_target(&mut state);
    let warnings = &state.targets[0].warnings;
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("/dev/sda1: mounted at /boot")),
        "{warnings:?}"
    );
}

#[test]
fn format_disk_child_paths_are_pkname_authoritative() {
    fn row(path: &str, pkname: Option<&str>) -> crate::app::format::TargetRow {
        crate::app::format::TargetRow {
            target: crate::app::format::FormatTarget::Block {
                path: path.into(),
                kind: crate::app::format::BlockKind::Partition,
            },
            size: None,
            identity: None,
            warnings: Vec::new(),
            probed: false,
            pkname: pkname.map(str::to_string),
        }
    }
    let rows = vec![
        row("/dev/nvme0n1p1", Some("nvme0n1")),
        row("/dev/nvme0n11p1", Some("nvme0n11")),
        row("/dev/sda1", Some("sda")),
        row("/dev/sdaa1", Some("sdaa")),
        row("/dev/sdb1", None),
    ];
    assert_eq!(
        crate::app::format::disk_child_paths("/dev/nvme0n1", &rows),
        ["/dev/nvme0n1p1"]
    );
    assert_eq!(
        crate::app::format::disk_child_paths("/dev/sda", &rows),
        ["/dev/sda1"]
    );
    // PKNAME-less rows still match by partition suffix.
    assert_eq!(
        crate::app::format::disk_child_paths("/dev/sdb", &rows),
        ["/dev/sdb1"]
    );
}

#[test]
fn format_disk_confirm_summarizes_target_children_guards_and_plan() {
    let runner = MockRunner::new();
    format_mount_source(&runner, "/dev/sda1", "/boot");
    format_identity_lsblk(&runner, "/dev/sda1", "ext4", "", "child-uuid");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut state = format_disk_state();
    app.probe_format_target(&mut state);
    state.targets[0].identity = Some("gpt".into());
    // The child row was never probed: the confirmation probes it itself.
    state.targets[1].identity = None;
    state.targets[1].probed = false;
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    fill_field(form, "key file", "/tmp/format.key");
    press(&mut app, KeyCode::Enter);

    let Screen::Confirm { text, action, .. } = &app.screen else {
        panic!("expected confirmation, got {:?}", app.screen);
    };
    for expected in [
        "Target: /dev/sda (disk)",
        "Size: 32G",
        "Identity: gpt",
        "contains /dev/sda1  32G  ext4 uuid=child-uuid",
        "⚠ /dev/sda1: mounted at /boot",
        "This DESTROYS every header and key slot on the target.",
        "cryptsetup luksFormat",
        "Type 'sda' to confirm (override guards).",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    let ConfirmAction::Format {
        expected_token,
        guard_reasons,
        ..
    } = action
    else {
        panic!("expected format action");
    };
    assert_eq!(expected_token.as_deref(), Some("sda"));
    assert!(!guard_reasons.is_empty());
}

#[test]
fn format_guarded_target_rejects_format_token_and_accepts_target_name() {
    let runner = MockRunner::new();
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    format_mount_source(&runner, "/dev/sda1", "/boot");
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut state = format_disk_state();
    app.probe_format_target(&mut state);
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form");
    };
    fill_field(form, "key file", "/tmp/format.key");
    press(&mut app, KeyCode::Enter);
    let Screen::Confirm { action, .. } = &app.screen else {
        panic!("expected confirmation, got {:?}", app.screen);
    };
    let action = action.clone();
    if let Screen::Confirm { typed, .. } = &mut app.screen {
        *typed = "FORMAT".into();
    }
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.screen, Screen::Message { .. }),
        "{:?}",
        app.screen
    );
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| !call.args.iter().any(|arg| arg == "luksFormat")),
        "cryptsetup ran without the guard override"
    );

    let result = app.run_confirmed(action, "sda").unwrap();
    assert!(matches!(result, Screen::Form(_)), "{result:?}");
    assert!(runner
        .calls_for("cryptsetup")
        .iter()
        .any(|call| call.args.iter().any(|arg| arg == "luksFormat")));
}

fn install_format_probe<'a>(
    app: &mut App<'a>,
) -> (
    std::sync::mpsc::Receiver<crate::app::FormatProbeJob<'a>>,
    std::sync::mpsc::Sender<crate::app::FormatProbeResult>,
) {
    let (request_tx, request_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    app.format_probe = Some(crate::app::FormatProbe {
        in_flight: None,
        queued: None,
        request_tx,
        result_rx,
    });
    (request_rx, result_tx)
}

fn format_probe_state(rows: usize) -> FormatState {
    let mut targets: Vec<crate::app::format::TargetRow> = (0..rows)
        .map(|i| crate::app::format::TargetRow {
            target: crate::app::format::FormatTarget::Block {
                path: format!("/dev/sd{}", (b'a' + i as u8) as char),
                kind: crate::app::format::BlockKind::Partition,
            },
            size: Some("1G".into()),
            identity: None,
            warnings: Vec::new(),
            probed: false,
            pkname: None,
        })
        .collect();
    targets.push(crate::app::format::TargetRow::file_picker());
    FormatState {
        targets,
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults("/dev/sda", LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(crate::app::format::FormatTarget::Block {
            path: "/dev/sda".into(),
            kind: crate::app::format::BlockKind::Partition,
        }),
    }
}

#[test]
fn format_down_queues_instead_of_blocking() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let labels = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let labels2 = labels.clone();
    app.progress = Some(Box::new(move |label: &str, _| {
        if !label.is_empty() {
            labels2.lock().unwrap().push(label.to_string());
        }
    }));
    let (jobs, _results) = install_format_probe(&mut app);
    let mut state = format_probe_state(3);
    state.targets[0].probed = true;
    state.targets[0].identity = Some("ext4".into());
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::Down);

    let Screen::Format(state) = &app.screen else {
        panic!("expected format screen");
    };
    assert_eq!(state.selected, 1);
    assert!(!state.targets[1].probed);
    let job = jobs.try_recv().expect("queued probe job");
    assert_eq!(job.request.target.display_path(), "/dev/sdb");
    assert!(jobs.try_recv().is_err(), "only one job should be queued");
    assert!(
        labels.lock().unwrap().is_empty(),
        "navigation must not emit progress labels: {:?}",
        labels.lock().unwrap()
    );
}

#[test]
fn format_probe_coalesces_to_the_latest_selection() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (jobs, _results) = install_format_probe(&mut app);
    let state = format_probe_state(5);
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);

    let first = jobs.try_recv().expect("first in-flight job");
    assert_eq!(first.request.target.display_path(), "/dev/sdb");
    assert!(jobs.try_recv().is_err(), "middle rows must not be sent");

    let queued = app
        .format_probe
        .as_ref()
        .and_then(|probe| probe.queued.as_ref())
        .expect("latest request queued");
    assert_eq!(queued.target.display_path(), "/dev/sdd");
}

#[test]
fn format_probe_result_fills_the_row() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (_jobs, _results) = install_format_probe(&mut app);
    let state = format_probe_state(2);
    let target = state.targets[0].target.clone();
    app.screen = Screen::Format(state);
    app.format_probe.as_mut().unwrap().in_flight = Some(crate::app::FormatProbeRequest {
        target: target.clone(),
        child_paths: Vec::new(),
        generation: 7,
    });

    let changed = app.apply_format_probe_result(crate::app::FormatProbeResult {
        target,
        generation: 7,
        identity: Some("ext4".into()),
        warnings: vec!["mounted".into()],
    });

    assert!(changed);
    let Screen::Format(state) = &app.screen else {
        panic!("expected format screen");
    };
    assert!(state.targets[0].probed);
    assert_eq!(state.targets[0].identity.as_deref(), Some("ext4"));
    assert_eq!(state.targets[0].warnings, vec!["mounted".to_string()]);
    assert!(app.format_probe.as_ref().unwrap().in_flight.is_none());
}

#[test]
fn format_probe_result_updates_parked_copies() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (_jobs, _results) = install_format_probe(&mut app);

    let mut state = format_probe_state(2);
    state.targets[0].probed = false;
    let target = state.targets[0].target.clone();
    let parked = state.clone();
    app.back_stack.push(Screen::Format(parked));
    app.screen = Screen::Form(Form::new(
        "Format options",
        FormPurpose::FormatOptions {
            state: Box::new(state),
            parked: Vec::new(),
        },
        vec![],
    ));
    app.format_probe.as_mut().unwrap().in_flight = Some(crate::app::FormatProbeRequest {
        target: target.clone(),
        child_paths: Vec::new(),
        generation: 1,
    });

    let changed = app.apply_format_probe_result(crate::app::FormatProbeResult {
        target,
        generation: 1,
        identity: Some("vfat".into()),
        warnings: vec!["warn".into()],
    });
    assert!(changed);

    let Screen::Form(form) = &app.screen else {
        panic!("expected form");
    };
    let FormPurpose::FormatOptions { state, .. } = &form.purpose else {
        panic!("expected format options");
    };
    assert_eq!(state.targets[0].identity.as_deref(), Some("vfat"));
    let Screen::Format(parked) = app.back_stack.last().unwrap() else {
        panic!("expected parked format");
    };
    assert_eq!(parked.targets[0].identity.as_deref(), Some("vfat"));
}

#[test]
fn format_probe_stale_result_is_ignored() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (_jobs, _results) = install_format_probe(&mut app);
    let state = format_probe_state(2);
    let target = state.targets[0].target.clone();
    let other = state.targets[1].target.clone();
    app.screen = Screen::Format(state);
    app.format_probe.as_mut().unwrap().in_flight = Some(crate::app::FormatProbeRequest {
        target: target.clone(),
        child_paths: Vec::new(),
        generation: 2,
    });

    assert!(
        !app.apply_format_probe_result(crate::app::FormatProbeResult {
            target: other,
            generation: 2,
            identity: Some("xfs".into()),
            warnings: vec![],
        })
    );
    assert!(
        !app.apply_format_probe_result(crate::app::FormatProbeResult {
            target,
            generation: 1,
            identity: Some("xfs".into()),
            warnings: vec![],
        })
    );

    let Screen::Format(state) = &app.screen else {
        panic!("expected format");
    };
    assert!(!state.targets[0].probed);
    assert!(app.format_probe.as_ref().unwrap().in_flight.is_some());
}

#[test]
fn format_probe_result_promotes_the_queued_request() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (jobs, _results) = install_format_probe(&mut app);
    let state = format_probe_state(3);
    let t0 = state.targets[0].target.clone();
    let t2 = state.targets[2].target.clone();
    app.screen = Screen::Format(state);
    {
        let probe = app.format_probe.as_mut().unwrap();
        probe.in_flight = Some(crate::app::FormatProbeRequest {
            target: t0.clone(),
            child_paths: Vec::new(),
            generation: 1,
        });
        probe.queued = Some(crate::app::FormatProbeRequest {
            target: t2.clone(),
            child_paths: Vec::new(),
            generation: 2,
        });
    }

    let changed = app.apply_format_probe_result(crate::app::FormatProbeResult {
        target: t0,
        generation: 1,
        identity: None,
        warnings: vec![],
    });
    assert!(changed);

    let promoted = jobs.try_recv().expect("queued request promoted");
    assert_eq!(promoted.request.target, t2);
    let probe = app.format_probe.as_ref().unwrap();
    assert_eq!(
        probe.in_flight.as_ref().unwrap().target.display_path(),
        "/dev/sdc"
    );
    assert!(probe.queued.is_none());
}

#[test]
fn format_probe_result_for_closed_wizard_is_dropped() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (jobs, _results) = install_format_probe(&mut app);
    let state = format_probe_state(2);
    let t0 = state.targets[0].target.clone();
    let t1 = state.targets[1].target.clone();
    app.screen = Screen::Main;
    {
        let probe = app.format_probe.as_mut().unwrap();
        probe.in_flight = Some(crate::app::FormatProbeRequest {
            target: t0.clone(),
            child_paths: Vec::new(),
            generation: 1,
        });
        probe.queued = Some(crate::app::FormatProbeRequest {
            target: t1,
            child_paths: Vec::new(),
            generation: 2,
        });
    }

    let changed = app.apply_format_probe_result(crate::app::FormatProbeResult {
        target: t0,
        generation: 1,
        identity: Some("ext4".into()),
        warnings: vec![],
    });
    assert!(!changed);
    assert!(jobs.try_recv().is_err());
    let probe = app.format_probe.as_ref().unwrap();
    assert!(probe.in_flight.is_none());
    assert!(probe.queued.is_none());
}

#[test]
fn format_probing_row_shows_marker() {
    fn rendered(terminal: &ratatui::Terminal<ratatui::backend::TestBackend>) -> String {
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

    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (_jobs, _results) = install_format_probe(&mut app);
    let mut state = format_probe_state(2);
    state.selected = 1;
    let target = state.targets[1].target.clone();
    app.screen = Screen::Format(state);
    app.format_probe.as_mut().unwrap().in_flight = Some(crate::app::FormatProbeRequest {
        target: target.clone(),
        child_paths: Vec::new(),
        generation: 1,
    });

    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 30)).unwrap();
    terminal
        .draw(|frame| crate::render::render(frame, &app))
        .unwrap();
    let probing = rendered(&terminal);
    assert!(probing.contains('⟳'), "{probing}");

    let changed = app.apply_format_probe_result(crate::app::FormatProbeResult {
        target,
        generation: 1,
        identity: Some("ext4".into()),
        warnings: vec![],
    });
    assert!(changed);
    terminal
        .draw(|frame| crate::render::render(frame, &app))
        .unwrap();
    let probed = rendered(&terminal);
    assert!(!probed.contains('⟳'), "{probed}");
}

#[test]
fn format_jump_keys_clamp_and_move() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (_jobs, _results) = install_format_probe(&mut app);
    let mut state = format_probe_state(25);
    // mark all probed so navigation doesn't queue (keeps test simple)
    for row in &mut state.targets {
        row.probed = true;
    }
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::End);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        25
    );
    press(&mut app, KeyCode::Home);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        0
    );
    press(&mut app, KeyCode::PageDown);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        10
    );
    press(&mut app, KeyCode::PageDown);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        20
    );
    press(&mut app, KeyCode::PageDown);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        25
    );
    press(&mut app, KeyCode::PageUp);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        15
    );
    press(&mut app, KeyCode::PageUp);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        5
    );
    press(&mut app, KeyCode::PageUp);
    assert_eq!(
        match &app.screen {
            Screen::Format(s) => s.selected,
            _ => panic!(),
        },
        0
    );
}

#[test]
fn format_jump_keys_on_empty_list_are_safe() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let (_jobs, _results) = install_format_probe(&mut app);
    app.screen = Screen::Format(FormatState {
        targets: Vec::new(),
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults("", LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: None,
    });

    press(&mut app, KeyCode::PageDown);
    press(&mut app, KeyCode::PageUp);
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::End);
    let Screen::Format(state) = &app.screen else {
        panic!("expected format");
    };
    assert_eq!(state.selected, 0);
}

#[test]
fn format_guard_change_between_summary_and_execution_aborts() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let mounted = Arc::new(AtomicBool::new(true));
    let flag = mounted.clone();
    let runner = MockRunner::new();
    runner.on("findmnt", move |args, _| {
        if flag.load(Ordering::SeqCst) && args.iter().any(|arg| arg == "/dev/sda1") {
            crate::backend::CommandOutput::ok("/boot\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut state = format_disk_state();
    app.probe_format_target(&mut state);
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form");
    };
    fill_field(form, "key file", "/tmp/format.key");
    press(&mut app, KeyCode::Enter);
    let Screen::Confirm { action, .. } = &app.screen else {
        panic!("expected confirmation");
    };
    let action = action.clone();

    mounted.store(false, Ordering::SeqCst);
    let result = app.run_confirmed(action, "sda").unwrap();
    assert!(
        matches!(&result, Screen::Message { title, .. } if title.contains("format blocked")),
        "{result:?}"
    );
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| !call.args.iter().any(|arg| arg == "luksFormat")),
        "cryptsetup ran after guards changed"
    );
}

#[test]
fn format_existing_file_target_runs_and_never_changes_the_file_size() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("container.img");
    std::fs::write(&file, vec![7u8; 4096]).unwrap();
    let keyfile = dir.path().join("format.key");
    std::fs::write(&keyfile, b"key").unwrap();
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::Char('f'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected file picker, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    fill_field(form, "key file", &keyfile.to_string_lossy());
    press(&mut app, KeyCode::Enter);
    for ch in "FORMAT".chars() {
        press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Enter);

    assert!(matches!(app.screen, Screen::Form(_)), "{:?}", app.screen);
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 4096);
    let call = runner
        .calls_for("cryptsetup")
        .into_iter()
        .find(|call| call.args.iter().any(|arg| arg == "luksFormat"))
        .expect("luksFormat was not run");
    assert!(
        call.args
            .iter()
            .any(|arg| arg == &file.to_string_lossy().to_string()),
        "{:?}",
        call.args
    );
}

#[test]
fn format_picker_rejects_a_directory() {
    let runner = MockRunner::new();
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::Char('f'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected file picker");
    };
    form.fields[0].value = dir.path().to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &app.screen else {
        panic!("expected picker error form, got {:?}", app.screen);
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|e| e.contains("not a regular file")),
        "{:?}",
        form.error
    );
}

#[test]
fn format_file_attached_to_a_loop_device_is_guarded_in_probe_and_confirm() {
    let runner = MockRunner::new();
    runner.on("losetup", |args, _| {
        if args.first().map(String::as_str) == Some("-j") {
            crate::backend::CommandOutput::ok("/dev/loop0: []: (/tmp/container.img)\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("container.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let mut app = App::new(&ctx);
    let mut state = FormatState {
        targets: vec![
            crate::app::format::TargetRow {
                target: crate::app::format::FormatTarget::File {
                    path: file.clone(),
                    exists: true,
                    size_bytes: Some(4096),
                },
                size: Some("4.0K".into()),
                identity: None,
                warnings: Vec::new(),
                probed: false,
                pkname: None,
            },
            crate::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults(file.to_string_lossy(), LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(crate::app::format::FormatTarget::File {
            path: file.clone(),
            exists: true,
            size_bytes: Some(4096),
        }),
    };

    app.probe_format_target(&mut state);
    assert!(
        state.targets[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("attached to loop device /dev/loop0")),
        "{:?}",
        state.targets[0].warnings
    );

    app.screen = Screen::Format(state);
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form");
    };
    fill_field(form, "key file", "/tmp/format.key");
    press(&mut app, KeyCode::Enter);
    let Screen::Confirm { text, action, .. } = &app.screen else {
        panic!("expected confirmation, got {:?}", app.screen);
    };
    assert!(
        text.contains("attached to loop device /dev/loop0"),
        "{text}"
    );
    let ConfirmAction::Format { expected_token, .. } = action else {
        panic!("expected format action");
    };
    assert_eq!(expected_token.as_deref(), Some("container.img"));
}

#[test]
fn format_file_guard_flags_a_file_deleted_after_it_was_picked() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new();
    let dir = tempfile::tempdir().unwrap();

    // Picked with exists=true, but the file is actually gone and losetup
    // is unavailable: both must surface before any confirmation token.
    let missing = dir.path().join("gone.img");
    let target = crate::app::format::FormatTarget::File {
        path: missing,
        exists: true,
        size_bytes: Some(4096),
    };
    let reasons = crate::app::format::format_target_guard_reasons(&runner, &fs, &target, &[]);
    assert!(
        reasons.iter().any(|r| r.contains("does not exist")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("cannot check loop attachment")),
        "{reasons:?}"
    );

    // An existing file with a working losetup has no guard reasons.
    let present = dir.path().join("here.img");
    std::fs::write(&present, b"x").unwrap();
    runner.on_ok("losetup", "");
    let target = crate::app::format::FormatTarget::File {
        path: present,
        exists: true,
        size_bytes: Some(1),
    };
    let reasons = crate::app::format::format_target_guard_reasons(&runner, &fs, &target, &[]);
    assert!(reasons.is_empty(), "{reasons:?}");
}

fn format_action(
    app: &mut App<'_>,
    state: &FormatState,
    form: Form,
) -> (FormatOptions, Option<crate::app::form::SecretBytes>) {
    match app
        .submit_format_options(form, Box::new(state.clone()))
        .unwrap()
        .unwrap()
    {
        Screen::Confirm {
            action:
                ConfirmAction::Format {
                    options,
                    passphrase,
                    ..
                },
            ..
        } => (options, passphrase),
        other => panic!("expected format confirmation, got {other:?}"),
    }
}

#[test]
fn format_key_sources_are_mutually_exclusive() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    // Existing key file.
    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "key file", "/tmp/existing.key");
    let (options, passphrase) = format_action(&mut app, &state, form);
    assert_eq!(
        options.key_file.as_deref(),
        Some(std::path::Path::new("/tmp/existing.key"))
    );
    assert!(!options.create_key_file);
    assert!(passphrase.is_none());

    // Create key file.
    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_CREATE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "new keyfile", "/tmp/new.key");
    let (options, passphrase) = format_action(&mut app, &state, form);
    assert_eq!(
        options.key_file.as_deref(),
        Some(std::path::Path::new("/tmp/new.key"))
    );
    assert!(options.create_key_file);
    assert!(passphrase.is_none());

    // Passphrase.
    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    let (options, passphrase) = format_action(&mut app, &state, form);
    assert!(options.key_file.is_none());
    assert!(!options.create_key_file);
    assert_eq!(passphrase.unwrap().as_slice(), b"hunter2");
}

#[test]
fn format_wizard_proposes_a_generated_keyfile_path() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();
    let target = state.target.clone().unwrap();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == "key source")
        .unwrap();
    app.handle_form_key(&mut form, KeyEvent::new(KeyCode::Right, KeyModifiers::NONE))
        .unwrap();
    assert_eq!(
        form.value_by_label("key source"),
        crate::app::form::FORMAT_KEY_SOURCE_CREATE
    );
    assert_eq!(
        form.value_by_label("new keyfile"),
        available_generated_keyfile_path_in(&app.settings.keyfile_dir, &target.keyfile_name())
            .to_string_lossy()
    );
}

#[test]
fn format_passphrase_plan_uses_stdin_and_state_holds_no_secret() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();
    assert!(!format!("{state:?}").contains("hunter2"));

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    let Screen::Confirm { action, .. } = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap()
    else {
        panic!("expected confirmation");
    };
    let result = app.run_confirmed(action, "FORMAT").unwrap();
    assert!(matches!(result, Screen::Form(_)), "{result:?}");

    let call = runner
        .calls_for("cryptsetup")
        .into_iter()
        .find(|call| call.args.iter().any(|arg| arg == "luksFormat"))
        .expect("luksFormat was not run");
    assert!(
        call.args.iter().any(|arg| arg == "--key-file=-"),
        "{:?}",
        call.args
    );
    assert_eq!(call.stdin.as_deref(), Some(b"hunter2".as_slice()));
}

#[test]
fn format_advanced_expands_in_the_options_form_and_preserves_typed_values() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.title, "Format options");
    for label in [
        "memory (KiB)",
        "time cost (ms)",
        "parallel threads",
        "cipher",
        "key size (bits)",
        "subsystem",
    ] {
        assert!(
            form.fields.iter().any(|field| field.label == label),
            "missing {label}"
        );
    }
    fill_field(&mut form, "memory (KiB)", "2048");

    fill_field(&mut form, "advanced options", "no");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert!(!form
        .fields
        .iter()
        .any(|field| field.label == "memory (KiB)"));
    assert_eq!(form.value_by_label("key file"), "/tmp/format.key");

    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("memory (KiB)"), "2048");

    // Switching the key source keeps the advanced edits and never loses the
    // passphrase just because advanced was expanded or collapsed.
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    fill_field(&mut form, "advanced options", "no");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("passphrase"), "hunter2");
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("passphrase"), "hunter2");
    assert_eq!(form.value_by_label("memory (KiB)"), "2048");
}

#[test]
fn format_advanced_numeric_errors_stay_on_the_options_form() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "memory (KiB)", "nope");
    let screen = app
        .submit_format_options(form, Box::new(state.clone()))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error");
    };
    assert_eq!(form.title, "Format options");
    assert_eq!(
        form.error.as_deref(),
        Some("memory (KiB) must be a positive number")
    );

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "parallel threads", "999999999999");
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error");
    };
    assert_eq!(
        form.error.as_deref(),
        Some("parallel threads must be a positive number")
    );
}

#[test]
fn format_passphrase_survives_label_and_advanced_validation_errors() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    // An invalid advanced value must not cost the typed passphrase: the
    // error returns the live form for a retry.
    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "memory (KiB)", "nope");
    let screen = app
        .submit_format_options(form, Box::new(state.clone()))
        .unwrap()
        .unwrap();
    let Screen::Form(mut form) = screen else {
        panic!("expected options form error, got {screen:?}");
    };
    assert_eq!(form.title, "Format options");
    assert_eq!(
        form.error.as_deref(),
        Some("memory (KiB) must be a positive number")
    );
    assert_eq!(form.value_by_label("passphrase"), "hunter2");
    assert_eq!(form.value_by_label("repeat passphrase"), "hunter2");
    // The secret lives only in the live form's fields, never in a parked
    // (hidden-field) slot that could surface on the back stack.
    if let FormPurpose::FormatOptions { parked, .. } = &form.purpose {
        assert!(
            parked
                .iter()
                .all(|field| !field.secret && field.value != "hunter2"),
            "passphrase leaked into parked fields: {parked:?}"
        );
    } else {
        panic!("expected format options purpose");
    }

    // Fixing the advanced value and resubmitting the returned form reaches
    // the confirmation with the passphrase intact.
    fill_field(&mut form, "memory (KiB)", "2048");
    let (options, passphrase) = format_action(&mut app, &state, form);
    assert_eq!(
        options.pbkdf,
        crate::actions::FormatPbkdf::Argon2id {
            memory_kib: 2048,
            iter_time_ms: 2000,
            threads: 4,
        }
    );
    assert_eq!(
        passphrase.as_ref().map(|secret| secret.as_slice()),
        Some(b"hunter2".as_slice())
    );

    // A label validation error behaves the same way.
    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    fill_field(&mut form, "label", &"x".repeat(49));
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error, got {screen:?}");
    };
    assert_eq!(
        form.error.as_deref(),
        Some("label must be at most 48 bytes")
    );
    assert_eq!(form.value_by_label("passphrase"), "hunter2");
    assert_eq!(form.value_by_label("repeat passphrase"), "hunter2");
}

#[test]
fn format_benchmark_failure_keeps_the_typed_passphrase() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|arg| arg == "benchmark") {
            crate::backend::CommandOutput::fail(1, "benchmark boom")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    fill_field(
        &mut form,
        "pbkdf",
        crate::app::form::FORMAT_PBKDF_RECOMMENDED,
    );
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error, got {screen:?}");
    };
    assert_eq!(form.error.as_deref(), Some("cryptsetup benchmark failed"));
    assert_eq!(form.value_by_label("passphrase"), "hunter2");
    assert_eq!(form.value_by_label("repeat passphrase"), "hunter2");
}

#[test]
fn format_overlong_subsystem_is_a_form_error_and_keeps_the_passphrase() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "passphrase", "hunter2");
    fill_field(&mut form, "repeat passphrase", "hunter2");
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "subsystem", &"x".repeat(49));
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error, got {screen:?}");
    };
    assert_eq!(
        form.error.as_deref(),
        Some("subsystem must be at most 48 bytes")
    );
    assert_eq!(form.value_by_label("passphrase"), "hunter2");
}

#[test]
fn format_nonexistent_existing_keyfile_is_a_form_error() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "key file", "/tmp/no-such-volcrypt-key.key");
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|err| err.contains("does not exist")),
        "{:?}",
        form.error
    );
}

#[test]
fn format_advanced_values_land_in_the_confirm_plan() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "memory (KiB)", "2048");
    fill_field(&mut form, "time cost (ms)", "1500");
    fill_field(&mut form, "parallel threads", "2");
    fill_field(&mut form, "cipher", "aes-cbc-essiv:sha256");
    fill_field(&mut form, "key size (bits)", "256");
    fill_field(&mut form, "subsystem", "my-subsystem");

    let (options, _) = format_action(&mut app, &state, form);
    assert_eq!(
        options.pbkdf,
        crate::actions::FormatPbkdf::Argon2id {
            memory_kib: 2048,
            iter_time_ms: 1500,
            threads: 2,
        }
    );
    assert_eq!(options.cipher, "aes-cbc-essiv:sha256");
    assert_eq!(options.key_size, 256);
    assert_eq!(options.subsystem.as_deref(), Some("my-subsystem"));
}

#[test]
fn format_luks1_advanced_fields_expand_and_land_in_the_confirm_plan() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "version", "LUKS1");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.title, "Format options");
    for label in ["PBKDF2 iterations", "cipher", "key size (bits)"] {
        assert!(
            form.fields.iter().any(|field| field.label == label),
            "missing {label}"
        );
    }
    for label in [
        "memory (KiB)",
        "time cost (ms)",
        "parallel threads",
        "subsystem",
        "label",
    ] {
        assert!(
            !form.fields.iter().any(|field| field.label == label),
            "unexpected {label}"
        );
    }
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "PBKDF2 iterations", "250000");
    fill_field(&mut form, "cipher", "aes-cbc-essiv:sha256");
    fill_field(&mut form, "key size (bits)", "256");

    let (options, _) = format_action(&mut app, &state, form);
    assert_eq!(options.version, crate::actions::LuksVersion::Luks1);
    assert_eq!(
        options.pbkdf,
        crate::actions::FormatPbkdf::Pbkdf2 {
            iterations: 250_000
        }
    );
    assert_eq!(options.cipher, "aes-cbc-essiv:sha256");
    assert_eq!(options.key_size, 256);
    assert_eq!(options.subsystem, None);
    assert_eq!(options.label, None);
}

#[test]
fn format_luks1_advanced_numeric_errors_stay_on_the_options_form() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "version", "LUKS1");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "PBKDF2 iterations", "nope");
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form error, got {screen:?}");
    };
    assert_eq!(form.title, "Format options");
    assert_eq!(
        form.error.as_deref(),
        Some("PBKDF2 iterations must be a positive number")
    );
    assert_eq!(form.value_by_label("PBKDF2 iterations"), "nope");
}

#[test]
fn format_version_toggle_with_advanced_expanded_preserves_typed_values() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "memory (KiB)", "2048");
    fill_field(&mut form, "time cost (ms)", "1500");
    fill_field(&mut form, "parallel threads", "2");
    fill_field(&mut form, "cipher", "aes-luks2-cipher");
    fill_field(&mut form, "key size (bits)", "256");
    fill_field(&mut form, "subsystem", "my-subsystem");

    // LUKS2 -> LUKS1: Argon2/subsystem values park; shared fields survive.
    fill_field(&mut form, "version", "LUKS1");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert!(!form
        .fields
        .iter()
        .any(|field| field.label == "memory (KiB)"));
    assert!(!form.fields.iter().any(|field| field.label == "subsystem"));
    assert_eq!(form.value_by_label("cipher"), "aes-luks2-cipher");
    assert_eq!(form.value_by_label("key size (bits)"), "256");
    assert_eq!(form.value_by_label("key file"), "/tmp/format.key");
    fill_field(&mut form, "PBKDF2 iterations", "250000");
    fill_field(&mut form, "cipher", "aes-luks1-cipher");

    // LUKS1 -> LUKS2: the typed LUKS2 values are restored.
    fill_field(&mut form, "version", "LUKS2");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("memory (KiB)"), "2048");
    assert_eq!(form.value_by_label("time cost (ms)"), "1500");
    assert_eq!(form.value_by_label("parallel threads"), "2");
    assert_eq!(form.value_by_label("subsystem"), "my-subsystem");
    assert_eq!(form.value_by_label("cipher"), "aes-luks1-cipher");
    assert_eq!(form.value_by_label("key size (bits)"), "256");
    assert!(!form
        .fields
        .iter()
        .any(|field| field.label == "PBKDF2 iterations"));

    // LUKS2 -> LUKS1 again: the typed iterations are restored too.
    fill_field(&mut form, "version", "LUKS1");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("PBKDF2 iterations"), "250000");
    assert_eq!(form.value_by_label("cipher"), "aes-luks1-cipher");

    // And the LUKS2 values still survive that second round trip.
    fill_field(&mut form, "version", "LUKS2");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("memory (KiB)"), "2048");
    assert_eq!(form.value_by_label("parallel threads"), "2");
    assert_eq!(form.value_by_label("subsystem"), "my-subsystem");
}

#[test]
fn format_version_toggle_keeps_focus_on_the_same_labelled_field() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == "cipher")
        .unwrap();

    fill_field(&mut form, "version", "LUKS1");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.fields[form.focus].label, "cipher");

    fill_field(&mut form, "version", "LUKS2");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.fields[form.focus].label, "cipher");
}

#[test]
fn format_key_path_fields_survive_key_source_round_trips() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    // Existing key file path parks while another source is selected.
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_CREATE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "new keyfile", "/tmp/custom-created.key");
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_PASSPHRASE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_CREATE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(
        form.value_by_label("new keyfile"),
        "/tmp/custom-created.key"
    );
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_FILE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    assert_eq!(form.value_by_label("key file"), "/tmp/format.key");
}

#[test]
fn format_rescan_preserves_picked_file_targets() {
    let runner = MockRunner::new();
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("container.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let mut app = App::new(&ctx);
    let mut state = format_disk_state();
    state.targets.insert(
        state.targets.len() - 1,
        crate::app::format::TargetRow {
            target: crate::app::format::FormatTarget::File {
                path: file.clone(),
                exists: true,
                size_bytes: Some(4096),
            },
            size: Some("4.0K".into()),
            identity: None,
            warnings: Vec::new(),
            probed: false,
            pkname: None,
        },
    );
    app.screen = Screen::Format(state);

    press(&mut app, KeyCode::Char('r'));
    let Screen::Format(state) = &app.screen else {
        panic!("expected format screen after rescan, got {:?}", app.screen);
    };
    let expected = file.display().to_string();
    assert!(
        state.targets.iter().any(|row| {
            matches!(&row.target, crate::app::format::FormatTarget::File { path, .. }
                if path.display().to_string() == expected)
        }),
        "picked file row lost on rescan: {:?}",
        state
            .targets
            .iter()
            .map(|r| r.target.display_path())
            .collect::<Vec<_>>()
    );
}

#[test]
fn format_options_esc_returns_to_the_target_list() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Format(format_disk_state());

    press(&mut app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Form(_)), "{:?}", app.screen);
    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Format(_)),
        "Esc from options should return to the target list: {:?}",
        app.screen
    );
}

const REAL_CRYPTSETUP_BENCHMARK: &str = "\
# Tests are approximate using memory only (no storage IO).
PBKDF2-sha1       123456 iterations per second for 256-bit key
PBKDF2-sha256     654321 iterations per second for 256-bit key
PBKDF2-sha512     321098 iterations per second for 256-bit key
PBKDF2-ripemd160  123456 iterations per second for 256-bit key
PBKDF2-whirlpool  1234 iterations per second for 256-bit key
argon2i       4 iterations, 1048576 memory, 4 parallel threads (CPUs) for 256-bit key (requested 2000 ms time)
argon2id      5 iterations, 1048576 memory, 4 parallel threads (CPUs) for 256-bit key (requested 2000 ms time)
#     Algorithm |       Key |      Encryption |      Decryption
        aes-cbc        128b      1234.5 MiB/s      1200.5 MiB/s
     serpent-cbc        128b       900.0 MiB/s       890.0 MiB/s
";

fn benchmark_cryptsetup(runner: &MockRunner) {
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|arg| arg == "benchmark") {
            crate::backend::CommandOutput::ok(REAL_CRYPTSETUP_BENCHMARK)
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
}

#[test]
fn format_recommended_pbkdf_applies_the_benchmark_when_advanced_is_off() {
    let runner = MockRunner::new();
    benchmark_cryptsetup(&runner);
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.settings.target_unlock_secs = 6.0;
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "pbkdf",
        crate::app::form::FORMAT_PBKDF_RECOMMENDED,
    );
    fill_field(&mut form, "key file", "/tmp/format.key");

    let (options, _) = format_action(&mut app, &state, form);
    assert_eq!(
        options.pbkdf,
        crate::actions::FormatPbkdf::Argon2id {
            memory_kib: 1_048_576,
            iter_time_ms: 6000,
            threads: 4,
        }
    );
    assert!(runner
        .calls_for("cryptsetup")
        .iter()
        .any(|call| call.args.iter().any(|arg| arg == "benchmark")));
}

#[test]
fn format_recommended_with_advanced_uses_the_visible_fields() {
    let runner = MockRunner::new();
    benchmark_cryptsetup(&runner);
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.settings.target_unlock_secs = 6.0;
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "pbkdf",
        crate::app::form::FORMAT_PBKDF_RECOMMENDED,
    );
    fill_field(&mut form, "advanced options", "yes");
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "key file", "/tmp/format.key");
    fill_field(&mut form, "memory (KiB)", "4096");
    fill_field(&mut form, "time cost (ms)", "1234");
    fill_field(&mut form, "parallel threads", "2");

    let (options, _) = format_action(&mut app, &state, form);
    assert_eq!(
        options.pbkdf,
        crate::actions::FormatPbkdf::Argon2id {
            memory_kib: 4096,
            iter_time_ms: 1234,
            threads: 2,
        }
    );
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| !call.args.iter().any(|arg| arg == "benchmark")),
        "the benchmark ran even though the advanced fields were visible"
    );
}

fn format_post_form(
    options: FormatOptions,
    target: crate::app::format::FormatTarget,
    open_now: bool,
    add_crypttab: bool,
    name: &str,
    key_file: &str,
    crypttab_options: &str,
) -> Form {
    Form::new(
        "Format complete — next steps",
        FormPurpose::FormatPost { options, target },
        vec![
            FormField::choice(
                "add to crypttab",
                vec!["no".into(), "yes".into()],
                usize::from(add_crypttab),
            ),
            FormField::text("name", name),
            FormField::text("key file", key_file).with_browse(crate::picker::Browse::OpenFile),
            FormField::text("options", crypttab_options),
            FormField::choice(
                "open now",
                vec!["no".into(), "yes".into()],
                usize::from(open_now),
            ),
        ],
    )
}

#[test]
fn format_post_open_plan_uses_the_typed_name_as_the_mapping_name() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_exists("/tmp/container.img");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        true,
        false,
        "data",
        "/tmp/key",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options.clone(), target)
        .unwrap()
        .unwrap();
    assert!(matches!(screen, Screen::Main), "{screen:?}");
    assert!(app.back_stack.is_empty());
    let open = runner
        .calls_for("cryptsetup")
        .into_iter()
        .find(|call| {
            matches!(
                call.args.first().map(String::as_str),
                Some("open" | "luksOpen")
            )
        })
        .expect("open was not run");
    assert!(
        open.args.iter().any(|arg| arg == "/dev/sda1"),
        "{:?}",
        open.args
    );
    // WP4 decision (a): the typed post-format name is the mapper name.
    assert!(open.args.iter().any(|arg| arg == "data"), "{:?}", open.args);

    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new().with_exists("/tmp/container.img");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/tmp/container.img", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::File {
        path: "/tmp/container.img".into(),
        exists: true,
        size_bytes: Some(4096),
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        true,
        false,
        "container",
        "/tmp/key",
        "luks,noauto",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    assert!(matches!(screen, Screen::Main), "{screen:?}");
    let open = runner
        .calls_for("cryptsetup")
        .into_iter()
        .find(|call| {
            matches!(
                call.args.first().map(String::as_str),
                Some("open" | "luksOpen")
            )
        })
        .expect("open was not run");
    assert!(
        open.args.iter().any(|arg| arg == "/tmp/container.img"),
        "{:?}",
        open.args
    );
    assert!(
        open.args.iter().any(|arg| arg == "container"),
        "{:?}",
        open.args
    );
}

#[test]
fn format_post_default_name_never_collides_with_an_existing_entry() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    std::fs::write(dir.path().join("crypttab"), "sda1 /dev/sdb1 - luks\n").unwrap();
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let screen = app
        .confirm_format(
            options,
            None,
            target,
            None,
            Some("FORMAT".into()),
            Vec::new(),
            "FORMAT",
        )
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected post-format form, got {screen:?}");
    };
    assert_eq!(form.value_by_label("name"), "sda1-2");
}

#[test]
fn format_post_colliding_name_is_rejected_instead_of_replacing_the_entry() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let crypttab_path = dir.path().join("crypttab");
    std::fs::write(&crypttab_path, "data /dev/sdb1 - luks\n").unwrap();
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "data",
        "",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|err| err.contains("already exists")),
        "{:?}",
        form.error
    );
    assert_eq!(
        std::fs::read_to_string(&crypttab_path).unwrap(),
        "data /dev/sdb1 - luks\n"
    );
}

#[test]
fn format_post_passphrase_open_falls_back_to_the_unlock_form() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        true,
        false,
        "data",
        "",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected unlock form, got {screen:?}");
    };
    assert!(
        matches!(&form.purpose, FormPurpose::Unlock { target } if target == "/dev/sda1"),
        "{:?}",
        form.purpose
    );
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn format_post_invalid_options_keep_the_form_and_run_nothing() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "data",
        "",
        "bad option",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert!(form.error.is_some(), "{:?}", form.error);
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn format_post_crypttab_read_failure_is_a_form_error_not_an_abort() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (dir, mut ctx) = test_context(&runner, &fs);
    ctx.crypttab_path = dir.path().to_path_buf();
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "data",
        "",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|error| error.contains("cannot read crypttab")),
        "{:?}",
        form.error
    );
    assert!(runner.calls_for("cryptsetup").is_empty());
}

#[test]
fn format_post_add_to_crypttab_opens_a_visible_dirty_editor() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "data",
        "",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    let Screen::Crypttab {
        doc,
        selected,
        dirty,
    } = screen
    else {
        panic!("expected crypttab editor, got {screen:?}");
    };
    assert!(dirty);
    assert_eq!(doc.entries()[selected].name, "data");
}

#[test]
fn format_post_with_a_detached_header_suggests_and_opens_with_it() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    options.header_path = Some(PathBuf::from("/mnt/usb/hdr.img"));
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };

    // The crypttab suggestion carries the header even when the options field
    // still says just "luks".
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "data",
        "",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options.clone(), target.clone())
        .unwrap()
        .unwrap();
    let Screen::Crypttab { doc, .. } = screen else {
        panic!("expected crypttab editor, got {screen:?}");
    };
    assert_eq!(
        doc.find("data").expect("entry").options,
        ["luks", "header=/mnt/usb/hdr.img"]
    );

    // "open now" must pass the header to the manual open plan.
    let form = format_post_form(
        options.clone(),
        target.clone(),
        true,
        false,
        "data",
        "/tmp/format.key",
        "luks",
    );
    app.submit_format_post(form, options, target).unwrap();
    let calls = runner.calls_for("cryptsetup");
    assert!(
        calls.iter().any(|call| call
            .args
            .windows(2)
            .any(|pair| pair == ["--header", "/mnt/usb/hdr.img"])),
        "{calls:?}"
    );
}

#[test]
fn format_post_failed_open_keeps_a_retry_form() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if matches!(args.first().map(String::as_str), Some("open" | "luksOpen")) {
            crate::backend::CommandOutput::fail(1, "open failed")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::Block {
        path: "/dev/sda1".into(),
        kind: crate::app::format::BlockKind::Partition,
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        true,
        false,
        "data",
        "/tmp/key",
        "luks",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected retry form, got {screen:?}");
    };
    assert!(
        matches!(form.purpose, FormPurpose::FormatPost { .. }),
        "{:?}",
        form.purpose
    );
    assert!(form.error.is_some());
    let key_file = form
        .fields
        .iter()
        .find(|field| field.label == "key file")
        .unwrap();
    assert_eq!(
        key_file.browse_start,
        Some(app.settings.keyfile_dir.clone())
    );
}

#[test]
fn format_secret_debug_output_is_redacted_and_sanitized() {
    let secret = crate::app::form::SecretBytes::new(b"hunter2".to_vec());
    assert_eq!(format!("{secret:?}"), "<redacted>");

    let state = format_disk_state();
    let purpose = FormPurpose::FormatOptions {
        state: Box::new(state),
        parked: Vec::new(),
    };
    assert!(!format!("{purpose:?}").contains("hunter2"));

    let action = ConfirmAction::Format {
        options: FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2),
        passphrase: Some(secret),
        target: crate::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: crate::app::format::BlockKind::Partition,
        },
        create_file_size: None,
        expected_token: Some("FORMAT".into()),
        guard_reasons: Vec::new(),
    };
    assert!(!format!("{action:?}").contains("hunter2"));

    let mut form = Form::new("options", purpose, vec![FormField::secret("passphrase")]);
    form.fields[0].value = "hunter2".into();
    assert!(!format!("{form:?}").contains("hunter2"));
    let confirm = Screen::Confirm {
        title: "Format device".into(),
        text: "text".into(),
        typed: String::new(),
        action,
    };
    assert!(!format!("{confirm:?}").contains("hunter2"));

    let mut screen = Screen::Form(form);
    screen.sanitize_for_back_stack();
    let Screen::Form(form) = &screen else {
        panic!("expected form");
    };
    assert!(form.value_by_label("passphrase").is_empty());
}

#[test]
fn format_create_keyfile_failure_shows_an_error_and_runs_no_command() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    // A regular file where the keyfile's parent directory would be.
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"").unwrap();
    let keyfile = blocked.join("new.key");
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_CREATE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "new keyfile", &keyfile.to_string_lossy());
    let Screen::Confirm { action, .. } = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap()
    else {
        panic!("expected confirmation");
    };
    let result = app.run_confirmed(action, "FORMAT").unwrap();
    assert!(
        matches!(&result, Screen::Message { title, .. } if title.contains("format failed")),
        "{result:?}"
    );
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| !call.args.iter().any(|arg| arg == "luksFormat")),
        "cryptsetup ran despite the keyfile failure"
    );
    assert!(!keyfile.exists());
}

#[test]
fn format_create_keyfile_exists_only_after_confirmation() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let keyfile = dir.path().join("new.key");
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_CREATE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "new keyfile", &keyfile.to_string_lossy());
    let Screen::Confirm { action, .. } = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap()
    else {
        panic!("expected confirmation");
    };
    assert!(!keyfile.exists(), "keyfile was created before confirmation");
    let _ = app.run_confirmed(action, "FORMAT").unwrap();
    assert!(keyfile.exists(), "keyfile was not created on confirmation");
}

fn format_file_state(path: std::path::PathBuf, exists: bool) -> FormatState {
    let target = crate::app::format::FormatTarget::File {
        path: path.clone(),
        exists,
        size_bytes: exists.then_some(4096),
    };
    FormatState {
        targets: vec![
            crate::app::format::TargetRow {
                target: target.clone(),
                size: exists.then(|| "4.0K".to_string()),
                identity: None,
                warnings: Vec::new(),
                probed: false,
                pkname: None,
            },
            crate::app::format::TargetRow::file_picker(),
        ],
        selected: 0,
        version: LuksVersion::Luks2,
        options: FormatOptions::defaults(path.display().to_string(), LuksVersion::Luks2),
        recommendation: None,
        benchmark: None,
        error: None,
        target: Some(target),
    }
}

#[test]
fn format_new_file_picked_missing_creates_only_after_confirmation() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let runner = MockRunner::new();
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("created.img");
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::Char('f'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected file picker, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Format(state) = &app.screen else {
        panic!("expected format screen, got {:?}", app.screen);
    };
    assert!(
        state.targets.iter().any(|row| matches!(
            &row.target,
            crate::app::format::FormatTarget::File { path, exists: false, .. }
                if path == &file
        )),
        "missing pick did not become a pending-creation row: {:?}",
        state
            .targets
            .iter()
            .map(|r| r.target.display_path())
            .collect::<Vec<_>>()
    );
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected options form, got {:?}", app.screen);
    };
    assert_eq!(form.value_by_label("size"), "1G");
    fill_field(form, "size", "64M");
    fill_field(form, "key file", "/tmp/format.key");
    press(&mut app, KeyCode::Enter);
    let Screen::Confirm {
        title,
        text,
        action,
        ..
    } = &app.screen
    else {
        panic!("expected confirmation, got {:?}", app.screen);
    };
    assert_eq!(title, "Create new container");
    assert!(text.contains("Will create:"), "{text}");
    assert!(text.contains(&file.display().to_string()), "{text}");
    assert!(text.contains("64M"), "{text}");
    // Nothing is overwritten, so no destructive warning or typed token.
    assert!(!text.contains("DESTROYS"), "{text}");
    assert!(!text.contains("Type 'FORMAT'"), "{text}");
    let ConfirmAction::Format {
        create_file_size,
        expected_token,
        ..
    } = action
    else {
        panic!("expected format action");
    };
    assert_eq!(*create_file_size, Some(64 * 1024 * 1024));
    assert!(expected_token.is_none());
    assert!(!action.requires_token());
    assert!(!action.is_destructive());
    assert!(!file.exists(), "file was created before confirmation");
    press(&mut app, KeyCode::Enter);

    assert!(
        matches!(app.screen, Screen::Form(_)),
        "expected post-format form, got {:?}",
        app.screen
    );
    let meta = std::fs::metadata(&file).unwrap();
    assert_eq!(meta.len(), 64 * 1024 * 1024);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(meta.blocks() * 512 < meta.len(), "blocks={}", meta.blocks());
    assert!(
        runner.calls_for("cryptsetup").iter().any(|call| call
            .args
            .iter()
            .any(|arg| arg == "luksFormat")
            && call
                .args
                .iter()
                .any(|arg| arg == &file.to_string_lossy().to_string())),
        "luksFormat did not run on the created file"
    );
}

#[test]
fn format_new_file_too_small_size_is_a_form_error_and_creates_nothing() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("tiny.img");
    let mut app = App::new(&ctx);
    let state = format_file_state(file.clone(), false);

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "size", "1M");
    fill_field(&mut form, "key file", "/tmp/format.key");
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected the options form back, got {screen:?}");
    };
    assert!(
        form.error.as_deref().is_some_and(|e| e.contains("32 MiB")),
        "{:?}",
        form.error
    );
    assert!(!file.exists());
}

#[test]
fn format_new_file_appearing_before_confirm_fails_unmodified() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("raced.img");
    let mut app = App::new(&ctx);
    let state = format_file_state(file.clone(), false);

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "size", "64M");
    fill_field(&mut form, "key file", "/tmp/format.key");
    let Screen::Confirm { action, .. } = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap()
    else {
        panic!("expected confirmation");
    };
    std::fs::write(&file, b"someone-elses").unwrap();
    let result = app.run_confirmed(action, "").unwrap();
    let Screen::Message { title, text } = result else {
        panic!("expected failure message, got {result:?}");
    };
    assert!(title.contains("format failed"), "{title}");
    assert!(text.contains("was created since confirmation"), "{text}");
    assert_eq!(std::fs::read(&file).unwrap(), b"someone-elses");
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| !call.args.iter().any(|arg| arg == "luksFormat")),
        "cryptsetup ran despite the race"
    );
}

#[test]
fn format_new_file_under_missing_parent_errors_before_confirm() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let parent = dir.path().join("no-such-dir");
    let file = parent.join("created.img");
    let mut app = App::new(&ctx);
    let state = format_file_state(file.clone(), false);

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(&mut form, "size", "64M");
    fill_field(&mut form, "key file", "/tmp/format.key");
    let screen = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected options form back before confirm, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|e| e.contains("parent directory") && e.contains("does not exist")),
        "{:?}",
        form.error
    );
    assert!(!file.exists());
    assert!(!parent.exists());
    assert!(
        runner
            .calls_for("cryptsetup")
            .iter()
            .all(|call| !call.args.iter().any(|arg| arg == "luksFormat")),
        "cryptsetup ran despite the missing parent"
    );
}

#[test]
fn format_existing_file_never_shows_a_size_field() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("existing.img");
    std::fs::write(&file, vec![7u8; 4096]).unwrap();
    let app = App::new(&ctx);
    let state = format_file_state(file, true);

    let Screen::Form(form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    assert!(
        form.fields.iter().all(|field| field.label != "size"),
        "existing-file form shows size: {:?}",
        form.fields.iter().map(|f| &f.label).collect::<Vec<_>>()
    );
    assert_eq!(form.value_by_label("size"), "");
}

#[test]
fn format_file_without_crypttab_adds_a_tmp_row() {
    let runner = MockRunner::new();
    runner.on_ok("cryptsetup", "");
    runner.on_ok("losetup", "");
    runner.on_ok("lsblk", "");
    runner.on_ok("findmnt", "");
    runner.on_ok("dmsetup", "");
    runner.on_ok("blkid", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    let file = dir.path().join("container.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let mut app = App::new(&ctx);
    let options = FormatOptions::defaults(file.to_string_lossy().as_ref(), LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::File {
        path: file.clone(),
        exists: true,
        size_bytes: Some(4096),
    };

    let screen = app
        .confirm_format(
            options.clone(),
            None,
            target.clone(),
            None,
            None,
            Vec::new(),
            "",
        )
        .unwrap();
    assert!(matches!(screen, Screen::Form(_)), "{screen:?}");
    let session: Vec<_> = app
        .devices
        .iter()
        .filter(|device| device.is_session())
        .collect();
    assert_eq!(session.len(), 1, "{:?}", app.devices);
    assert_eq!(session[0].ctab_label(), "TMP");
    assert_eq!(
        session[0].container.as_deref(),
        Some(file.to_str().unwrap())
    );
    assert!(
        app.selected_device().is_some_and(Device::is_session),
        "the new row was not selected"
    );

    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        false,
        "container",
        "",
        "luks,noauto",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    assert!(matches!(screen, Screen::Main), "{screen:?}");
    assert_eq!(
        app.devices
            .iter()
            .filter(|device| device.is_session())
            .count(),
        1
    );
}

#[test]
fn format_file_tmp_row_survives_open_then_close_refresh() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let open = Arc::new(AtomicBool::new(true));
    let open_for_status = open.clone();
    let open_for_dmsetup = open.clone();
    let runner = MockRunner::new();
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let status_file = file.clone();
    runner.on("cryptsetup", move |args, _| {
        match args.first().map(String::as_str) {
            Some("luksDump") => crate::backend::CommandOutput::ok(
                "Version: 2\nUUID: added-uuid\nCipher: aes-xts-plain64\nCipher key: 512 bits\nPBKDF: argon2id\nKeyslots:\n 0: luks2\n",
            ),
            Some("status") if open_for_status.load(Ordering::SeqCst) => {
                crate::backend::CommandOutput::ok(format!(
                    "device: /dev/loop0\nloop: {}\n",
                    status_file.display()
                ))
            }
            _ => crate::backend::CommandOutput::fail(1, ""),
        }
    });
    runner.on("dmsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("info")
            && open_for_dmsetup.load(Ordering::SeqCst)
        {
            crate::backend::CommandOutput::ok("vault\n")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    runner.on_ok("losetup", "");
    runner.on_ok("lsblk", "");
    runner.on_ok("findmnt", "");
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));

    let mut gathered = vec![app.session_device_for_file(&file, cloned_uuid_header())];
    gathered[0].source = crate::model::DeviceSource::Standalone;
    app.merge_session_rows(&mut gathered);
    assert_eq!(gathered.len(), 1, "{gathered:?}");
    assert_eq!(gathered[0].ctab_label(), "TMP");
    assert_eq!(gathered[0].open, OpenState::Opened);

    open.store(false, Ordering::SeqCst);
    let mut gathered = Vec::new();
    app.merge_session_rows(&mut gathered);
    assert_eq!(gathered.len(), 1, "{gathered:?}");
    assert_eq!(gathered[0].ctab_label(), "TMP");
    assert_eq!(gathered[0].open, OpenState::Closed);
}

#[test]
fn format_file_already_listed_as_session_is_not_duplicated() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));

    app.ensure_file_listed(&file, None);

    assert_eq!(app.devices.len(), 1, "{:?}", app.devices);
    assert!(app.devices[0].is_session());
}

#[test]
fn format_file_added_to_crypttab_is_yes_not_tmp() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));
    let entry = crate::model::CrypttabEntry {
        name: "vault".into(),
        device: file.to_string_lossy().into_owned(),
        keyfile: "-".into(),
        options: vec!["luks,noauto".into()],
    };
    let mut gathered = vec![test_device(Some(entry))];
    gathered[0].container = Some(file.to_string_lossy().into_owned());
    gathered[0].device_path = Some(file.to_string_lossy().into_owned());
    gathered[0].uid = Some("added-uuid".into());

    app.merge_session_rows(&mut gathered);

    assert_eq!(gathered.len(), 1, "{gathered:?}");
    assert_eq!(gathered[0].ctab_label(), "YES");
    assert!(gathered[0].in_crypttab());
}

#[test]
fn format_file_tmp_row_collapses_multiple_standalone_rows() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));

    let mut gathered: Vec<_> = (0..2)
        .map(|_| app.session_device_for_file(&file, cloned_uuid_header()))
        .collect();
    for (index, row) in gathered.iter_mut().enumerate() {
        row.source = crate::model::DeviceSource::Standalone;
        if index == 1 {
            // Same UUID, different (non-file) identity: still one volume.
            row.container = Some(dir.path().join("alias").to_string_lossy().into_owned());
            row.device_path = None;
            row.key = "alias".into();
        }
    }

    app.merge_session_rows(&mut gathered);

    assert_eq!(gathered.len(), 1, "{gathered:?}");
    assert_eq!(gathered[0].ctab_label(), "TMP");
}

#[test]
fn refresh_failure_keeps_session_rows() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    // A directory at the crypttab path makes gather fail while reading it.
    let unusable_crypttab = dir.path().join("crypttab-dir");
    std::fs::create_dir(&unusable_crypttab).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(unusable_crypttab);
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));
    app.devices.push(test_device(None));

    app.refresh();

    assert_eq!(app.devices.len(), 1, "{:?}", app.devices);
    assert!(app.devices[0].is_session());
}

#[test]
fn format_file_tmp_row_becomes_yes_after_saving_the_crypttab_entry() {
    let runner = add_file_runner(true);
    runner.on_ok("lsblk", "");
    runner.on_ok("findmnt", "");
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let crypttab = dir.path().join("crypttab");
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab.clone());
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));

    let options = FormatOptions::defaults(file.to_string_lossy().as_ref(), LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::File {
        path: file.clone(),
        exists: true,
        size_bytes: Some(4096),
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "vault",
        "",
        "luks,noauto",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    assert!(
        matches!(&screen, Screen::Crypttab { dirty: true, .. }),
        "{screen:?}"
    );
    app.screen = screen;

    press(&mut app, KeyCode::Char('s'));

    let saved = std::fs::read_to_string(&crypttab).unwrap();
    assert!(saved.contains("vault"), "{saved}");
    assert!(
        app.devices.iter().all(|device| !device.is_session()),
        "{:?}",
        app.devices
    );
    assert!(
        app.devices.iter().any(|device| device.in_crypttab()
            && device.container.as_deref() == Some(file.to_str().unwrap())),
        "{:?}",
        app.devices
    );
}

#[test]
fn format_file_tmp_row_stays_after_discarding_the_crypttab_editor() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let crypttab = dir.path().join("crypttab");
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab.clone());
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));

    let options = FormatOptions::defaults(file.to_string_lossy().as_ref(), LuksVersion::Luks2);
    let target = crate::app::format::FormatTarget::File {
        path: file.clone(),
        exists: true,
        size_bytes: Some(4096),
    };
    let form = format_post_form(
        options.clone(),
        target.clone(),
        false,
        true,
        "vault",
        "",
        "luks,noauto",
    );
    let screen = app
        .submit_format_post(form, options, target)
        .unwrap()
        .unwrap();
    app.screen = screen;

    press(&mut app, KeyCode::Esc);
    assert!(
        matches!(app.screen, Screen::Confirm { .. }),
        "{:?}",
        app.screen
    );
    for ch in "discard".chars() {
        press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Enter);

    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    assert!(
        app.devices.iter().any(|device| device.is_session()),
        "{:?}",
        app.devices
    );
    assert!(
        !crypttab.exists()
            || !std::fs::read_to_string(&crypttab)
                .unwrap()
                .contains("vault"),
        "{crypttab:?}"
    );
}

#[test]
fn format_file_with_detached_header_keeps_session_row_on_refresh() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        crate::backend::CommandOutput::fail(1, "")
    });
    runner.on_ok("losetup", "");
    runner.on_ok("lsblk", "");
    runner.on_ok("dmsetup", "");
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("data.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&file, cloned_uuid_header()));

    let mut gathered = Vec::new();
    app.merge_session_rows(&mut gathered);

    assert_eq!(gathered.len(), 1, "{gathered:?}");
    assert_eq!(gathered[0].ctab_label(), "TMP");
    assert_eq!(gathered[0].uid.as_deref(), Some("added-uuid"));
}

fn add_file_runner(luks: bool) -> MockRunner {
    let runner = MockRunner::new();
    runner.on("cryptsetup", move |args, _| match args.first().map(String::as_str) {
        Some("luksDump") if luks => crate::backend::CommandOutput::ok(
            "Version: 2\nUUID: added-uuid\nCipher: aes-xts-plain64\nCipher key: 512 bits\nPBKDF: argon2id\nKeyslots:\n 0: luks2\n",
        ),
        _ => crate::backend::CommandOutput::fail(1, ""),
    });
    runner.on_ok("dmsetup", "");
    runner.on_ok("losetup", "");
    runner
}

#[test]
fn add_file_session_only_row_is_tmp_and_survives_refresh() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    // The file must be visible to the fs probe.
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('a'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    assert!(matches!(form.purpose, FormPurpose::AddFilePick));
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &app.screen else {
        panic!("expected add-file choice, got {:?}", app.screen);
    };
    assert!(matches!(form.purpose, FormPurpose::AddFileChoice { .. }));
    assert_eq!(form.value_by_label("action"), "session only");
    assert!(
        form.note
            .as_deref()
            .is_some_and(|note| note.contains("header recognized")),
        "{:?}",
        form.note
    );
    press(&mut app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);
    let selected = app.selected_device().expect("a selected device");
    assert!(selected.is_session());
    assert_eq!(selected.ctab_label(), "TMP");
    assert_eq!(selected.container.as_deref(), Some(file.to_str().unwrap()));
    assert!(matches!(selected.header, HeaderProbe::Valid(_)));

    app.refresh();
    assert!(
        app.devices.iter().any(|device| device.is_session()
            && device.container.as_deref() == Some(file.to_str().unwrap())),
        "session row lost on refresh: {:?}",
        app.devices
            .iter()
            .map(|d| d.ctab_label())
            .collect::<Vec<_>>()
    );
}

#[test]
fn refresh_does_not_duplicate_session_row_when_gathered_by_uuid_alias() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| match args.first().map(String::as_str) {
        Some("luksDump") => crate::backend::CommandOutput::ok(
            "Version: 2\nUUID: added-uuid\nCipher: aes-xts-plain64\nCipher key: 512 bits\nPBKDF: argon2id\nKeyslots:\n 0: luks2\n",
        ),
        Some("status") => crate::backend::CommandOutput::fail(1, ""),
        _ => crate::backend::CommandOutput::fail(1, ""),
    });
    runner.on_ok("dmsetup", "");
    runner.on_ok("losetup", "");
    runner.on_ok("lsblk", "");
    runner.on_ok("blkid", "");
    runner.on_ok("findmnt", "");
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    // A crypttab entry points at the same volume via a by-uuid alias that does
    // not canonicalize to the session row's file path.
    let alias = "/dev/disk/by-uuid/added-uuid";
    std::fs::write(
        dir.path().join("crypttab"),
        format!("vault {alias} - luks,noauto\n"),
    )
    .unwrap();
    let fs = FakeFs::new()
        .with_file_size(file.to_string_lossy().to_string(), 4096)
        .with_block(alias);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    // Add the file as a session-only row (same UUID, different path identity).
    app.devices.push(app.session_device_for_file(
        &file,
        crate::model::HeaderProbe::Valid(crate::model::LuksHeader {
            version: 2,
            uuid: "added-uuid".into(),
            label: None,
            subsystem: None,
            cipher: None,
            key_size: None,
            pbkdf: None,
            keyslots: vec![],
            tokens: vec![],
            requirements: Vec::new(),
        }),
    ));

    app.refresh();

    let matching: Vec<_> = app
        .devices
        .iter()
        .filter(|device| device.uid.as_deref() == Some("added-uuid"))
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "session row duplicated on refresh: {:?}",
        app.devices
            .iter()
            .map(|d| {
                (
                    d.name.clone(),
                    d.container.clone(),
                    d.device_path.clone(),
                    d.uid.clone(),
                    d.ctab_label().to_string(),
                )
            })
            .collect::<Vec<_>>()
    );
    assert!(
        matching[0].in_crypttab(),
        "expected gathered crypttab row to remain, got: {:?}",
        matching[0].source
    );
}

fn cloned_uuid_header() -> crate::model::HeaderProbe {
    crate::model::HeaderProbe::Valid(crate::model::LuksHeader {
        version: 2,
        uuid: "added-uuid".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: vec![],
        tokens: vec![],
        requirements: Vec::new(),
    })
}

#[test]
fn add_file_clone_with_same_uuid_is_not_already_listed() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let first = dir.path().join("first.img");
    let second = dir.path().join("clone.img");
    std::fs::write(&first, vec![0u8; 4096]).unwrap();
    std::fs::write(&second, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new()
        .with_file_size(first.to_string_lossy().to_string(), 4096)
        .with_file_size(second.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&first, cloned_uuid_header()));
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('a'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    form.fields[0].value = second.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &app.screen else {
        panic!(
            "clone was refused as already listed instead of the choice form: {:?}",
            app.screen
        );
    };
    assert!(matches!(form.purpose, FormPurpose::AddFileChoice { .. }));
    press(&mut app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);

    let containers: Vec<_> = app
        .devices
        .iter()
        .filter(|device| device.uid.as_deref() == Some("added-uuid"))
        .filter_map(|device| device.container.clone())
        .collect();
    assert_eq!(containers.len(), 2, "{:?}", app.devices);
    assert!(containers.contains(&first.to_string_lossy().into_owned()));
    assert!(containers.contains(&second.to_string_lossy().into_owned()));
}

#[test]
fn refresh_keeps_session_clone_with_same_uuid_as_distinct_file() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| match args.first().map(String::as_str) {
        Some("luksDump") => crate::backend::CommandOutput::ok(
            "Version: 2\nUUID: added-uuid\nCipher: aes-xts-plain64\nCipher key: 512 bits\nPBKDF: argon2id\nKeyslots:\n 0: luks2\n",
        ),
        Some("status") => crate::backend::CommandOutput::fail(1, ""),
        _ => crate::backend::CommandOutput::fail(1, ""),
    });
    runner.on_ok("dmsetup", "");
    runner.on_ok("losetup", "");
    runner.on_ok("lsblk", "");
    runner.on_ok("blkid", "");
    runner.on_ok("findmnt", "");
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let first = dir.path().join("first.img");
    let second = dir.path().join("clone.img");
    std::fs::write(&first, vec![0u8; 4096]).unwrap();
    std::fs::write(&second, vec![0u8; 4096]).unwrap();
    // Gather reports the clone under its own regular-file path in crypttab.
    std::fs::write(
        dir.path().join("crypttab"),
        format!("clone {} - luks,noauto\n", second.display()),
    )
    .unwrap();
    let fs = FakeFs::new()
        .with_file_size(first.to_string_lossy().to_string(), 4096)
        .with_file_size(second.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.devices
        .push(app.session_device_for_file(&first, cloned_uuid_header()));

    app.refresh();

    let matching: Vec<_> = app
        .devices
        .iter()
        .filter(|device| device.uid.as_deref() == Some("added-uuid"))
        .collect();
    assert_eq!(matching.len(), 2, "{:?}", app.devices);
    assert!(matching.iter().any(|device| device.is_session()));
    assert!(matching.iter().any(|device| device.in_crypttab()));
}

#[test]
fn add_file_to_crypttab_writes_entry_and_row_is_yes() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('a'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file choice, got {:?}", app.screen);
    };
    fill_field(form, "action", "add to crypttab");
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &app.screen else {
        panic!("expected crypttab form, got {:?}", app.screen);
    };
    assert!(matches!(form.purpose, FormPurpose::AddFileCrypttab));
    assert_eq!(form.value_by_label("name"), "vault");
    assert_eq!(form.value_by_label("options"), "luks,noauto");
    assert_eq!(form.value_by_label("device"), file.to_str().unwrap());
    press(&mut app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Main), "{:?}", app.screen);

    let crypttab = std::fs::read_to_string(dir.path().join("crypttab")).unwrap();
    assert!(crypttab.contains("vault"), "{crypttab}");
    assert!(crypttab.contains(file.to_str().unwrap()), "{crypttab}");
    assert!(crypttab.contains("luks,noauto"), "{crypttab}");
    let selected = app.selected_device().expect("a selected device");
    assert_eq!(selected.name, "vault");
    assert!(selected.in_crypttab());
    assert_eq!(selected.ctab_label(), "YES");
    assert_eq!(selected.container.as_deref(), Some(file.to_str().unwrap()));
}

#[test]
fn add_file_duplicate_pick_is_refused() {
    let runner = add_file_runner(true);
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("vault.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('a'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter); // session only (default)
    assert!(app.devices.iter().any(|device| device.is_session()));
    let count = app.devices.len();

    press(&mut app, KeyCode::Char('a'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Message { title, text } = &app.screen else {
        panic!("expected already-listed message, got {:?}", app.screen);
    };
    assert_eq!(title, "already listed");
    assert!(text.contains("already listed"), "{text}");
    assert_eq!(app.devices.len(), count);
}

#[test]
fn add_file_without_header_offers_format_wizard_preselected() {
    let runner = add_file_runner(false);
    format_targets_lsblk(&runner, "sda 32G disk\nsda1 32G part sda\n");
    let (dir, _ctx) = test_context(&runner, &FakeFs::new());
    let file = dir.path().join("blank.img");
    std::fs::write(&file, vec![0u8; 4096]).unwrap();
    let fs = FakeFs::new().with_file_size(file.to_string_lossy().to_string(), 4096);
    let ctx = Context::new(&runner, &fs).with_crypttab(dir.path().join("crypttab"));
    let mut app = App::new(&ctx);
    app.screen = Screen::Main;

    press(&mut app, KeyCode::Char('a'));
    let Screen::Form(form) = &mut app.screen else {
        panic!("expected add-file picker, got {:?}", app.screen);
    };
    form.fields[0].value = file.to_string_lossy().into_owned();
    press(&mut app, KeyCode::Enter);
    let Screen::Form(form) = &app.screen else {
        panic!("expected add-file choice, got {:?}", app.screen);
    };
    assert_eq!(form.value_by_label("action"), "format file");
    assert!(
        form.note
            .as_deref()
            .is_some_and(|note| note.contains("no recognizable header")),
        "{:?}",
        form.note
    );
    press(&mut app, KeyCode::Enter);
    let Screen::Format(state) = &app.screen else {
        panic!("expected format wizard, got {:?}", app.screen);
    };
    let row = &state.targets[state.selected];
    assert!(
        matches!(&row.target, crate::app::format::FormatTarget::File { path, exists: true, .. } if path == &file),
        "wizard did not preselect the picked file: {:?}",
        row.target.display_path()
    );
    assert_eq!(
        state.target.as_ref().map(|target| target.display_path()),
        Some(file.display().to_string())
    );
}

#[test]
fn format_post_key_file_field_starts_in_the_key_directory() {
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on("lsblk", |_, _| crate::backend::CommandOutput::ok(""));
    runner.on_ok("cryptsetup", "");
    let fs = FakeFs::new();
    let (dir, ctx) = test_context(&runner, &fs);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let keyfile = dir.path().join("new.key");
    let mut app = App::new(&ctx);
    let state = format_disk_state();

    let Screen::Form(mut form) = app.format_options_form(&state) else {
        panic!("expected options form");
    };
    fill_field(
        &mut form,
        "key source",
        crate::app::form::FORMAT_KEY_SOURCE_CREATE,
    );
    crate::app::form::sync_format_form(&mut form, &app.settings.keyfile_dir);
    fill_field(&mut form, "new keyfile", &keyfile.to_string_lossy());
    let Screen::Confirm { action, .. } = app
        .submit_format_options(form, Box::new(state))
        .unwrap()
        .unwrap()
    else {
        panic!("expected confirmation");
    };
    let screen = app.run_confirmed(action, "FORMAT").unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected post-format form, got {screen:?}");
    };
    let field = form
        .fields
        .iter()
        .find(|field| field.label == "key file")
        .unwrap();
    assert_eq!(field.browse_start, Some(app.settings.keyfile_dir.clone()));
}

#[test]
fn add_key_form_shows_hardware_sources_only_for_add_key() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    // Unknown device probes as LUKS2; hardware choices are shown.
    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    let new_source = form
        .fields
        .iter()
        .find(|f| f.label == "new source")
        .unwrap();
    assert_eq!(
        new_source.choices.as_ref().unwrap(),
        &vec![
            "passphrase".to_string(),
            "key file".to_string(),
            "fido2".to_string(),
            "tpm2".to_string(),
            "pkcs11".to_string(),
        ]
    );
    assert!(!form.fields.iter().any(|f| f.label == "fido2 device"));

    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let labels: Vec<String> = form.fields.iter().map(|f| f.label.clone()).collect();
    assert!(labels.contains(&"fido2 device".to_string()));
    assert!(labels.contains(&"fido2 client pin".to_string()));
    assert!(labels.contains(&"fido2 user presence".to_string()));
    assert!(labels.contains(&"fido2 user verification".to_string()));
    assert!(!labels.contains(&"fido2 pin".to_string()));
    assert!(!labels.contains(&"slot (empty = next)".to_string()));
    assert!(!labels.contains(&"advanced options".to_string()));
    assert!(form.note.is_none());

    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "yes".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(form
        .fields
        .iter()
        .any(|f| f.label == "fido2 pin" && f.secret));

    let Screen::Form(form) = app.change_key_form("/dev/sda1".into(), Some(0)) else {
        panic!("expected form");
    };
    let new_source = form
        .fields
        .iter()
        .find(|f| f.label == "new source")
        .unwrap();
    assert_eq!(
        new_source.choices.as_ref().unwrap(),
        &vec![
            "passphrase".to_string(),
            "key file".to_string(),
            "fido2".to_string(),
            "tpm2".to_string(),
            "pkcs11".to_string(),
        ]
    );
}

#[test]
fn add_key_hardware_pin_field_zeroized_when_disabled() {
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "yes".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 pin")
        .unwrap()
        .value = "secret".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "no".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(!form.fields.iter().any(|f| f.label == "fido2 pin"));
    // secret was in the old cloned fields and dropped/zeroized by FormField::drop.
}

#[test]
fn add_key_tpm2_fields_and_crypttab_update_toggle() {
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: Some("root".into()),
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    let labels: Vec<String> = form.fields.iter().map(|f| f.label.clone()).collect();
    assert!(labels.contains(&"tpm2 device".to_string()));
    assert!(labels.contains(&"tpm2 pcrs".to_string()));
    assert!(labels.contains(&"tpm2 pin".to_string()));
    assert!(labels.contains(&"update crypttab entry".to_string()));
    assert_eq!(form.value_by_label("update crypttab entry"), "yes");
    assert!(!labels.contains(&"tpm2 pin secret".to_string()));
    form.fields
        .iter_mut()
        .find(|f| f.label == "tpm2 pin")
        .unwrap()
        .value = "yes".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    assert!(form
        .fields
        .iter()
        .any(|f| f.label == "tpm2 pin secret" && f.secret));
}

fn luks2_dump() -> &'static str {
    "LUKS header information\nVersion:        2\nUUID:           abc\n\nKeyslots:\n  0: luks2\n\tKey:        512 bits\n\tPriority:   normal\n\tCipher:     aes-xts-plain64\n\tPBKDF:      argon2id\n"
}

#[test]
fn add_key_hardware_submit_reports_manual_update_for_ambiguous_crypttab() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256 (256)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    std::fs::write(
        &ctx.crypttab_path,
        "root /dev/sda1 none luks\nroot2 /dev/sda1 none luks\n",
    )
    .unwrap();
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None, // ambiguous => no toggle shown
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected confirm");
    };
    assert!(text.contains("Multiple crypttab entries match; update manually."));
    match action {
        ConfirmAction::EnrollToken { crypttab_entry, .. } => {
            assert_eq!(crypttab_entry, None);
        }
        other => panic!("unexpected action: {other:?}"),
    }
}

#[test]
fn add_key_hardware_submit_refuses_bad_inputs() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_regular("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    // existing key file "-" is refused
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "key file".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing key file path")
        .unwrap()
        .value = "-".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form.error.as_deref().unwrap_or("").contains("not '-'"));

    // invalid fido2 device path
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 device")
        .unwrap()
        .value = "-bad".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form.error.as_deref().unwrap_or("").contains("fido2 device"));

    // invalid tpm2 pcr syntax
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "tpm2 pcrs")
        .unwrap()
        .value = "-7".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form.error.as_deref().unwrap_or("").contains("tpm2 pcrs"));
}

#[test]
fn add_key_hardware_submit_refuses_missing_tool_and_builds_confirm() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new().with_regular("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    // preserve lost existing passphrase; set it
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form
        .error
        .as_deref()
        .unwrap_or("")
        .contains("systemd-cryptenroll not found"));

    // Now with tool present and version ok.
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256 (256-1)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    std::fs::write(
        &ctx.crypttab_path,
        "root /dev/sda1 none luks
",
    )
    .unwrap();
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: Some("root".into()),
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected confirm");
    };
    assert!(!text.contains("fido2"));
    assert!(text.contains("tpm2"));
    assert!(text.contains("tpm2-device=auto"));
    assert!(!text.contains("old")); // no secret
    match action {
        ConfirmAction::EnrollToken {
            crypttab_entry,
            crypttab_token_additions,
            ..
        } => {
            assert_eq!(crypttab_entry.as_deref(), Some("root"));
            assert!(crypttab_token_additions
                .iter()
                .any(|o| o == "tpm2-device=auto"));
            assert!(crypttab_token_additions.iter().any(|o| o == "tpm2-pcrs=7"));
        }
        other => panic!("unexpected action: {other:?}"),
    }
}

#[test]
fn add_key_hardware_submit_refuses_detached_header_luks1_and_old_systemd_pin() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(
                "LUKS header information\nVersion:        1\nUUID: abc\n\nKey Slot 0: ENABLED\n",
            );
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 255 (255)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form.error.as_deref().unwrap_or("").contains("LUKS2"));

    // old systemd + pin
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 255 (255)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "yes".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 pin")
        .unwrap()
        .value = "1234".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form
        .error
        .as_deref()
        .unwrap_or("")
        .contains("PIN enrollment needs systemd 256+"));
}

#[test]
fn add_key_hardware_submit_unknown_version_pin_refused_and_no_pin_reaches_confirm() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::fail(1, "not a systemd version");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "yes".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 pin")
        .unwrap()
        .value = "1234".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    assert!(form
        .error
        .as_deref()
        .unwrap_or("")
        .contains("PIN enrollment needs systemd 256+"));
    let enroll_calls = runner.calls_for("/usr/bin/systemd-cryptenroll");
    assert_eq!(enroll_calls.len(), 1, "{enroll_calls:?}");
    assert_eq!(enroll_calls[0].args, vec!["--version"]);

    // No PIN + unknown version: confirm is allowed, no enrollment has run yet.
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::fail(1, "not a systemd version");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    assert!(
        matches!(screen, Screen::Confirm { .. }),
        "expected confirm, got {screen:?}"
    );
    let enroll_calls = runner.calls_for("/usr/bin/systemd-cryptenroll");
    assert_eq!(enroll_calls.len(), 1, "{enroll_calls:?}");
    assert_eq!(enroll_calls[0].args, vec!["--version"]);
}

#[test]
fn add_key_tpm2_empty_pcrs_warning_can_be_confirmed_without_losing_secrets() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256 (256)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old-secret".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "tpm2 pcrs")
        .unwrap()
        .value = String::new();
    form.fields
        .iter_mut()
        .find(|f| f.label == "tpm2 pin")
        .unwrap()
        .value = "yes".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old-secret".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "tpm2 pin secret")
        .unwrap()
        .value = "1234".into();

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected warning form");
    };
    let err = form.error.as_deref().unwrap_or("");
    assert!(err.contains("Empty PCRs bind the TPM2 token"));
    assert!(err.contains("Press Enter again to continue."));
    assert!(!err.contains("1234"));
    assert!(!err.contains("old-secret"));
    assert!(form.warning_confirmed);
    assert_eq!(
        form.value_by_label("existing passphrase"),
        "old-secret",
        "existing secret must survive warning bounce"
    );
    assert_eq!(
        form.value_by_label("tpm2 pin secret"),
        "1234",
        "PIN must survive warning bounce"
    );

    // Second submit should accept the warning and proceed to confirm.
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected confirm after warning confirmation, got {screen:?}");
    };
    assert!(!text.contains("1234"));
    assert!(!text.contains("old-secret"));
    match action {
        ConfirmAction::EnrollToken { options, .. } => {
            assert!(matches!(
                options,
                crate::actions::enroll::HardwareEnrollOptions::Tpm2(_)
            ));
        }
        other => panic!("unexpected action: {other:?}"),
    }
}

#[test]
fn add_key_fido2_no_pin_no_presence_warning_can_be_confirmed() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256 (256)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "passphrase".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old-secret".into();
    // no pin + no presence => warning
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "no".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 user presence")
        .unwrap()
        .value = "no".into();
    sync_key_form(&mut form, std::path::Path::new(VOLUME_KEYS_DIR));
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
        .unwrap()
        .value = "old-secret".into();

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected warning form");
    };
    let err = form.error.as_deref().unwrap_or("");
    assert!(err.contains("without a client PIN and without user presence"));
    assert!(!err.contains("old-secret"));
    assert!(form.warning_confirmed);
    assert_eq!(form.value_by_label("existing passphrase"), "old-secret");

    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Confirm { .. } = screen else {
        panic!("expected confirm after warning confirmation, got {screen:?}");
    };
}

#[test]
fn confirm_enroll_token_success_and_missing_token() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let runner = MockRunner::new();
    let dumps = std::sync::Arc::new(AtomicUsize::new(0));
    let dumps2 = dumps.clone();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") && args.iter().any(|a| a == "--dump-json-metadata") {
            let n = dumps2.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return crate::backend::CommandOutput::ok(r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
            }
            return crate::backend::CommandOutput::ok(r#"{"tokens":{"3":{"type":"systemd-tpm2","keyslots":["1"]}},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
        }
        if args.first().map(String::as_str) == Some("open") {
            return crate::backend::CommandOutput::ok("");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let action = ConfirmAction::EnrollToken {
        device: "/dev/sda1".into(),
        probe_target: "/dev/sda1".into(),
        options: crate::actions::enroll::HardwareEnrollOptions::Tpm2(
            crate::actions::enroll::Tpm2EnrollOptions {
                device: "auto".into(),
                pcrs: "7".into(),
                with_pin: false,
            },
        ),
        unlock: crate::actions::enroll::UnlockSource::KeyFile(std::path::PathBuf::from(
            "/tmp/existing.key",
        )),
        existing_key_secret: None,
        credential: None,
        crypttab_entry: None,
        crypttab_entry_hint: None,
        crypttab_token_additions: vec!["tpm2-device=auto".into(), "tpm2-pcrs=7".into()],
        wipe_slot_after: None,
    };
    let screen = app.run_confirmed(action, "").unwrap();
    match screen {
        Screen::Back => {}
        other => panic!("expected Back, got {other:?}"),
    }
    assert!(app.status.as_ref().unwrap().title.contains("token 3"));
    assert!(app.status.as_ref().unwrap().title.contains("slot 1"));

    // Missing token case
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump")
            && args.iter().any(|a| a == "--dump-json-metadata")
        {
            return crate::backend::CommandOutput::ok(
                r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#,
            );
        }
        if args.first().map(String::as_str) == Some("open") {
            return crate::backend::CommandOutput::ok("");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |_, _| {
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let action = ConfirmAction::EnrollToken {
        device: "/dev/sda1".into(),
        probe_target: "/dev/sda1".into(),
        options: crate::actions::enroll::HardwareEnrollOptions::Tpm2(
            crate::actions::enroll::Tpm2EnrollOptions {
                device: "auto".into(),
                pcrs: "7".into(),
                with_pin: false,
            },
        ),
        unlock: crate::actions::enroll::UnlockSource::KeyFile(std::path::PathBuf::from(
            "/tmp/existing.key",
        )),
        existing_key_secret: None,
        credential: None,
        crypttab_entry: None,
        crypttab_entry_hint: None,
        crypttab_token_additions: vec![],
        wipe_slot_after: None,
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Message { title, text } = screen else {
        panic!("expected message");
    };
    assert_eq!(title, "enroll uncertain");
    assert!(text.contains("keyslot may exist"));
}

#[test]
fn confirm_enroll_token_updates_crypttab_dirty() {
    let runner = MockRunner::new();
    let dumps = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dumps2 = dumps.clone();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") && args.iter().any(|a| a == "--dump-json-metadata") {
            let n = dumps2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                return crate::backend::CommandOutput::ok(r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
            }
            return crate::backend::CommandOutput::ok(r#"{"tokens":{"7":{"type":"systemd-fido2","keyslots":["2"]}},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
        }
        if args.first().map(String::as_str) == Some("open") { return crate::backend::CommandOutput::ok(""); }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |_, _| {
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    std::fs::write(&ctx.crypttab_path, "root /dev/sda1 none luks,discard\n").unwrap();
    let mut app = App::new(&ctx);

    let action = ConfirmAction::EnrollToken {
        device: "/dev/sda1".into(),
        probe_target: "/dev/sda1".into(),
        options: crate::actions::enroll::HardwareEnrollOptions::Fido2(
            crate::actions::enroll::Fido2EnrollOptions {
                device: "auto".into(),
                with_client_pin: false,
                with_user_presence: true,
                with_user_verification: false,
            },
        ),
        unlock: crate::actions::enroll::UnlockSource::KeyFile(std::path::PathBuf::from(
            "/tmp/existing.key",
        )),
        existing_key_secret: None,
        credential: None,
        crypttab_entry: Some("root".into()),
        crypttab_entry_hint: None,
        crypttab_token_additions: vec!["fido2-device=auto".into()],
        wipe_slot_after: None,
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Crypttab { doc, dirty, .. } = screen else {
        panic!("expected crypttab");
    };
    assert!(dirty);
    let entry = doc
        .entries()
        .into_iter()
        .find(|e| e.name == "root")
        .unwrap();
    assert!(entry.options.iter().any(|o| o == "discard"));
    assert!(entry.options.iter().any(|o| o == "fido2-device=auto"));
}

#[test]
fn confirm_enroll_token_crypttab_read_failure_reports_success_no_change() {
    let runner = MockRunner::new();
    let dumps = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dumps2 = dumps.clone();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") && args.iter().any(|a| a == "--dump-json-metadata") {
            let n = dumps2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                return crate::backend::CommandOutput::ok(r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
            }
            return crate::backend::CommandOutput::ok(r#"{"tokens":{"1":{"type":"systemd-tpm2","keyslots":["0"]}},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
        }
        if args.first().map(String::as_str) == Some("open") { return crate::backend::CommandOutput::ok(""); }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |_, _| {
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    // Make crypttab unreadable as a file by creating a directory at that path.
    std::fs::create_dir_all(&ctx.crypttab_path).unwrap();
    let mut app = App::new(&ctx);

    let action = ConfirmAction::EnrollToken {
        device: "/dev/sda1".into(),
        probe_target: "/dev/sda1".into(),
        options: crate::actions::enroll::HardwareEnrollOptions::Tpm2(
            crate::actions::enroll::Tpm2EnrollOptions {
                device: "auto".into(),
                pcrs: "7".into(),
                with_pin: false,
            },
        ),
        unlock: crate::actions::enroll::UnlockSource::KeyFile(std::path::PathBuf::from(
            "/tmp/existing.key",
        )),
        existing_key_secret: None,
        credential: None,
        crypttab_entry: Some("root".into()),
        crypttab_entry_hint: None,
        crypttab_token_additions: vec!["tpm2-device=auto".into()],
        wipe_slot_after: None,
    };
    let screen = app.run_confirmed(action, "").unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    let status = app.status.as_ref().expect("status");
    assert_eq!(status.kind, StatusKind::Success);
    assert!(status.title.contains("Enrolled"));
    assert!(status.title.contains("no crypttab change was made"));
}

#[test]
fn confirm_enroll_token_missing_crypttab_entry_reports_success_no_change() {
    let runner = MockRunner::new();
    let dumps = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dumps2 = dumps.clone();
    runner.on("cryptsetup", move |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") && args.iter().any(|a| a == "--dump-json-metadata") {
            let n = dumps2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                return crate::backend::CommandOutput::ok(r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
            }
            return crate::backend::CommandOutput::ok(r#"{"tokens":{"2":{"type":"systemd-fido2","keyslots":["1"]}},"keyslots":{},"segments":{},"config":{},"digests":{}}"#);
        }
        if args.first().map(String::as_str) == Some("open") { return crate::backend::CommandOutput::ok(""); }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |_, _| {
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_regular("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    std::fs::write(&ctx.crypttab_path, "other /dev/sdb1 none luks\n").unwrap();
    let mut app = App::new(&ctx);

    let action = ConfirmAction::EnrollToken {
        device: "/dev/sda1".into(),
        probe_target: "/dev/sda1".into(),
        options: crate::actions::enroll::HardwareEnrollOptions::Fido2(
            crate::actions::enroll::Fido2EnrollOptions {
                device: "auto".into(),
                with_client_pin: false,
                with_user_presence: true,
                with_user_verification: false,
            },
        ),
        unlock: crate::actions::enroll::UnlockSource::KeyFile(std::path::PathBuf::from(
            "/tmp/existing.key",
        )),
        existing_key_secret: None,
        credential: None,
        crypttab_entry: Some("root".into()),
        crypttab_entry_hint: None,
        crypttab_token_additions: vec!["fido2-device=auto".into()],
        wipe_slot_after: None,
    };
    let screen = app.run_confirmed(action, "").unwrap();
    assert!(matches!(screen, Screen::Back), "{screen:?}");
    let status = app.status.as_ref().expect("status");
    assert_eq!(status.kind, StatusKind::Success);
    assert!(status.title.contains("was not found"));
    assert!(status.title.contains("no crypttab change was made"));
}

#[test]
fn form_defaults_use_configured_backup_dir() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let dir = tempfile::tempdir().unwrap();
    let backup_dir = dir.path().join("backups");
    let ctx = Context::new(&runner, &fs)
        .with_crypttab(dir.path().join("crypttab"))
        .with_backup_dir(backup_dir.clone());
    let app = App::new(&ctx);

    let Screen::Form(form) = app.header_backup_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    assert_eq!(
        form.value_by_label("output path"),
        backup_dir.join("headers/sda1.bak").to_string_lossy()
    );

    let Screen::Form(form) = app.token_export_form("/dev/sda1".into(), 0) else {
        panic!("expected form");
    };
    assert_eq!(
        form.value_by_label("output path"),
        backup_dir
            .join("tokens/sda1.token-0.json")
            .to_string_lossy()
    );

    let Screen::Form(form) = app.token_import_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    assert_eq!(
        form.fields
            .iter()
            .find(|field| field.label == "json file")
            .unwrap()
            .browse_start,
        Some(crate::paths::token_export_dir(&backup_dir))
    );

    let state = format_disk_state();
    let Screen::Form(form) = app.format_options_form(&state) else {
        panic!("expected form");
    };
    assert_eq!(
        form.fields
            .iter()
            .find(|field| field.label == "detached header (optional)")
            .unwrap()
            .browse_start,
        Some(crate::paths::header_backup_dir(&backup_dir))
    );

    let header = crate::model::LuksHeader {
        version: 2,
        uuid: "uuid".into(),
        label: None,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: vec![
            crate::model::KeySlot {
                id: 0,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
            crate::model::KeySlot {
                id: 1,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: None,
                iterations: None,
                memory_kib: None,
                threads: None,
            },
        ],
        tokens: vec![crate::model::LuksToken {
            id: 7,
            kind: "systemd-tpm2".into(),
            keyslots: vec![1],
            metadata: Default::default(),
        }],
        requirements: vec![],
    };
    let removal = crate::actions::removal_from_slot(&header, 1);
    let Screen::Form(mut form) = app.remove_key_form("/dev/sda1".into(), 1, &removal, &header)
    else {
        panic!("expected form");
    };
    crate::app::cycle_form_choice(
        &mut form,
        true,
        &app.settings.keyfile_dir,
        &app.ctx.backup_dir,
        &crate::app::key_source::KeySourceCaps::passphrase_only(),
    );
    let backup = form.value_by_label("header backup path");
    assert!(
        backup.starts_with(backup_dir.join("headers").to_string_lossy().as_ref()),
        "backup path did not use configured backup_dir: {backup}"
    );
    assert!(backup.contains("pre-token-remove"), "{backup}");
}

#[test]
fn settings_screen_shows_all_rows_in_order_and_browses_path_rows() {
    let runner = MockRunner::new();
    let fs = FakeFs::new();
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.screen = Screen::Settings {
        selected: 4,
        picker: None,
    };

    let backend = ratatui::backend::TestBackend::new(80, 20);
    let mut terminal = ratatui::Terminal::new(backend).unwrap();
    let mut render_text = |app: &App<'_>| {
        terminal
            .draw(|frame| crate::render::render(frame, app))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>()
    };

    let text = render_text(&app);
    let mut previous = 0;
    for label in [
        "unlock target (s)",
        "probe workers",
        "color",
        "key directory",
        "backup directory",
        "crypttab path",
    ] {
        let position = text
            .find(label)
            .unwrap_or_else(|| panic!("missing {label} in:\n{text}"));
        assert!(
            position >= previous,
            "{label} out of order in settings screen:\n{text}"
        );
        previous = position;
    }

    for row in 0..6 {
        app.screen = Screen::Settings {
            selected: row,
            picker: None,
        };
        let text = render_text(&app);
        assert_eq!(
            text.contains("F2 browse"),
            (3..=5).contains(&row),
            "browse hint wrong on settings row {row}:\n{text}"
        );
    }
}

#[test]
fn interactive_plan_runs_when_no_terminal_is_attached() {
    let runner = crate::testkit::MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        assert!(args.contains(&"--token-only".to_string()));
        crate::backend::CommandOutput::ok("ok")
    });
    let fs = crate::testkit::FakeFs::new();
    let ctx = Context::new(&runner, &fs);
    let mut app = App::new(&ctx);
    let mut plan = crate::actions::CommandPlan::new(
        "cryptsetup",
        vec!["--token-only".into(), "/dev/sda1".into()],
    );
    plan.interactive = true;
    let output = app.run_plan("Testing...", &plan);
    assert!(output.success);
    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 1);
}

#[test]
fn non_interactive_plan_still_uses_animated_runner() {
    let runner = crate::testkit::MockRunner::new();
    runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok("ok"));
    let fs = crate::testkit::FakeFs::new();
    let ctx = Context::new(&runner, &fs);
    let mut app = App::new(&ctx);
    let plan =
        crate::actions::CommandPlan::new("cryptsetup", vec!["luksDump".into(), "/dev/sda1".into()]);
    let output = app.run_plan("Dumping...", &plan);
    assert!(output.success);
    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 1);
}

#[test]
fn interactive_step_uses_handoff() {
    let runner = crate::testkit::MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "fail") {
            return crate::backend::CommandOutput::fail(1, "boom");
        }
        crate::backend::CommandOutput::ok("ok")
    });
    let fs = crate::testkit::FakeFs::new();
    let ctx = Context::new(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut interactive = crate::actions::CommandPlan::new(
        "cryptsetup",
        vec!["luksAddKey".into(), "--token-only".into()],
    );
    interactive.interactive = true;
    let non_interactive =
        crate::actions::CommandPlan::new("cryptsetup", vec!["luksDump".into(), "/dev/sda1".into()]);
    let steps = vec![
        crate::actions::PlanStep {
            label: "interactive".into(),
            plan: interactive,
        },
        crate::actions::PlanStep {
            label: "dump".into(),
            plan: non_interactive.clone(),
        },
    ];
    let results = app.run_steps_with_handoff(&steps).unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].0, "interactive");
    assert_eq!(results[1].0, "dump");
    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 2);

    // Failure case: second step must not run, message lists the failure.
    runner.clear_calls();
    let mut failing = crate::actions::CommandPlan::new("cryptsetup", vec!["fail".into()]);
    failing.interactive = true;
    let steps = vec![
        crate::actions::PlanStep {
            label: "first".into(),
            plan: failing,
        },
        crate::actions::PlanStep {
            label: "second".into(),
            plan: non_interactive,
        },
    ];
    let err = app.run_steps_with_handoff(&steps).unwrap_err().to_string();
    assert!(err.contains("step 'first' failed"));
    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 1, "second step must not run after failure");
}

#[test]
fn add_key_fido2_authorize_requires_explicit_device_when_enrolling_fido2() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "fido2".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing fido2 device")
    {
        f.value = "auto".into();
    }
    if let Some(f) = form.fields.iter_mut().find(|f| f.label == "fido2 device") {
        f.value = "/dev/hidraw1".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
    {
        f.value = "no".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 user presence")
    {
        f.value = "yes".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 user verification")
    {
        f.value = "no".into();
    }

    let screen = app
        .submit_add_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    let err = form.error.unwrap_or_default();
    assert!(err.contains("explicit /dev/hidrawN path"), "{err}");
}

#[test]
fn change_key_fido2_authorize_requires_explicit_device_when_enrolling_fido2() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Form(mut form) = app.change_key_form("/dev/sda1".into(), None) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "fido2".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "current fido2 device")
    {
        f.value = "auto".into();
    }
    if let Some(f) = form.fields.iter_mut().find(|f| f.label == "fido2 device") {
        f.value = "/dev/hidraw1".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
    {
        f.value = "no".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 user presence")
    {
        f.value = "yes".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 user verification")
    {
        f.value = "no".into();
    }

    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    let err = form.error.unwrap_or_default();
    assert!(err.contains("explicit /dev/hidrawN path"), "{err}");
}

#[test]
fn add_key_fido2_authorize_allows_auto_when_enrolling_tpm2() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "existing source")
        .unwrap()
        .value = "fido2".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "tpm2".into();
    app.sync_key_form(&mut form);
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing fido2 device")
    {
        f.value = "auto".into();
    }
    if let Some(f) = form.fields.iter_mut().find(|f| f.label == "tpm2 device") {
        f.value = "auto".into();
    }
    if let Some(f) = form.fields.iter_mut().find(|f| f.label == "tpm2 pcrs") {
        f.value = "7".into();
    }
    if let Some(f) = form.fields.iter_mut().find(|f| f.label == "tpm2 pin") {
        f.value = "no".into();
    }

    let screen = app
        .submit_add_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    // It should NOT fail with the FIDO2-auto error; it may fail later (e.g. missing cryptenroll) which is fine.
    match screen {
        Screen::Form(form) => {
            let err = form.error.unwrap_or_default();
            assert!(
                !err.contains("explicit /dev/hidrawN path"),
                "should not reject fido2 auto when enrolling tpm2: {err}"
            );
        }
        Screen::Confirm { .. } | Screen::Message { .. } => {}
        other => panic!("unexpected screen: {other:?}"),
    }
}

#[test]
fn change_key_toggling_new_source_preserves_slot() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.change_key_form("/dev/sda1".into(), None) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "slot (empty = auto)")
        .unwrap()
        .value = "3".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "old slot to wipe (empty = enroll only)")
            .unwrap()
            .value,
        "3"
    );
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "slot (empty = auto)")
            .unwrap()
            .value,
        "3"
    );
}

#[test]
fn toggling_source_preserves_fido2_device_and_pin() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 device")
        .unwrap()
        .value = "/dev/hidraw1".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "yes".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 pin")
        .unwrap()
        .value = "123456".into();

    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);

    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "fido2 device")
            .unwrap()
            .value,
        "/dev/hidraw1"
    );
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "fido2 client pin")
            .unwrap()
            .value,
        "yes"
    );
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "fido2 pin")
            .unwrap()
            .value,
        "123456"
    );
}

#[test]
fn toggling_source_preserves_key_file_path() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
        .unwrap()
        .value = "/tmp/new.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "new key file path")
            .unwrap()
            .value,
        "/tmp/new.key"
    );
}

#[test]
fn add_key_form_defaults_new_keyfile_to_the_display_name() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let keys = tempfile::tempdir().unwrap();
    app.settings.keyfile_dir = keys.path().to_path_buf();
    let mut device = test_device(None);
    device.key = "/dev/sda1".into();
    device.name = "-".into();
    device.display = Some("cachy".into());
    app.devices = vec![device];

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == "new source")
        .unwrap();
    app.handle_form_key(&mut form, KeyEvent::new(KeyCode::Right, KeyModifiers::NONE))
        .unwrap();

    assert_eq!(form.value_by_label("new source"), SOURCE_KEY_FILE);
    assert_eq!(
        form.value_by_label("new key file path"),
        keys.path().join("cachy.key").to_string_lossy()
    );
    assert_eq!(
        form.cursor,
        form.fields[form.focus].value.chars().count(),
        "filling the parked key path must not move the cursor of the focused choice"
    );
}

#[test]
fn add_key_form_skips_an_existing_keyfile() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let keys = tempfile::tempdir().unwrap();
    app.settings.keyfile_dir = keys.path().to_path_buf();
    std::fs::write(keys.path().join("cachy.key"), b"existing").unwrap();
    let mut device = test_device(None);
    device.key = "/dev/sda1".into();
    device.name = "-".into();
    device.display = Some("cachy".into());
    app.devices = vec![device];

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.focus = form
        .fields
        .iter()
        .position(|field| field.label == "new source")
        .unwrap();
    app.handle_form_key(&mut form, KeyEvent::new(KeyCode::Right, KeyModifiers::NONE))
        .unwrap();

    assert_eq!(form.value_by_label("new source"), SOURCE_KEY_FILE);
    assert_eq!(
        form.value_by_label("new key file path"),
        keys.path().join("cachy-1.key").to_string_lossy()
    );
}

#[test]
fn toggling_current_source_preserves_change_key_fields() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.change_key_form("/dev/sda1".into(), None) else {
        panic!("expected form");
    };
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "current key file path")
        .unwrap()
        .value = "/tmp/old.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "current key file path")
            .unwrap()
            .value,
        "/tmp/old.key"
    );
}

#[test]
fn restored_parked_field_is_removed_from_parking() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
        .unwrap()
        .value = "/tmp/new.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    assert!(form
        .parked_fields
        .iter()
        .any(|f| f.label == "new key file path"));
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    assert!(!form
        .parked_fields
        .iter()
        .any(|f| f.label == "new key file path"));
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "new key file path")
            .unwrap()
            .value,
        "/tmp/new.key"
    );
}

#[test]
fn zeroize_secrets_clears_parked_secret_values() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
        .unwrap()
        .value = "yes".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "fido2 pin")
        .unwrap()
        .value = "123456".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    assert!(form
        .parked_fields
        .iter()
        .any(|f| f.label == "fido2 pin" && f.value == "123456"));
    form.zeroize_secrets();
    assert!(form
        .parked_fields
        .iter()
        .all(|f| f.label != "fido2 pin" || f.value.is_empty()));
}

#[test]
fn parking_the_same_label_twice_keeps_the_newest_value() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
        .unwrap()
        .value = "/tmp/old.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
        .unwrap()
        .value = "/tmp/new.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "passphrase".into();
    app.sync_key_form(&mut form);
    let matches: Vec<_> = form
        .parked_fields
        .iter()
        .filter(|f| f.label == "new key file path")
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].value, "/tmp/new.key");
}

#[test]
fn hardware_form_with_all_supported_caps_has_no_source_desync() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let Screen::Form(mut form) = app.add_key_form("/dev/sda1".into()) else {
        panic!("expected form");
    };
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &crate::app::key_source::KeySourceCaps::all_supported(),
    );
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &crate::app::key_source::KeySourceCaps::all_supported(),
    );
    assert_eq!(
        form.fields
            .iter()
            .find(|f| f.label == "new source")
            .unwrap()
            .value,
        "fido2"
    );
    assert!(form.fields.iter().any(|f| f.label == "fido2 device"));
}

#[test]
fn change_key_wipe_rejects_non_numeric_slot() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/tmp/existing.key");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Form(mut form) = app.change_key_form("/dev/sda1".into(), None) else {
        panic!("expected form");
    };
    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "key file".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "fido2".into();
    app.sync_key_form(&mut form);
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "current key file path")
    {
        f.value = "/tmp/existing.key".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "old slot to wipe (empty = enroll only)")
    {
        f.value = "abc".into();
    }
    if let Some(f) = form.fields.iter_mut().find(|f| f.label == "fido2 device") {
        f.value = "auto".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 client pin")
    {
        f.value = "no".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 user presence")
    {
        f.value = "yes".into();
    }
    if let Some(f) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "fido2 user verification")
    {
        f.value = "no".into();
    }

    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error");
    };
    let err = form.error.unwrap_or_default();
    assert!(err.contains("slot must be a number or empty"), "{err}");
}

fn luks2_dump_with_slots(slots: &[u32]) -> String {
    let mut text = String::from(
        "LUKS header information\nVersion:        2\nUUID:           test-uuid\n\nKeyslots:\n",
    );
    for slot in slots {
        text.push_str(&format!(
            "  {slot}: luks2\n\tKey:        512 bits\n\tPBKDF:      argon2id\n"
        ));
    }
    text
}

fn set_form_field(form: &mut Form, label: &str, value: &str) {
    let index = form
        .fields
        .iter()
        .position(|field| field.label == label)
        .unwrap_or_else(|| {
            panic!(
                "missing field {label}: {:?}",
                form.fields.iter().map(|f| &f.label).collect::<Vec<_>>()
            )
        });
    form.fields[index].value = value.into();
}

/// Change key form configured for a hardware (FIDO2) new source, a
/// passphrase current source, and the given old slot to wipe.
fn change_key_hardware_wipe_form(app: &App<'_>, slot: &str) -> Form {
    let Screen::Form(mut form) = app.change_key_form("/dev/sda1".into(), None) else {
        panic!("expected change key form");
    };
    set_form_field(&mut form, "new source", "fido2");
    app.sync_key_form(&mut form);
    set_form_field(&mut form, "current passphrase", "old-secret");
    set_form_field(&mut form, "fido2 device", "/dev/hidraw1");
    set_form_field(&mut form, "fido2 client pin", "no");
    set_form_field(&mut form, "fido2 user presence", "yes");
    set_form_field(&mut form, "fido2 user verification", "no");
    set_form_field(&mut form, "old slot to wipe (empty = enroll only)", slot);
    form
}

fn change_key_wipe_runner(verify_succeeds: bool, enabled_slots: &[u32]) -> MockRunner {
    change_key_wipe_runner_with_tokens(verify_succeeds, enabled_slots, &[])
}

fn change_key_wipe_runner_with_tokens(
    verify_succeeds: bool,
    enabled_slots: &[u32],
    tokens: &[(u32, &str, &[u32])],
) -> MockRunner {
    change_key_wipe_runner_full(verify_succeeds, true, enabled_slots, tokens)
}

fn change_key_wipe_runner_full(
    verify_succeeds: bool,
    existing_verify_succeeds: bool,
    enabled_slots: &[u32],
    tokens: &[(u32, &str, &[u32])],
) -> MockRunner {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let runner = MockRunner::new();
    let json_calls = std::sync::Arc::new(AtomicUsize::new(0));
    let json_calls_for_mock = json_calls.clone();
    let verify_succeeds = std::sync::Arc::new(AtomicBool::new(verify_succeeds));
    let existing_verify_succeeds = std::sync::Arc::new(AtomicBool::new(existing_verify_succeeds));
    let mut dump = luks2_dump_with_slots(enabled_slots);
    if !tokens.is_empty() {
        dump.push_str("Tokens:\n");
        for (id, kind, slots) in tokens {
            dump.push_str(&format!("  {id}: {kind}\n"));
            for slot in *slots {
                dump.push_str(&format!("\tKeyslot:  {slot}\n"));
            }
        }
    }
    runner.on("cryptsetup", move |args, _| {
        if args.iter().any(|arg| arg == "--dump-json-metadata") {
            let n = json_calls_for_mock.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return crate::backend::CommandOutput::ok(
                    r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#,
                );
            }
            return crate::backend::CommandOutput::ok(
                r#"{"tokens":{"1":{"type":"systemd-fido2","keyslots":["2"]}},"keyslots":{},"segments":{},"config":{},"digests":{}}"#,
            );
        }
        match args.first().map(String::as_str) {
            Some("open") => {
                // Existing-key verification must pass; only the token-only
                // verification is scripted.
                if args.iter().any(|arg| arg == "--token-only") {
                    if verify_succeeds.load(Ordering::SeqCst) {
                        crate::backend::CommandOutput::ok("")
                    } else {
                        crate::backend::CommandOutput::fail(1, "token did not unlock")
                    }
                } else if existing_verify_succeeds.load(Ordering::SeqCst) {
                    crate::backend::CommandOutput::ok("")
                } else {
                    crate::backend::CommandOutput::fail(1, "No key available with this passphrase.")
                }
            }
            Some("luksHeaderBackup") => {
                let pos = args
                    .iter()
                    .position(|arg| arg == "--header-backup-file")
                    .expect("backup file argument");
                std::fs::write(&args[pos + 1], b"header").unwrap();
                crate::backend::CommandOutput::ok("")
            }
            Some("luksDump") => crate::backend::CommandOutput::ok(dump.clone()),
            Some("token") => match args.get(1).map(String::as_str) {
                Some("export") => {
                    crate::backend::CommandOutput::ok(r#"{"type":"systemd-fido2"}"#)
                }
                Some("remove") => crate::backend::CommandOutput::ok(""),
                _ => crate::backend::CommandOutput::fail(1, "unexpected token command"),
            },
            _ => crate::backend::CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", |_, _| {
        crate::backend::CommandOutput::ok("")
    });
    runner
}

fn change_key_wipe_context<'a>(
    runner: &'a MockRunner,
    fs: &'a FakeFs,
    dir: &tempfile::TempDir,
) -> Context<'a> {
    Context::new(runner, fs)
        .with_crypttab(dir.path().join("crypttab"))
        .with_backup_dir(dir.path().join("backups"))
}

fn change_key_wipe_fs() -> FakeFs {
    FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
}

#[test]
fn change_key_wipe_requires_new_token_verification() {
    let runner = change_key_wipe_runner(false, &[0, 2]);
    let fs = change_key_wipe_fs();
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Message { title, text } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "not wiped");
    assert!(text.contains("did not unlock"), "{text}");
}

#[test]
fn change_key_enroll_reports_a_failed_existing_key_verification() {
    let runner = change_key_wipe_runner_full(true, false, &[0, 2], &[]);
    let fs = change_key_wipe_fs().with_regular("/tmp/old.key");
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut form = change_key_hardware_wipe_form(&app, "0");
    set_form_field(&mut form, "current source", "key file");
    app.sync_key_form(&mut form);
    set_form_field(&mut form, "current key file path", "/tmp/old.key");

    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Message { title, text } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "enroll failed");
    assert!(text.contains("No key available"), "{text}");
    let enroll_calls = runner.calls_for("/usr/bin/systemd-cryptenroll");
    assert!(
        enroll_calls.iter().all(|call| call.args == ["--version"]),
        "enrollment ran despite the failed verification: {enroll_calls:?}"
    );
}

#[test]
fn change_key_wipe_offers_confirm_after_verification() {
    let runner = change_key_wipe_runner(true, &[0, 2]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected wipe confirm, got {screen:?}");
    };
    assert!(matches!(
        action,
        ConfirmAction::WipeSlotAfterEnroll { slot: 0, .. }
    ));
    assert!(text.contains("sda1.pre-wipe.bak"), "{text}");
    assert!(text.contains("The new token was verified"), "{text}");
}

#[test]
fn change_key_wipe_keeps_temporary_key_file_alive() {
    let runner = change_key_wipe_runner(true, &[0, 2]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Confirm {
        action: ConfirmAction::WipeSlotAfterEnroll { secrets, .. },
        ..
    } = screen
    else {
        panic!("expected wipe confirm, got {screen:?}");
    };
    assert!(
        !secrets.is_empty(),
        "temporary key file was dropped too early"
    );
    assert!(
        secrets[0].path().exists(),
        "temporary key file {} is gone",
        secrets[0].path().display()
    );
}

#[test]
fn change_key_wipe_refuses_new_token_slot() {
    let runner = change_key_wipe_runner(true, &[0, 2]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "2");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Message { text, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert!(text.contains("is the new token's slot"), "{text}");
}

#[test]
fn change_key_wipe_refuses_last_enabled_slot() {
    let runner = change_key_wipe_runner(true, &[0]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Message { text, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert!(text.contains("would leave no usable key slot"), "{text}");
}

#[test]
fn change_key_enroll_and_crypttab_update_are_mutually_exclusive() {
    let runner = change_key_wipe_runner(true, &[0, 2]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    std::fs::write(&ctx.crypttab_path, "root /dev/sda1 none luks\n").unwrap();
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let ConfirmAction::EnrollToken {
        wipe_slot_after,
        crypttab_entry,
        ..
    } = action
    else {
        panic!("expected EnrollToken, got {action:?}");
    };
    assert_eq!(wipe_slot_after, Some(0));
    assert!(
        crypttab_entry.is_none(),
        "a planned wipe must suppress the crypttab update"
    );
}

#[test]
fn change_key_hardware_pin_requires_systemd_256() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::ok("")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 252 (252)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let mut form = change_key_hardware_wipe_form(&app, "");
    set_form_field(&mut form, "fido2 client pin", "yes");
    app.sync_key_form(&mut form);
    set_form_field(&mut form, "fido2 pin", "1234");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|s| s.contains("PIN enrollment needs systemd 256+")),
        "error: {:?}",
        form.error
    );
}

#[test]
fn change_key_wipe_requires_token_handler() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::ok("")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256 (256)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|error| error.contains("systemd-fido2")),
        "error: {:?}",
        form.error
    );
}

#[test]
fn change_key_wipe_requires_matching_token_handler() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::ok("")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::ok("systemd 256 (256)\n");
        }
        crate::backend::CommandOutput::fail(1, "unexpected")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-tpm2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form error, got {screen:?}");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|error| error.contains("systemd-fido2")),
        "error: {:?}",
        form.error
    );
    assert!(
        !runner
            .calls_for("cryptsetup")
            .iter()
            .any(|call| call.args.iter().any(|arg| arg == "--token-only")),
        "a token-only verification ran without the matching handler"
    );
}

#[derive(Clone, Copy)]
struct WipeAfterEnrollBehavior {
    backup_ok: bool,
    backup_matches: bool,
    wipe_ok: bool,
    export_ok: bool,
    token_remove_ok: bool,
    token_in_header: bool,
    token_other_slot: Option<u32>,
}

impl Default for WipeAfterEnrollBehavior {
    fn default() -> Self {
        Self {
            backup_ok: true,
            backup_matches: true,
            wipe_ok: true,
            export_ok: true,
            token_remove_ok: true,
            token_in_header: false,
            token_other_slot: None,
        }
    }
}

fn wipe_after_enroll_runner(backup_ok: bool, backup_matches: bool) -> MockRunner {
    wipe_after_enroll_runner_with(WipeAfterEnrollBehavior {
        backup_ok,
        backup_matches,
        ..WipeAfterEnrollBehavior::default()
    })
}

fn wipe_after_enroll_runner_with(behavior: WipeAfterEnrollBehavior) -> MockRunner {
    let runner = MockRunner::new();
    runner.on("cryptsetup", move |args, _| {
        match args.first().map(String::as_str) {
            Some("luksHeaderBackup") => {
                if !behavior.backup_ok {
                    return crate::backend::CommandOutput::fail(1, "backup failed");
                }
                let pos = args
                    .iter()
                    .position(|arg| arg == "--header-backup-file")
                    .expect("backup file argument");
                std::fs::write(&args[pos + 1], b"header").unwrap();
                crate::backend::CommandOutput::ok("")
            }
            Some("luksDump") if args.iter().any(|arg| arg == "--dump-json-metadata") => {
                crate::backend::CommandOutput::ok(
                    r#"{"tokens":{},"keyslots":{},"segments":{},"config":{},"digests":{}}"#,
                )
            }
            Some("luksDump") => {
                let is_backup = args.get(1).is_some_and(|arg| arg != "/dev/sda1");
                let uuid = if is_backup && !behavior.backup_matches {
                    "other-uuid"
                } else {
                    "test-uuid"
                };
                let tokens = if behavior.token_in_header {
                    let mut tokens =
                        "Tokens:\n  0: systemd-fido2\n\tKeyslot:  0\n".to_string();
                    if let Some(slot) = behavior.token_other_slot {
                        tokens.push_str(&format!("\tKeyslot:  {slot}\n"));
                    }
                    tokens
                } else {
                    String::new()
                };
                crate::backend::CommandOutput::ok(format!(
                    "LUKS header information\nVersion:        2\nUUID:           {uuid}\n\nKeyslots:\n  0: luks2\n  2: luks2\n{tokens}"
                ))
            }
            Some("token") => match args.get(1).map(String::as_str) {
                Some("export") if behavior.export_ok => {
                    crate::backend::CommandOutput::ok(r#"{"type":"systemd-fido2"}"#)
                }
                Some("export") => crate::backend::CommandOutput::fail(1, "export failed"),
                Some("remove") if behavior.token_remove_ok => {
                    crate::backend::CommandOutput::ok("")
                }
                Some("remove") => crate::backend::CommandOutput::fail(1, "remove failed"),
                _ => crate::backend::CommandOutput::fail(1, "unexpected token command"),
            },
            _ => crate::backend::CommandOutput::fail(1, "unexpected"),
        }
    });
    runner.on("/usr/bin/systemd-cryptenroll", move |args, _| {
        if args.iter().any(|arg| arg.starts_with("--wipe-slot")) && !behavior.wipe_ok {
            crate::backend::CommandOutput::fail(1, "wipe failed")
        } else {
            crate::backend::CommandOutput::ok("")
        }
    });
    runner
}

fn wipe_after_enroll_action(backup: std::path::PathBuf) -> ConfirmAction {
    ConfirmAction::WipeSlotAfterEnroll {
        device: "/dev/sda1".into(),
        probe_target: "/dev/sda1".into(),
        slot: 0,
        unlock: crate::actions::enroll::UnlockSource::KeyFile(std::path::PathBuf::from(
            "/tmp/existing.key",
        )),
        backup,
        secrets: Vec::new(),
        token_ids: Vec::new(),
        exports: Vec::new(),
        crypttab_entry_hint: None,
        crypttab_token_additions: Vec::new(),
    }
}

fn wipe_after_enroll_action_with_token(
    backup: std::path::PathBuf,
    export: std::path::PathBuf,
) -> ConfirmAction {
    let mut action = wipe_after_enroll_action(backup);
    if let ConfirmAction::WipeSlotAfterEnroll {
        token_ids, exports, ..
    } = &mut action
    {
        *token_ids = vec![0];
        *exports = vec![(0, export)];
    }
    action
}

fn wipe_after_enroll_app<'a>(
    runner: &'a MockRunner,
    fs: &'a FakeFs,
    dir: &tempfile::TempDir,
) -> App<'a> {
    let ctx = wipe_after_enroll_context(runner, fs, dir);
    App::new(&ctx)
}

fn wipe_after_enroll_context<'a>(
    runner: &'a MockRunner,
    fs: &'a FakeFs,
    dir: &tempfile::TempDir,
) -> Context<'a> {
    Context::new(runner, fs)
        .with_crypttab(dir.path().join("crypttab"))
        .with_backup_dir(dir.path().join("backups"))
}

#[test]
fn wipe_slot_after_enroll_takes_backup_before_wipe() {
    let runner = wipe_after_enroll_runner(true, true);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let screen = app
        .run_confirmed(wipe_after_enroll_action(backup.clone()), "remove")
        .unwrap();
    let Screen::Message { title, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "key slot wiped");
    assert!(backup.exists(), "header backup was not written");

    let calls = runner.calls();
    let backup_at = calls
        .iter()
        .position(|call| call.args.first().map(String::as_str) == Some("luksHeaderBackup"))
        .unwrap_or_else(|| panic!("no header backup call: {calls:?}"));
    let wipe_at = calls
        .iter()
        .position(|call| call.program == "/usr/bin/systemd-cryptenroll")
        .unwrap_or_else(|| panic!("no wipe call: {calls:?}"));
    assert!(backup_at < wipe_at, "wipe ran before the header backup");
}

#[test]
fn wipe_slot_after_enroll_aborts_when_backup_fails() {
    let runner = wipe_after_enroll_runner(false, true);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let screen = app
        .run_confirmed(wipe_after_enroll_action(backup), "remove")
        .unwrap();
    let Screen::Message { text, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert!(text.contains("header backup failed"), "{text}");
    assert!(
        runner.calls_for("/usr/bin/systemd-cryptenroll").is_empty(),
        "wipe ran although the backup failed"
    );
}

#[test]
fn wipe_slot_after_enroll_aborts_when_backup_mismatch() {
    let runner = wipe_after_enroll_runner(true, false);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let screen = app
        .run_confirmed(wipe_after_enroll_action(backup), "remove")
        .unwrap();
    let Screen::Message { text, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert!(text.contains("backup verification failed"), "{text}");
    assert!(
        runner.calls_for("/usr/bin/systemd-cryptenroll").is_empty(),
        "wipe ran although the backup did not match"
    );
}

#[test]
fn wipe_slot_after_enroll_runs_wipe_on_success() {
    let runner = wipe_after_enroll_runner(true, true);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let screen = app
        .run_confirmed(wipe_after_enroll_action(backup), "remove")
        .unwrap();
    let Screen::Message { title, text } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "key slot wiped");
    assert!(text.contains("Wiped slot 0"), "{text}");
    let wipe = runner.calls_for("/usr/bin/systemd-cryptenroll");
    assert_eq!(wipe.len(), 1, "{wipe:?}");
    assert!(wipe[0].args.iter().any(|arg| arg == "--wipe-slot=0"));
}

#[test]
fn wipe_after_enroll_exports_then_wipes_then_removes_the_old_token() {
    let runner = wipe_after_enroll_runner_with(WipeAfterEnrollBehavior {
        token_in_header: true,
        ..WipeAfterEnrollBehavior::default()
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let export = dir.path().join("exports/token-0.json");
    let screen = app
        .run_confirmed(
            wipe_after_enroll_action_with_token(backup, export.clone()),
            "remove",
        )
        .unwrap();
    let Screen::Message { title, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "key slot wiped");
    assert_eq!(
        std::fs::read_to_string(&export).unwrap(),
        r#"{"type":"systemd-fido2"}"#
    );

    let calls = runner.calls();
    let find = |needle: &str| -> usize {
        calls
            .iter()
            .position(|call| {
                let head = call.args.first().map(String::as_str).unwrap_or("");
                match needle {
                    "backup" => head == "luksHeaderBackup",
                    "export" => {
                        head == "token" && call.args.get(1).map(String::as_str) == Some("export")
                    }
                    "wipe" => call.program == "/usr/bin/systemd-cryptenroll",
                    "remove" => {
                        head == "token" && call.args.get(1).map(String::as_str) == Some("remove")
                    }
                    _ => unreachable!(),
                }
            })
            .unwrap_or_else(|| panic!("missing {needle}: {calls:?}"))
    };
    let backup_at = find("backup");
    let export_at = find("export");
    let wipe_at = find("wipe");
    let remove_at = find("remove");
    assert!(
        backup_at < export_at && export_at < wipe_at && wipe_at < remove_at,
        "wrong order: {calls:?}"
    );
}

#[test]
fn wipe_after_enroll_aborts_when_token_export_fails() {
    let runner = wipe_after_enroll_runner_with(WipeAfterEnrollBehavior {
        token_in_header: true,
        export_ok: false,
        ..WipeAfterEnrollBehavior::default()
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let export = dir.path().join("exports/token-0.json");
    let screen = app
        .run_confirmed(
            wipe_after_enroll_action_with_token(backup, export),
            "remove",
        )
        .unwrap();
    let Screen::Message { text, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert!(text.contains("token 0 export failed"), "{text}");
    assert!(
        !runner
            .calls()
            .iter()
            .any(|call| call.args.iter().any(|arg| arg.starts_with("--wipe-slot"))),
        "the wipe ran although the token export failed"
    );
}

#[test]
fn wipe_after_enroll_keeps_the_token_when_the_wipe_fails() {
    let runner = wipe_after_enroll_runner_with(WipeAfterEnrollBehavior {
        token_in_header: true,
        wipe_ok: false,
        ..WipeAfterEnrollBehavior::default()
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let export = dir.path().join("exports/token-0.json");
    let screen = app
        .run_confirmed(
            wipe_after_enroll_action_with_token(backup, export),
            "remove",
        )
        .unwrap();
    let Screen::Message { title, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "wipe failed");
    assert!(
        !runner.calls().iter().any(|call| {
            call.args.first().map(String::as_str) == Some("token")
                && call.args.get(1).map(String::as_str) == Some("remove")
        }),
        "the token was removed although the wipe failed"
    );
}

#[test]
fn wipe_after_enroll_aborts_when_removal_set_changed() {
    let runner = wipe_after_enroll_runner_with(WipeAfterEnrollBehavior {
        token_in_header: true,
        token_other_slot: Some(2),
        ..WipeAfterEnrollBehavior::default()
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let export = dir.path().join("exports/token-0.json");
    let screen = app
        .run_confirmed(
            wipe_after_enroll_action_with_token(backup, export),
            "remove",
        )
        .unwrap();
    let Screen::Message { text, .. } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert!(
        text.contains("header changed since the confirmation"),
        "{text}"
    );
    assert!(
        !runner
            .calls()
            .iter()
            .any(|call| call.args.iter().any(|arg| arg.starts_with("--wipe-slot"))),
        "the wipe ran although the removal set changed"
    );
    assert!(
        !runner
            .calls()
            .iter()
            .any(|call| call.args.first().map(String::as_str) == Some("luksHeaderBackup")),
        "a header backup ran although the removal set changed"
    );
    assert!(
        !runner.calls().iter().any(|call| {
            call.args.first().map(String::as_str) == Some("token")
                && call.args.get(1).map(String::as_str) == Some("remove")
        }),
        "a token was removed although the removal set changed"
    );
}

#[test]
fn wipe_after_enroll_lists_kept_tokens() {
    let runner =
        change_key_wipe_runner_with_tokens(true, &[0, 2], &[(0, "systemd-fido2", &[0, 2])]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected wipe confirm, got {screen:?}");
    };
    assert!(text.contains("Kept shared tokens:"), "{text}");
    assert!(text.contains("token 0 (also unlocks slots 2)"), "{text}");
    assert!(text.contains("Old token objects to remove: none"), "{text}");
    let ConfirmAction::WipeSlotAfterEnroll { token_ids, .. } = action else {
        panic!("expected wipe action, got {action:?}");
    };
    assert!(
        token_ids.is_empty(),
        "a shared token was queued for removal"
    );
}

#[test]
fn wipe_after_enroll_exports_exclusive_token_through_confirm() {
    let runner = change_key_wipe_runner_with_tokens(true, &[0, 2], &[(0, "systemd-fido2", &[0])]);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let dir = tempfile::tempdir().unwrap();
    let ctx = change_key_wipe_context(&runner, &fs, &dir);
    let mut app = App::new(&ctx);

    let form = change_key_hardware_wipe_form(&app, "0");
    let screen = app
        .submit_change_key(form, "/dev/sda1".into())
        .unwrap()
        .unwrap();
    let Screen::Confirm { action, .. } = screen else {
        panic!("expected enroll confirm, got {screen:?}");
    };
    let screen = app.run_confirmed(action, "").unwrap();
    let Screen::Confirm { text, action, .. } = screen else {
        panic!("expected wipe confirm, got {screen:?}");
    };
    let ConfirmAction::WipeSlotAfterEnroll {
        token_ids, exports, ..
    } = &action
    else {
        panic!("expected wipe action, got {action:?}");
    };
    assert_eq!(token_ids.as_slice(), &[0]);
    assert_eq!(exports.len(), 1);
    let export = exports[0].1.clone();
    assert!(text.contains("token 0 ->"), "{text}");
    assert!(text.contains(&export.display().to_string()), "{text}");

    let screen = app.run_confirmed(action, "remove").unwrap();
    let Screen::Message { title, text } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "key slot wiped", "{text}");
    assert!(export.exists(), "{} was not written", export.display());
}

#[test]
fn wipe_after_enroll_mentions_crypttab_update_after_success() {
    let runner = wipe_after_enroll_runner(true, true);
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let dir = tempfile::tempdir().unwrap();
    let mut app = wipe_after_enroll_app(&runner, &fs, &dir);

    let backup = dir.path().join("backups/headers/sda1.pre-wipe.bak");
    let mut action = wipe_after_enroll_action(backup);
    if let ConfirmAction::WipeSlotAfterEnroll {
        crypttab_entry_hint,
        crypttab_token_additions,
        ..
    } = &mut action
    {
        *crypttab_entry_hint = Some("root".into());
        *crypttab_token_additions = vec!["systemd-fido2=device-0".into()];
    }
    let screen = app.run_confirmed(action, "remove").unwrap();
    let Screen::Message { title, text } = screen else {
        panic!("expected message, got {screen:?}");
    };
    assert_eq!(title, "key slot wiped");
    assert!(
        text.contains("Crypttab entry 'root': update manually to include: systemd-fido2=device-0"),
        "{text}"
    );
}

#[test]
fn key_source_caps_probes_format_for_unknown_device() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(
                "LUKS header information\nVersion:        1\nUUID:           abc\nCipher name:    aes\nCipher mode:    xts-plain64\n",
            );
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let caps = app.key_source_caps_for_device("/dev/sda1");
    assert!(!caps.luks2, "an unknown LUKS1 device was assumed LUKS2");
    let (choices, disabled) = crate::app::key_source::source_choices_for(
        crate::app::key_source::KeySourceRole::Authorize,
        &caps,
        crate::app::key_source::AuthorizeBackend::CryptsetupTokenOnly,
    );
    assert!(choices.iter().any(|choice| choice == "fido2"));
    assert!(choices.iter().any(|choice| choice == "tpm2"));
    let fido2 = disabled.iter().find(|(v, _)| v == "fido2").unwrap();
    assert!(fido2.1.contains("Hardware keys need a LUKS2 header"));
}

#[test]
fn key_source_caps_unknown_device_luks2_allows_hardware() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let caps = app.key_source_caps_for_device("/dev/sda1");
    assert!(caps.luks2);
    let (choices, _disabled) = crate::app::key_source::source_choices_for(
        crate::app::key_source::KeySourceRole::Authorize,
        &caps,
        crate::app::key_source::AuthorizeBackend::CryptsetupTokenOnly,
    );
    assert!(choices.contains(&"fido2".to_string()), "{choices:?}");
    assert!(choices.contains(&"tpm2".to_string()), "{choices:?}");
}

#[test]
fn key_source_caps_unknown_device_luks2_token_allows_authorize() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(format!(
                "{}\nTokens:\n  0: systemd-fido2\n\tKeyslot:  0\n",
                luks2_dump()
            ));
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let caps = app.key_source_caps_for_device("/dev/sda1");
    assert!(caps.header_fido2);
    let (_choices, disabled) = crate::app::key_source::source_choices_for(
        crate::app::key_source::KeySourceRole::Authorize,
        &caps,
        crate::app::key_source::AuthorizeBackend::CryptsetupTokenOnly,
    );
    assert!(
        !disabled
            .iter()
            .any(|(v, reason)| v == "fido2" && reason.contains("No FIDO2 token configured")),
        "fido2 should be enabled when probed header has a token: {disabled:?}"
    );
}

#[test]
fn key_source_caps_unreadable_cryptenroll_version_is_unknown() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        crate::backend::CommandOutput::ok("")
    });
    runner.on("/usr/bin/systemd-cryptenroll", |args, _| {
        if args == ["--version"] {
            return crate::backend::CommandOutput::fail(1, "nope");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/bin/systemd-cryptenroll");
    let (_dir, ctx) = test_context(&runner, &fs);
    let app = App::new(&ctx);

    let caps = app.key_source_caps_for_device("/dev/sda1");
    assert_eq!(caps.cryptenroll, None);
    let (_choices, disabled) = crate::app::key_source::source_choices_for(
        crate::app::key_source::KeySourceRole::NewKey,
        &caps,
        crate::app::key_source::AuthorizeBackend::Cryptenroll,
    );
    let reason = disabled
        .iter()
        .find(|(v, _)| v == "fido2")
        .map(|(_, reason)| reason.as_str())
        .unwrap_or("");
    assert!(reason.contains("version could not be read"), "{reason}");
    assert!(!reason.contains("found 0"), "{reason}");
}

fn crypttab_warning_device(
    crypttab_options: Vec<&str>,
    header_tokens: Vec<crate::model::LuksToken>,
) -> Device {
    let mut device = test_device(Some(crate::model::CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "none".into(),
        options: crypttab_options.into_iter().map(str::to_string).collect(),
    }));
    device.key = "/dev/sda1".into();
    device.format = crate::model::VolumeFormat::Luks2;
    let mut header = luks_header(2, None, None);
    header.tokens = header_tokens;
    device.header = HeaderProbe::Valid(header);
    device
}

#[test]
fn crypttab_token_mismatch_adds_form_warning() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![crypttab_warning_device(
        vec!["luks", "fido2-device=auto"],
        Vec::new(),
    )];

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    app.sync_key_form(&mut form);
    assert!(
        form.warnings
            .iter()
            .any(|warning| warning.contains("crypttab configures a fido2 token")),
        "{:?}",
        form.warnings
    );
}

#[test]
fn crypttab_matches_header_has_no_warning() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    app.devices = vec![crypttab_warning_device(
        vec!["luks", "fido2-device=auto"],
        vec![crate::model::LuksToken {
            id: 1,
            kind: "systemd-fido2".into(),
            keyslots: vec![0],
            metadata: Default::default(),
        }],
    )];

    let mut form = Form::new(
        "add",
        FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        Vec::new(),
    );
    app.sync_key_form(&mut form);
    assert!(form.warnings.is_empty(), "{:?}", form.warnings);
}

#[test]
fn cycle_choice_skips_disabled_entries() {
    let mut field =
        crate::app::form::FormField::choice("x", vec!["a".into(), "b".into(), "c".into()], 0)
            .with_disabled_choices(vec![("b".into(), "no".into())]);
    field.cycle_choice(true);
    assert_eq!(field.value, "c");
    field.cycle_choice(true);
    assert_eq!(field.value, "a");
    field.cycle_choice(false);
    assert_eq!(field.value, "c");
}

#[test]
fn preserve_fields_keeps_a_now_disabled_choice() {
    let old = vec![crate::app::form::FormField::choice(
        "source",
        vec!["passphrase".into(), "fido2".into()],
        1,
    )];
    let mut new = vec![crate::app::form::FormField::choice(
        "source",
        vec!["passphrase".into(), "fido2".into()],
        0,
    )
    .with_disabled_choices(vec![("fido2".into(), "no".into())])];
    crate::app::form::preserve_fields(&mut new, &old);
    assert_eq!(new[0].value, "fido2");
}

#[test]
fn submit_rejects_a_disabled_choice_with_its_reason() {
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);
    let form = Form::new(
        "Unlock",
        FormPurpose::Unlock {
            target: "/dev/sda1".into(),
        },
        vec![
            FormField::choice("source", vec!["passphrase".into(), "fido2".into()], 1)
                .with_disabled_choices(vec![(
                    "fido2".into(),
                    "No FIDO2 token configured for this volume.".into(),
                )]),
        ],
    );
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form");
    };
    let err = form.error.unwrap_or_default();
    assert!(err.contains("source: No FIDO2 token configured"), "{err}");
}

#[test]
fn remove_key_hardware_is_disabled_when_tokens_are_bound() {
    let mut form = Form::new(
        "Remove slot".to_string(),
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 0,
            token_ids: vec![0],
            kept_token_ids: vec![],
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps::all_supported();
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    let field = form.fields.iter().find(|f| f.label == "source").unwrap();
    let fido2 = field
        .disabled_choices
        .iter()
        .find(|(v, _)| v == "fido2")
        .unwrap();
    assert!(fido2.1.contains(
        "Hardware authorization is not available when removing a slot that also removes its token(s); use a passphrase or key file."
    ));
    let tpm2 = field
        .disabled_choices
        .iter()
        .find(|(v, _)| v == "tpm2")
        .unwrap();
    assert!(tpm2.1.contains("Hardware authorization is not available"));
}

#[test]
fn remove_key_hardware_available_when_no_tokens_are_bound() {
    let mut form = Form::new(
        "Remove slot".to_string(),
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 0,
            token_ids: vec![],
            kept_token_ids: vec![],
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps::all_supported();
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    let field = form.fields.iter().find(|f| f.label == "source").unwrap();
    assert!(!field.disabled_choices.iter().any(|(v, _)| v == "fido2"));
}

#[test]
fn remove_key_hardware_cannot_reach_the_bound_token_guard() {
    let mut form = Form::new(
        "Remove slot".to_string(),
        FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 0,
            token_ids: vec![0],
            kept_token_ids: vec![],
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps::all_supported();
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    let field = form.fields.iter().find(|f| f.label == "source").unwrap();
    let reason = field
        .disabled_choices
        .iter()
        .find(|(v, _)| v == "fido2")
        .map(|(_, r)| r.as_str())
        .unwrap();
    assert_eq!(
        reason,
        "Hardware authorization is not available when removing a slot that also removes its token(s); use a passphrase or key file."
    );
}

#[test]
fn test_key_with_fido2_authorize_runs_token_only_plan() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            return crate::backend::CommandOutput::ok(luks2_dump());
        }
        if args.first().map(String::as_str) == Some("open") {
            return crate::backend::CommandOutput::ok("");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so")
        .with_link("/usr/lib/cryptsetup", "/usr/lib/cryptsetup")
        .with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr/lib",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/usr",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        )
        .with_metadata(
            "/",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: false,
            },
        );
    let (_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let mut form = Form::new(
        "Test key for /dev/sda1".to_string(),
        FormPurpose::TestKey {
            device: "/dev/sda1".into(),
            slot: Some(0),
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps {
        luks2: true,
        header_fido2: true,
        cryptsetup_token_path: Some(std::path::PathBuf::from("/usr/lib/cryptsetup")),
        cryptsetup_fido2: true,
        cryptsetup_tpm2: true,
        ..crate::app::key_source::KeySourceCaps::default()
    };
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    form.fields
        .iter_mut()
        .find(|f| f.label == "source")
        .unwrap()
        .value = "fido2".into();
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    let _screen = app.submit_form(form).unwrap().unwrap();
    let calls = runner.calls_for("cryptsetup");
    let open = calls
        .iter()
        .find(|c| c.args.iter().any(|a| a == "--test-passphrase"))
        .unwrap();
    assert!(open.args.iter().any(|a| a == "--token-only"));
    assert!(open.args.iter().any(|a| a == "--token-type=systemd-fido2"));
    assert!(!open.args.iter().any(|a| a == "--key-file"));
    let env = open
        .env
        .iter()
        .find(|(k, _)| k == "LD_LIBRARY_PATH")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert!(env.contains("/usr/lib/cryptsetup"));
}

#[test]
fn change_key_rejects_non_numeric_slot_without_hardware() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "luksDump") {
            return crate::backend::CommandOutput::ok("Version:      \t2\n");
        }
        crate::backend::CommandOutput::ok("")
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_regular("/tmp/existing.key")
        .with_regular("/tmp/new.key");
    let (_crypttab_dir, ctx) = test_context(&runner, &fs);
    let mut app = App::new(&ctx);

    let Screen::Form(mut form) = app.change_key_form("/dev/sda1".into(), None) else {
        panic!("expected form");
    };
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "current source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "current key file path")
        .unwrap()
        .value = "/tmp/existing.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "new source")
        .unwrap()
        .value = "key file".into();
    app.sync_key_form(&mut form);
    form.fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
        .unwrap()
        .value = "/tmp/new.key".into();
    form.fields
        .iter_mut()
        .find(|f| f.label == "slot (empty = auto)")
        .unwrap()
        .value = "abc".into();
    let screen = app.submit_form(form).unwrap().unwrap();
    let Screen::Form(form) = screen else {
        panic!("expected form");
    };
    let err = form.error.unwrap_or_default();
    assert!(err.contains("slot must be a number or empty"), "{err}");
}

#[test]
fn crypttab_pkcs11_mismatch_adds_form_warning() {
    let mut form = Form::new(
        "Unlock".to_string(),
        FormPurpose::Unlock {
            target: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps {
        luks2: true,
        crypttab_pkcs11: true,
        header_pkcs11: false,
        has_crypttab_entry: true,
        ..crate::app::key_source::KeySourceCaps::default()
    };
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    assert!(
        form.warnings.iter().any(|w| w.contains("pkcs11")),
        "{:?}",
        form.warnings
    );
}

#[test]
fn standalone_token_volume_has_no_crypttab_warning() {
    let mut form = Form::new(
        "Unlock".to_string(),
        FormPurpose::Unlock {
            target: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps {
        luks2: true,
        crypttab_fido2: true,
        header_fido2: false,
        has_crypttab_entry: false,
        ..crate::app::key_source::KeySourceCaps::default()
    };
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    assert!(form.warnings.is_empty(), "{:?}", form.warnings);
}

#[test]
fn crypttab_token_mismatch_warns_when_entry_exists() {
    let mut form = Form::new(
        "Unlock".to_string(),
        FormPurpose::Unlock {
            target: "/dev/sda1".into(),
        },
        Vec::new(),
    );
    let caps = crate::app::key_source::KeySourceCaps {
        luks2: true,
        crypttab_fido2: true,
        header_fido2: false,
        has_crypttab_entry: true,
        ..crate::app::key_source::KeySourceCaps::default()
    };
    crate::app::form::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &caps,
    );
    assert!(
        form.warnings
            .iter()
            .any(|warning| warning.contains("fido2")),
        "{:?}",
        form.warnings
    );
}
