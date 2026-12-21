//! Action-planning integration tests with mocked commands.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tempfile::TempDir;
use volcrypt::actions::{
    self, add_key_steps_with_new_secret, change_key_plan, change_key_plan_with_new_secret,
    confirm_token, enabled_slot_count, plan_close, plan_manual_open, plan_open,
    plan_open_with_secret, remove_key_plan, resolve_target_device,
};
use volcrypt::backend::CommandOutput;
use volcrypt::crypttab::OpenKind;
use volcrypt::gather::Context;
use volcrypt::testkit::{FakeFs, MockRunner};

fn context<'a>(
    runner: &'a MockRunner,
    fs: &'a FakeFs,
    dir: &TempDir,
    crypttab: &str,
) -> Context<'a> {
    let path = dir.path().join("crypttab");
    std::fs::write(&path, crypttab).unwrap();
    Context::new(runner, fs).with_crypttab(path)
}

#[test]
fn open_builds_argv_from_crypttab_keyfile_and_options() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(
        &runner,
        &fs,
        &dir,
        "data\t/dev/sda1\t/keys/data.key\tluks,discard,key-slot=1\n",
    );
    let plan = plan_open(&ctx, "data", None).unwrap();
    assert_eq!(
        plan.args,
        [
            "luksOpen",
            "/dev/sda1",
            "data",
            "--key-file=/keys/data.key",
            "--allow-discards",
            "--key-slot=1",
        ]
    );
}

#[test]
fn open_with_passphrase_uses_stdin_not_argv() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(&runner, &fs, &dir, "data\t/dev/sda1\t-\tluks\n");
    let plan = plan_open_with_secret(&ctx, "data", None, Some(b"hunter2")).unwrap();
    assert_eq!(plan.args.last().map(String::as_str), Some("--key-file=-"));
    assert_eq!(plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
    assert!(!plan.shell_line().contains("hunter2"));
}

#[test]
fn manual_open_of_file_already_open_via_loop_is_refused() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("existingmap\n"));
    runner.on("cryptsetup", |args, _| {
        match args.first().map(String::as_str) {
            Some("status") => {
                CommandOutput::ok("  device: /dev/loop0\n  loop: /tmp/container.img\n")
            }
            _ => CommandOutput::fail(1, "not a LUKS device"),
        }
    });
    let fs = FakeFs::new().with_file_size("/tmp/container.img", 1024 * 1024 * 1024);
    let ctx = context(&runner, &fs, &dir, "");
    let err = plan_manual_open(&ctx, "/tmp/container.img", None, Some(b"pw"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("already open as 'existingmap'"), "{err}");
}

#[test]
fn plain_mode_open_translates_crypttab_options() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(
        &runner,
        &fs,
        &dir,
        "data\t/dev/sda1\t/keys/data.key\tplain,cipher=aes-cbc-essiv:sha256,size=256,offset=0\n",
    );
    let plan = plan_open(&ctx, "data", None).unwrap();
    assert_eq!(
        plan.args,
        [
            "open",
            "--type",
            "plain",
            "/dev/sda1",
            "data",
            "--key-file=/keys/data.key",
            "--cipher=aes-cbc-essiv:sha256",
            "--key-size=256",
            "--offset=0",
        ]
    );
}

#[test]
fn bitlk_and_tcrypt_modes_use_open_with_type_and_flags() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_block("/dev/sda2");
    let ctx = context(
        &runner,
        &fs,
        &dir,
        "bd\t/dev/sda1\t/keys/bd.key\tbitlk\n\
         tc\t/dev/sda2\t/keys/tc.key\ttcrypt-hidden,veracrypt-system\n",
    );

    let bitlk = plan_open(&ctx, "bd", None).unwrap();
    assert_eq!(
        bitlk.args,
        [
            "open",
            "--type",
            "bitlk",
            "/dev/sda1",
            "bd",
            "--key-file=/keys/bd.key",
        ]
    );

    let tcrypt = plan_open(&ctx, "tc", None).unwrap();
    assert_eq!(
        &tcrypt.args[..5],
        ["open", "--type", "tcrypt", "/dev/sda2", "tc"]
    );
    assert!(tcrypt.args.contains(&"--tcrypt-hidden".to_string()));
    assert!(tcrypt.args.contains(&"--tcrypt-system".to_string()));
}

#[test]
fn plain_mode_without_a_key_is_refused() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(&runner, &fs, &dir, "swap\t/dev/sda1\t-\tplain\n");
    let err = plan_open_with_secret(&ctx, "swap", None, None).unwrap_err();
    assert!(err.to_string().contains("requires a key"), "{err}");

    let plan = plan_open_with_secret(&ctx, "swap", None, Some(b"pw")).unwrap();
    assert_eq!(&plan.args[..3], ["open", "--type", "plain"]);
    assert!(plan.args.contains(&"--key-file=-".to_string()));
}

#[test]
fn manual_open_type_override_uses_open_not_luks_open() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(&runner, &fs, &dir, "");
    let plan = actions::plan_manual_open_typed(
        &ctx,
        "/dev/sda1",
        None,
        Some(b"pw"),
        Some(OpenKind::Plain),
    )
    .unwrap();
    assert_eq!(
        plan.args,
        [
            "open",
            "--type",
            "plain",
            "/dev/sda1",
            "sda1",
            "--key-file=-"
        ]
    );
    assert_eq!(plan.stdin.as_deref(), Some(b"pw".as_slice()));
}

#[test]
fn manual_open_resolves_device_and_maps_basename() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(&runner, &fs, &dir, "");
    let plan = plan_manual_open(&ctx, "/dev/sda1", None, Some(b"pw")).unwrap();
    assert_eq!(plan.args, ["luksOpen", "/dev/sda1", "sda1", "--key-file=-"]);
}

#[test]
fn open_refuses_active_mappings_and_missing_devices() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1").with_mapper("data");
    let ctx = context(&runner, &fs, &dir, "data\t/dev/sda1\t-\tluks\n");
    let err = plan_open(&ctx, "data", None).unwrap_err();
    assert!(err.to_string().contains("already open"), "{err}");

    let fs = FakeFs::new();
    let ctx = context(&runner, &fs, &dir, "data\t/dev/sda1\t-\tluks\n");
    let err = plan_open(&ctx, "data", None).unwrap_err();
    assert!(err.to_string().contains("does not exist"), "{err}");
    let err = plan_manual_open(&ctx, "nope", None, Some(b"pw")).unwrap_err();
    assert!(err.to_string().contains("does not exist"), "{err}");
}

#[test]
fn close_refuses_active_mounts_unless_forced_or_lazy() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("data\n"));
    runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a.contains("MAJ:MIN")) {
            CommandOutput::ok(
                "NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda1\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n",
            )
        } else {
            CommandOutput::ok("")
        }
    });
    runner.on("findmnt", |_, _| {
        CommandOutput::ok(
            "TARGET=\"/mnt/data\" SOURCE=\"/dev/mapper/data\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"l\" MAJ:MIN=\"253:0\"\n",
        )
    });
    let mut fs = FakeFs::new();
    fs.dirs.insert("/dev/mapper".into(), vec!["data".into()]);
    fs.links
        .insert("/dev/mapper/data".into(), "/dev/dm-0".into());
    let ctx = context(&runner, &fs, &dir, "");

    let err = plan_close(&ctx, "data", false, false).unwrap_err();
    assert!(err.to_string().contains("active mounts"));

    let (steps, _) = plan_close(&ctx, "data", true, false).unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].plan.args, ["luksClose", "data"]);

    let (steps, _) = plan_close(&ctx, "data", false, true).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].plan.program, "umount");
    assert_eq!(steps[0].plan.args, ["-l", "--", "/mnt/data"]);
    assert_eq!(steps[1].plan.args, ["luksClose", "data"]);
}

#[test]
fn close_resolves_device_and_mapper_paths_to_mapping_name() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("cryptroot\n"));
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            CommandOutput::ok("  device: /dev/nvme0n1p2\n")
        } else {
            CommandOutput::fail(1, "")
        }
    });
    runner.on("findmnt", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new().with_block("/dev/nvme0n1p2");
    let ctx = context(&runner, &fs, &dir, "cryptroot\t/dev/nvme0n1p2\t-\tluks\n");

    let (steps, _) = plan_close(&ctx, "/dev/nvme0n1p2", false, false).unwrap();
    assert_eq!(steps[0].plan.args, ["luksClose", "cryptroot"]);

    let (steps, _) = plan_close(&ctx, "/dev/mapper/cryptroot", false, false).unwrap();
    assert_eq!(steps[0].plan.args, ["luksClose", "cryptroot"]);
}

#[test]
fn close_resolves_file_container_path_and_crypttab_name_to_mapping_name() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("vaultmap\n"));
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            CommandOutput::ok(
                "  type:    LUKS2\n  device:  /dev/loop0\n  loop:    /srv/vault.img\n",
            )
        } else {
            CommandOutput::fail(1, "")
        }
    });
    runner.on("losetup", |_, _| CommandOutput::ok(""));
    runner.on("findmnt", |_, _| CommandOutput::ok(""));
    let fs = FakeFs::new();
    let ctx = context(&runner, &fs, &dir, "vault\t/srv/vault.img\t-\tluks\n");

    // Close by backing file path (the real bug).
    let (steps, _) = plan_close(&ctx, "/srv/vault.img", false, false).unwrap();
    assert_eq!(steps[0].plan.args, ["luksClose", "vaultmap"]);

    // Close by crypttab name when the mapper was opened under a different name.
    let (steps, _) = plan_close(&ctx, "vault", false, false).unwrap();
    assert_eq!(steps[0].plan.args, ["luksClose", "vaultmap"]);
}

#[test]
fn resolve_target_device_returns_backing_file_for_loop_backed_mapper() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            CommandOutput::ok(
                "  type:    LUKS2\n  device:  /dev/loop0\n  loop:    /srv/vault.img\n",
            )
        } else {
            CommandOutput::fail(1, "")
        }
    });
    let fs = FakeFs::new().with_mapper("vaultmap");
    let ctx = context(&runner, &fs, &dir, "");
    let device = resolve_target_device(&ctx, "vaultmap").unwrap();
    assert_eq!(device, "/srv/vault.img");
}

#[test]
fn close_rejects_unknown_mapping() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("other\n"));
    let fs = FakeFs::new();
    let ctx = context(&runner, &fs, &dir, "");
    assert!(plan_close(&ctx, "data", true, false).is_err());
}

#[test]
fn resolves_target_by_name_uuid_and_mapper() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("findfs", |args, _| match args.first().map(String::as_str) {
        Some("UUID=abc") => CommandOutput::ok("/dev/sda2\n"),
        _ => CommandOutput::fail(1, ""),
    });
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("status") {
            CommandOutput::ok("  device: /dev/sda3\n")
        } else {
            CommandOutput::fail(1, "")
        }
    });
    let fs = FakeFs::new()
        .with_block("/dev/sda1")
        .with_mapper("cryptroot");
    let ctx = context(&runner, &fs, &dir, "data\t/dev/sda1\t-\tluks\n");

    assert_eq!(resolve_target_device(&ctx, "data").unwrap(), "/dev/sda1");
    assert_eq!(
        resolve_target_device(&ctx, "UUID=abc").unwrap(),
        "/dev/sda2"
    );
    assert_eq!(
        resolve_target_device(&ctx, "cryptroot").unwrap(),
        "/dev/sda3"
    );
    assert!(resolve_target_device(&ctx, "nope").is_err());
}

#[test]
fn header_backup_dir_is_private() {
    let dir = TempDir::new().unwrap();
    let output = dir.path().join("luks-headers/root.bak");
    actions::prepare_header_dir(&output).unwrap();
    let mode = std::fs::metadata(output.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    assert_eq!(
        volcrypt::paths::header_backup_path(Path::new("/var/backups/volcrypt"), "root"),
        Path::new("/var/backups/volcrypt/headers/root.bak")
    );

    // An existing directory is never chmodded; a non-private one is refused.
    std::fs::set_permissions(
        output.parent().unwrap(),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let err = actions::prepare_header_dir(&output).unwrap_err();
    assert!(err.to_string().contains("not private"), "{err}");
    let mode = std::fs::metadata(output.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755);

    // Backup files contain key material and must end up 0600.
    std::fs::write(&output, b"header").unwrap();
    actions::restrict_header_backup(&output).unwrap();
    let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn destructive_actions_require_confirmation_tokens() {
    assert!(confirm_token("cryptroot", "cryptroot"));
    assert!(!confirm_token("cryptroot", "crypt"));
    let plan = actions::wipe_plan("/dev/sda1");
    assert_eq!(plan.args, ["luksErase", "--batch-mode", "/dev/sda1"]);
    let restore = actions::header_restore_plan("/dev/sda1", Path::new("/tmp/root.bak"));
    assert_eq!(restore.args[0], "luksHeaderRestore");
    assert!(restore.args.contains(&"--batch-mode".to_string()));
}

#[test]
fn mount_plan_uses_fstab_target() {
    let plan = actions::mount_plan("/data");
    assert_eq!(plan.program, "mount");
    assert_eq!(plan.args, ["--", "/data"]);
}

#[test]
fn counts_enabled_slots_for_last_slot_guard() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |args, _| {
        if args.first().map(String::as_str) == Some("luksDump") {
            CommandOutput::ok("Version: 2\nUUID: u\nKeyslots:\n  0: luks2\n  1: luks2\n")
        } else {
            CommandOutput::fail(1, "")
        }
    });
    assert_eq!(enabled_slot_count(&runner, "/dev/sda1"), Some(2));

    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| {
        CommandOutput::ok("Version: 1\nUUID: u\nKey Slot 0: ENABLED\n")
    });
    assert_eq!(enabled_slot_count(&runner, "/dev/sda1"), Some(1));

    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::fail(1, "not luks"));
    assert_eq!(enabled_slot_count(&runner, "/dev/sda1"), None);
}

#[test]
fn key_plans_include_slot_and_key_files() {
    let remove = remove_key_plan("/dev/sda1", Path::new("/keys/old"), 3);
    assert_eq!(remove.args[0], "luksKillSlot");
    assert!(remove.args.contains(&"3".to_string()));
    assert!(remove.args.contains(&"--key-file".to_string()));
    assert!(remove.args.contains(&"/keys/old".to_string()));

    let change = change_key_plan(
        "/dev/sda1",
        Path::new("/keys/old"),
        Path::new("/keys/new"),
        Some(1),
    );
    assert_eq!(change.args[0], "luksChangeKey");
    assert!(change.args.contains(&"/keys/new".to_string()));
    assert!(change.args.contains(&"--key-file".to_string()));
}

#[test]
fn add_key_steps_with_new_secret_feed_stdin_to_add_and_verify() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let options = volcrypt::actions::KeySlotOptions {
        slot: Some(3),
        ..Default::default()
    };
    let steps =
        add_key_steps_with_new_secret("/dev/sda1", Path::new("/keys/old"), b"new-pass", &options);
    actions::run_steps(&runner, &steps).unwrap();

    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].args[0], "open");
    assert_eq!(calls[0].args[3], "/keys/old");
    assert_eq!(calls[0].stdin, None);

    assert_eq!(calls[1].args[0], "luksAddKey");
    assert!(calls[1]
        .args
        .windows(2)
        .any(|w| w[0] == "--key-file" && w[1] == "/keys/old"));
    assert!(calls[1]
        .args
        .windows(2)
        .any(|w| w[0] == "--key-slot" && w[1] == "3"));
    assert_eq!(calls[1].args.last().map(String::as_str), Some("-"));
    assert!(calls[1].args.contains(&"--".to_string()));
    assert_eq!(calls[1].stdin.as_deref(), Some(b"new-pass".as_slice()));

    assert_eq!(calls[2].args[0], "open");
    assert_eq!(calls[2].args[2], "--key-file=-");
    assert_eq!(calls[2].stdin.as_deref(), Some(b"new-pass".as_slice()));
}

#[test]
fn change_key_with_new_secret_feeds_stdin_and_keeps_old_key_path() {
    let runner = MockRunner::new();
    runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
    let plan =
        change_key_plan_with_new_secret("/dev/sda1", Path::new("/keys/old"), b"new-pass", None);
    let output = plan.run(&runner);
    assert!(output.success);

    let calls = runner.calls_for("cryptsetup");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        [
            "luksChangeKey",
            "--key-file",
            "/keys/old",
            "--",
            "/dev/sda1",
            "-",
        ]
    );
    assert_eq!(calls[0].stdin.as_deref(), Some(b"new-pass".as_slice()));
    assert!(!plan.shell_line().contains("new-pass"));
}
