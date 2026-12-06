//! Action-planning integration tests with mocked commands.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tempfile::TempDir;
use volcrypt::actions::{
    self, confirm_token, plan_close, plan_manual_open, plan_open, plan_open_with_secret,
    resolve_target_device,
};
use volcrypt::backend::CommandOutput;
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
fn manual_open_resolves_device_and_maps_basename() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = context(&runner, &fs, &dir, "");
    let plan = plan_manual_open(&ctx, "/dev/sda1", None, Some(b"pw")).unwrap();
    assert_eq!(plan.args, ["luksOpen", "/dev/sda1", "sda1", "--key-file=-"]);
}

#[test]
fn close_refuses_active_mounts_unless_forced_or_lazy() {
    let dir = TempDir::new().unwrap();
    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("data\n"));
    runner.on("findmnt", |_, _| CommandOutput::ok("/mnt/data\n"));
    let fs = FakeFs::new();
    let ctx = context(&runner, &fs, &dir, "");

    let err = plan_close(&ctx, "data", false, false).unwrap_err();
    assert!(err.to_string().contains("active mounts"));

    let (steps, _) = plan_close(&ctx, "data", true, false).unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].plan.args, ["luksClose", "data"]);

    let (steps, _) = plan_close(&ctx, "data", false, true).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].plan.program, "umount");
    assert_eq!(steps[0].plan.args, ["-l", "/mnt/data"]);
    assert_eq!(steps[1].plan.args, ["luksClose", "data"]);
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
        actions::default_header_backup_path("root"),
        Path::new("/etc/luks-headers/root.bak")
    );
}

#[test]
fn destructive_actions_require_confirmation_tokens() {
    assert!(confirm_token("cryptroot", "cryptroot"));
    assert!(!confirm_token("cryptroot", "crypt"));
    let plan = actions::wipe_plan("/dev/sda1");
    assert_eq!(plan.args, ["luksErase", "/dev/sda1"]);
    let restore = actions::header_restore_plan("/dev/sda1", Path::new("/tmp/root.bak"));
    assert_eq!(restore.args[0], "luksHeaderRestore");
}

#[test]
fn mount_plan_uses_fstab_target() {
    let plan = actions::mount_plan("/data");
    assert_eq!(plan.program, "mount");
    assert_eq!(plan.args, ["/data"]);
}
