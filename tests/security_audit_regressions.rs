//! Regression tests for the 2026-12-13 security audit findings.
//!
//! Each test pins one hardening that was added afterwards (see
//! security audit notes): argument terminators for probes,
//! crypttab option allowlisting, crypttab field round-tripping, device-spec
//! traversal rejection, header-restore preflight, SecretFile lifecycle,
//! format in-use guard, backup file hygiene and the non-root mutation gate.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

use volcrypt::actions::{
    cryptsetup_args_for_options, format_device_guard_reasons, mount_plan, open_args,
    preflight_header_restore, prepare_private_directory, SecretFile,
};
use volcrypt::app::parse_options_strict;
use volcrypt::backend::findmnt_df;
use volcrypt::backend::CommandOutput;
use volcrypt::crypttab::{resolve_device_spec, CrypttabDocument, OpenKind};
use volcrypt::model::CrypttabEntry;
use volcrypt::testkit::{FakeFs, MockRunner};

fn args_of(call: &volcrypt::backend::Call) -> Vec<&str> {
    call.args.iter().map(String::as_str).collect()
}

fn euid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

#[test]
fn dash_prefixed_crypttab_options_are_warned_about_not_forwarded() {
    let options = [
        "luks",
        "--volume-key-file=/tmp/out",
        "--key-file=/tmp/evil.key",
        "--test-passphrase",
    ]
    .map(str::to_string);
    let (args, warnings) = cryptsetup_args_for_options(&options);
    assert!(
        !args.iter().any(|arg| arg.starts_with("--volume-key-file")
            || arg == "--key-file=/tmp/evil.key"
            || arg == "--test-passphrase"),
        "dash options reached cryptsetup: {args:?}"
    );
    for option in ["--volume-key-file=/tmp/out", "--key-file=/tmp/evil.key"] {
        assert!(
            warnings.iter().any(|warning| warning.contains(option)),
            "no warning for {option}: {warnings:?}"
        );
    }

    let entry = CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/data.key".into(),
        options: options.to_vec(),
    };
    let (args, _) = open_args(
        Some(&entry),
        "/dev/sda1",
        "data",
        None,
        &entry.options,
        OpenKind::Luks,
    );
    assert!(args.contains(&"--key-file=/keys/data.key".to_string()));
    assert!(!args.iter().any(|arg| arg.contains("evil")));
}

#[test]
fn strict_option_validation_rejects_dash_prefixed_tokens() {
    assert!(parse_options_strict("luks,--volume-key-file=/tmp/x").is_err());
    assert!(parse_options_strict("luks,discard").is_ok());
}

#[test]
fn crypttab_serialization_round_trips_octal_controls_and_quotes() {
    // A pre-existing line with an octal-encoded newline must not turn into a
    // real line break when the document is saved again.
    let parsed = CrypttabDocument::parse("data\t/dev/sda\\012evil\t/keys/k\tluks\n");
    let entry = parsed.entries()[0].clone();
    assert_eq!(entry.device, "/dev/sda\nevil");
    let serialized = parsed.serialize();
    assert_eq!(serialized.lines().count(), 1, "{serialized:?}");
    assert_eq!(CrypttabDocument::parse(&serialized).entries()[0], &entry);

    // A quote-bearing field written by volcrypt itself must survive re-parsing.
    let mut doc = CrypttabDocument::default();
    doc.upsert(CrypttabEntry {
        name: "data".into(),
        device: "/dev/sda1".into(),
        keyfile: "/keys/it's.key".into(),
        options: vec!["luks".into()],
    });
    let reparsed = CrypttabDocument::parse(&doc.serialize());
    assert_eq!(reparsed.entries()[0].keyfile, "/keys/it's.key");
}

#[test]
fn device_spec_values_cannot_traverse_out_of_dev_disk() {
    let runner = MockRunner::new();
    let fs = FakeFs::new()
        // Would resolve if the value were interpolated unchecked.
        .with_link("/dev/disk/by-label/../../dev/sda1", "/dev/sda1")
        .with_link("/dev/disk/by-label/DATA", "/dev/sda2");
    assert_eq!(
        resolve_device_spec(&runner, &fs, "LABEL=../../dev/sda1"),
        "LABEL=../../dev/sda1"
    );
    assert_eq!(resolve_device_spec(&runner, &fs, "LABEL=DATA"), "/dev/sda2");
}

#[test]
fn header_restore_preflight_refuses_symlinks_garbage_and_uuid_mismatch() {
    let dir = TempDir::new().unwrap();
    let backup = dir.path().join("header.bak");
    std::fs::write(&backup, b"backup").unwrap();
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)).unwrap();
    let backup_str = backup.to_string_lossy().into_owned();
    let device = "/dev/target";

    // Symlinked input is refused before any cryptsetup call.
    let link = dir.path().join("header.link");
    std::os::unix::fs::symlink(&backup, &link).unwrap();
    let err = preflight_header_restore(&MockRunner::new(), device, &link).unwrap_err();
    assert!(format!("{err:#}").contains("symlinked"), "{err:#}");

    // Garbage input: cryptsetup cannot dump it.
    let runner = MockRunner::new();
    let b = backup_str.clone();
    runner.on("cryptsetup", move |args, _| {
        if args.get(1).map(String::as_str) == Some(b.as_str()) {
            CommandOutput::fail(1, "not a LUKS device")
        } else {
            CommandOutput::fail(1, "unexpected")
        }
    });
    let err = preflight_header_restore(&runner, device, &backup).unwrap_err();
    assert!(
        format!("{err:#}").contains("not a readable LUKS header"),
        "{err:#}"
    );

    // UUID mismatch between backup and target.
    let runner = MockRunner::new();
    let b = backup_str.clone();
    runner.on("cryptsetup", move |args, _| {
        match args.get(1).map(String::as_str) {
            Some(path) if path == b => CommandOutput::ok("LUKS2 header:\n  UUID: 1111-2222\n"),
            Some("/dev/target") => CommandOutput::ok("LUKS2 header:\n  UUID: 3333-4444\n"),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    let err = preflight_header_restore(&runner, device, &backup).unwrap_err();
    assert!(format!("{err:#}").contains("does not match"), "{err:#}");

    // Matching UUIDs pass, and a permissive mode is reported as a warning.
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o644)).unwrap();
    let runner = MockRunner::new();
    let b = backup_str.clone();
    runner.on("cryptsetup", move |args, _| {
        match args.get(1).map(String::as_str) {
            Some(path) if path == b => CommandOutput::ok("LUKS2 header:\n  UUID: 1111-2222\n"),
            Some("/dev/target") => CommandOutput::ok("LUKS2 header:\n  UUID: 1111-2222\n"),
            _ => CommandOutput::fail(1, "unexpected"),
        }
    });
    let preflight = preflight_header_restore(&runner, device, &backup).unwrap();
    assert_eq!(preflight.backup_uuid.as_deref(), Some("1111-2222"));
    assert_eq!(preflight.target_uuid.as_deref(), Some("1111-2222"));
    assert!(preflight.warning.is_some());
}

#[test]
fn secret_file_uses_an_unguessable_private_directory_and_is_removed() {
    let secret = SecretFile::create(b"hunter2").unwrap();
    let path = secret.path().to_path_buf();
    let dir = path.parent().unwrap().to_path_buf();
    let dir_name = dir.file_name().unwrap().to_str().unwrap();
    let suffix = dir_name.strip_prefix("volcrypt-").expect(dir_name);
    assert_eq!(suffix.len(), 32, "{dir_name}");
    assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()), "{dir_name}");
    assert!(!dir_name.contains(&std::process::id().to_string()));
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(secret);
    assert!(!path.exists());
    assert!(!dir.exists());
}

#[test]
fn format_guard_reports_mounted_and_root_devices() {
    let fs = FakeFs::new();

    // Mounted as a source.
    let runner = MockRunner::new();
    runner.on("findmnt", |args, _| {
        if args.iter().any(|arg| arg == "/dev/sda1") {
            CommandOutput::ok("/mnt/data\n")
        } else {
            CommandOutput::ok("")
        }
    });
    runner.on_ok("dmsetup", "");
    let reasons = format_device_guard_reasons(&runner, &fs, "/dev/sda1");
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("mounted at /mnt/data")),
        "{reasons:?}"
    );

    // Backs the root filesystem.
    let runner = MockRunner::new();
    runner.on("findmnt", |args, _| {
        if args.last().map(String::as_str) == Some("/") {
            CommandOutput::ok("/dev/sda1\n")
        } else {
            CommandOutput::ok("")
        }
    });
    runner.on_ok("dmsetup", "");
    let reasons = format_device_guard_reasons(&runner, &fs, "/dev/sda1");
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("root filesystem")),
        "{reasons:?}"
    );

    // A clean device has no reasons.
    let runner = MockRunner::new();
    runner.on("findmnt", |_, _| CommandOutput::ok(""));
    runner.on_ok("dmsetup", "");
    assert!(format_device_guard_reasons(&runner, &fs, "/dev/sda1").is_empty());
}

#[test]
fn mount_and_findmnt_terminate_option_like_targets() {
    let plan = mount_plan("-a");
    assert_eq!(plan.args, ["--", "-a"]);

    let runner = MockRunner::new();
    runner.on_ok("findmnt", "");
    runner.on_ok("lsblk", "");
    let fs = volcrypt::testkit::FakeFs::new();
    let inv = findmnt_df::MountInventory::scan(&runner, &fs);
    let _ = inv.under(&runner, &["253:0".into()], findmnt_df::DfRequest::None);
    let calls = runner.calls_for("findmnt");
    // Scan uses a fixed argument list (no user-controlled source).
    assert!(calls.iter().any(|c| args_of(c)
        == [
            "-P",
            "-n",
            "-o",
            "TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT,UUID,LABEL,MAJ:MIN",
        ]));
}

#[test]
fn crypttab_backup_is_0600_and_leaves_no_temp_files() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("crypttab");
    std::fs::write(&path, "data\t/dev/sda1\t-\tluks\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    let doc = CrypttabDocument::read(&path).unwrap();
    let backup = doc
        .save_with_backup(&path, &dir.path().join("backups"))
        .unwrap()
        .expect("backup created");
    assert_eq!(
        std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600,
        "backup must be owner-only regardless of source mode"
    );
    let names: Vec<String> = std::fs::read_dir(dir.path().join("backups/crypttab"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|name| !name.contains(".tmp-")),
        "temp files left behind: {names:?}"
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640,
        "source crypttab mode must be preserved"
    );
}

#[test]
fn prepare_private_directory_rejects_group_writable_ancestors() {
    let root = TempDir::new().unwrap();
    let child = root.path().join("private");
    std::fs::create_dir(&child).unwrap();
    std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
    if prepare_private_directory(&child).is_err() {
        // The surrounding temp location itself is not trusted here (e.g. a
        // root-owned /tmp while running unprivileged); nothing to assert.
        return;
    }
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = prepare_private_directory(&child).unwrap_err();
    assert!(
        format!("{err:#}").contains("writable by group/others"),
        "{err:#}"
    );
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn wipe_targets_resolve_specs_to_the_real_device() {
    // Wipe (and other destructive commands) resolve the target before
    // planning; the confirmation is compared against that resolved path when
    // executing. The confirmation branch itself needs root, but resolution
    // does not.
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, b"").unwrap();
    let runner = MockRunner::new();
    let fs = FakeFs::new().with_link("/dev/disk/by-uuid/abcd", "/dev/sda1");
    let ctx = volcrypt::gather::Context::new(&runner, &fs).with_crypttab(crypttab);
    let resolved = volcrypt::actions::resolve_target_device(&ctx, "UUID=abcd").unwrap();
    assert_eq!(resolved, "/dev/sda1");
}

#[test]
fn mutating_commands_are_refused_without_root() {
    if euid() == 0 {
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args(["wipe", "/dev/does-not-exist", "--confirm", "x"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires root privileges"));
}

#[test]
fn bidi_and_format_controls_are_escaped_before_rendering() {
    let input = "vol\u{202e}ume\u{2028}name";
    let output = volcrypt::render::table::sanitize_controls(input);
    assert!(!output.contains('\u{202e}'), "{output:?}");
    assert!(!output.contains('\u{2028}'), "{output:?}");
    assert!(output.contains("\\u{202e}"), "{output:?}");
    assert!(output.contains("\\u{2028}"), "{output:?}");
}

#[test]
fn crypttab_path_helpers_still_work_on_regular_files() {
    // Sanity anchor for the traversal test: plain absolute paths canonicalize.
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("crypttab");
    std::fs::write(&file, b"").unwrap();
    let fs = volcrypt::testkit::RealFs;
    let resolved = resolve_device_spec(&MockRunner::new(), &fs, file.to_str().unwrap());
    assert_eq!(
        Path::new(&resolved),
        std::fs::canonicalize(&file).unwrap().as_path()
    );
}
