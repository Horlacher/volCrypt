//! CLI safety gates that must trigger before touching a device.

use std::process::Command;

/// `TempDir::new` inherits the process umask, but the format guard intentionally
/// refuses to write key material into a directory that is not private.
fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// An empty crypttab so a test never depends on the host's `/etc/crypttab`.
fn empty_crypttab(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("crypttab");
    std::fs::write(&path, b"").unwrap();
    path
}

/// Whether a cryptsetup is installed. CI also runs the suite without system
/// crypt tools, so executing-format tests skip instead of failing there.
fn cryptsetup_available() -> bool {
    Command::new("cryptsetup")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[test]
fn restore_without_i_know_this_device_is_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "restore-header",
            "/dev/does-not-exist",
            "--input",
            "/tmp/x.bak",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--i-know-this-device"));
}

#[test]
fn dry_run_open_prints_command_without_running() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!("data\t{}\t/keys/data.key\tluks,discard\n", device.display()),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "open",
            "data",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("luksOpen {} data", device.display())));
    assert!(stdout.contains("--key-file=/keys/data.key"));
    assert!(stdout.contains("--allow-discards"));
}

#[test]
fn dry_run_bitlk_and_plain_opens_use_open_with_type() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!(
            "bd\t{}\t/keys/bd.key\tbitlk\nplain\t{}\t/keys/plain.key\tplain,cipher=aes-cbc-essiv:sha256,size=256\n",
            device.display(),
            device.display()
        ),
    )
    .unwrap();

    for (name, expected) in [
        (
            "bd",
            format!("cryptsetup open --type bitlk {} bd", device.display()),
        ),
        (
            "plain",
            format!(
                "cryptsetup open --type plain {} plain --key-file=/keys/plain.key --cipher=aes-cbc-essiv:sha256 --key-size=256",
                device.display()
            ),
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
            .args([
                "--crypttab",
                crypttab.to_str().unwrap(),
                "--dry-run",
                "open",
                name,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(&expected), "expected {expected} in {stdout}");
    }
}

#[test]
fn dry_run_open_without_keyfile_does_not_read_a_passphrase() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, format!("data\t{}\t-\tluks\n", device.display())).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "open",
            "data",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("would read passphrase from stdin"));
    assert!(!stdout.contains("provided passphrase via stdin"));
    assert!(!stdout.contains("--key-file=-"));
}

#[test]
fn dry_run_destructive_commands_preview_without_confirmation() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, b"").unwrap();
    let crypttab = crypttab.to_str().unwrap();
    let bin = env!("CARGO_BIN_EXE_volcrypt");

    let wipe = Command::new(bin)
        .args([
            "--crypttab",
            crypttab,
            "--dry-run",
            "wipe",
            device.to_str().unwrap(),
            "--confirm",
            "wrong",
        ])
        .output()
        .unwrap();
    assert!(
        wipe.status.success(),
        "{}",
        String::from_utf8_lossy(&wipe.stderr)
    );
    assert!(String::from_utf8_lossy(&wipe.stdout).contains("luksErase"));

    let restore = Command::new(bin)
        .args([
            "--crypttab",
            crypttab,
            "--dry-run",
            "restore-header",
            device.to_str().unwrap(),
            "--input",
            "/tmp/x.bak",
        ])
        .output()
        .unwrap();
    assert!(
        restore.status.success(),
        "{}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert!(String::from_utf8_lossy(&restore.stdout).contains("luksHeaderRestore"));
}

#[test]
fn dry_run_format_does_not_create_a_keyfile() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let keyfile = dir.path().join("new.key");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "format",
            device.to_str().unwrap(),
            "--create-keyfile",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!keyfile.exists(), "dry-run created the keyfile");
}

#[test]
fn dry_run_format_with_header_creates_no_directory_or_file() {
    let dir = private_tempdir();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let keyfile = dir.path().join("key");
    std::fs::write(&keyfile, b"secret").unwrap();
    let header = dir.path().join("new/header.img");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "format",
            device.to_str().unwrap(),
            "--header",
            header.to_str().unwrap(),
            "--key-file",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !header.parent().unwrap().exists(),
        "dry-run created the header directory"
    );
    assert!(!header.exists(), "dry-run created the header file");
}

#[test]
fn dry_run_format_with_size_creates_no_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("new.img");
    let keyfile = dir.path().join("new.key");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "format",
            device.to_str().unwrap(),
            "--size",
            "64M",
            "--create-keyfile",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!device.exists(), "dry-run created the container file");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("would create"), "{text}");
}

#[test]
fn format_missing_path_without_size_fails_before_creating_keyfile() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("missing.img");
    let keyfile = dir.path().join("orphan.key");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "format",
            device.to_str().unwrap(),
            "--create-keyfile",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not exist"), "{stderr}");
    assert!(stderr.contains("--size"), "{stderr}");
    assert!(!keyfile.exists(), "keyfile must not be created");
}

#[test]
fn format_json_size_dry_run_reports_creation_without_stderr_noise() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("new.img");
    let keyfile = dir.path().join("new.key");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "--json",
            "format",
            device.to_str().unwrap(),
            "--size",
            "64M",
            "--create-keyfile",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("would create"),
        "stderr leaked creation notice: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("json stdout");
    let create = &value["create_file"];
    assert_eq!(create["path"], device.to_str().unwrap());
    assert_eq!(create["bytes"], 64 * 1024 * 1024);
    assert_eq!(create["size"], "64M");
    assert_eq!(create["created"], false);
    let ck = &value["create_keyfile"];
    assert_eq!(ck["path"], keyfile.to_str().unwrap());
    assert_eq!(ck["created"], false);
    assert!(!device.exists());
    assert!(!keyfile.exists());
}

#[test]
fn format_size_below_minimum_is_refused_without_creating() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("tiny.img");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "format",
            device.to_str().unwrap(),
            "--size",
            "1M",
            "--create-keyfile",
            dir.path().join("k.key").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("32 MiB"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!device.exists());
}

#[test]
fn format_size_on_existing_file_is_refused_without_truncation() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("existing.img");
    std::fs::write(&device, b"keep-me").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "format",
            device.to_str().unwrap(),
            "--size",
            "64M",
            "--create-keyfile",
            dir.path().join("k.key").to_str().unwrap(),
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(&device).unwrap(), b"keep-me");
}

#[test]
fn format_with_size_creates_0600_sparse_file_when_executing() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if unsafe { libc::geteuid() } != 0 {
        return; // executing a format requires root
    }
    if !cryptsetup_available() {
        eprintln!("skipping: executing a format needs cryptsetup");
        return;
    }
    let dir = private_tempdir();
    let device = dir.path().join("created.img");
    let keyfile = dir.path().join("created.key");
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "format",
            device.to_str().unwrap(),
            "--size",
            "64M",
            "--create-keyfile",
            keyfile.to_str().unwrap(),
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta = std::fs::metadata(&device).unwrap();
    assert_eq!(meta.len(), 64 * 1024 * 1024);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(meta.blocks() * 512 < meta.len(), "blocks={}", meta.blocks());
    assert!(keyfile.exists());
}

#[test]
fn format_json_failure_after_size_creation_reports_created() {
    if unsafe { libc::geteuid() } != 0 {
        return; // executing a format requires root
    }
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("created.img");
    let keyfile = dir.path().join("existing.key");
    std::fs::write(&keyfile, b"key-material").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--json",
            "format",
            device.to_str().unwrap(),
            "--size",
            "64M",
            "--key-file",
            keyfile.to_str().unwrap(),
            // An invalid cipher makes luksFormat fail after creation.
            "--cipher",
            "bogus-cipher-xyz",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "bogus cipher must fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"create_file\"") && stdout.contains("\"created\": true"),
        "failure JSON must still report container creation: {stdout}"
    );
    assert!(device.exists(), "created container should be left in place");
}

#[test]
fn help_marks_format_destructive() {
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Format a device as LUKS (destructive)"),
        "format is not marked destructive in --help:\n{stdout}"
    );
}

#[test]
fn action_json_is_machine_readable() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!("data\t{}\t/keys/data.key\tluks\n", device.display()),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--json",
            "--dry-run",
            "open",
            "data",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["program"], "cryptsetup");
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["executed"], false);
    assert!(value["args"][0] == "luksOpen");
}

#[test]
fn label_refuses_non_luks2_devices() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"not a luks header").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, b"").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "label",
            device.to_str().unwrap(),
            "backup",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LUKS2"), "{stderr}");
}

#[test]
fn label_clear_cannot_be_combined_with_a_label_argument() {
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--dry-run",
            "label",
            "/dev/does-not-exist",
            "backup",
            "--clear",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--clear"));
}

#[test]
fn convert_dry_run_prints_backup_convert_verify_without_writing() {
    let dir = private_tempdir();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, b"secret").unwrap();
    let crypttab = empty_crypttab(&dir);
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "convert",
            device.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("luksHeaderBackup"), "{stdout}");
    assert!(stdout.contains("convert"), "{stdout}");
    assert!(stdout.contains("--type luks2"), "{stdout}");
    assert!(stdout.contains("open --test-passphrase"), "{stdout}");
    assert!(stdout.contains("--key-file"), "{stdout}");
    assert!(!dir.path().join("device.img.bak").exists());
}

#[test]
fn convert_requires_yes_and_rejects_a_dash_key_file() {
    let dir = private_tempdir();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = empty_crypttab(&dir);
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "convert",
            device.to_str().unwrap(),
            "--key-file",
            "/tmp/key",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--yes"));

    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "convert",
            device.to_str().unwrap(),
            "--key-file",
            "-",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--passphrase-stdin"));
}

#[test]
fn convert_requires_a_key_source_unless_no_verify() {
    let dir = private_tempdir();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = empty_crypttab(&dir);
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "convert",
            device.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--no-verify"));

    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "convert",
            device.to_str().unwrap(),
            "--no-verify",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn convert_key_requires_yes_and_rejects_a_dash_key_file() {
    let dir = private_tempdir();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = empty_crypttab(&dir);
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "convert-key",
            device.to_str().unwrap(),
            "--key-slot",
            "0",
            "--key-file",
            "/tmp/key",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--yes"));

    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "convert-key",
            device.to_str().unwrap(),
            "--key-slot",
            "0",
            "--key-file",
            "-",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("real key file"));
}

#[test]
fn convert_key_rejects_conflicting_pbkdf_flags() {
    for args in [
        vec!["--iterations", "1000", "--memory-kib", "1024"],
        vec!["--iterations", "1000", "--iter-time", "100"],
        vec!["--iterations", "1000", "--threads", "2"],
        vec!["--benchmark", "--iterations", "1000"],
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_volcrypt"));
        command.args([
            "convert-key",
            "/dev/does-not-exist",
            "--key-slot",
            "0",
            "--key-file",
            "/tmp/key",
        ]);
        command.args(&args);
        let out = command.output().unwrap();
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("cannot be combined"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn dry_run_reencrypt_resume_prints_command() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!("data\t{}\tnone\tluks\n", device.display()),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "reencrypt",
            "--resume",
            "data",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("cryptsetup reencrypt"), "{stdout}");
    assert!(stdout.contains("--resume-only"), "{stdout}");
    assert!(stdout.contains(&device.display().to_string()), "{stdout}");
}

#[test]
fn reencrypt_without_a_requested_change_is_refused() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!("data\t{}\tnone\tluks\n", device.display()),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "reencrypt",
            "data",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nothing to change"), "{stderr}");
}

#[test]
fn reencrypt_start_refuses_a_non_luks_device() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!("data\t{}\tnone\tluks\n", device.display()),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args([
            "--crypttab",
            crypttab.to_str().unwrap(),
            "--dry-run",
            "reencrypt",
            "data",
            "--cipher",
            "aes-xts-plain64",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not a readable LUKS header"), "{stderr}");
}

fn euid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

#[test]
fn header_mutating_commands_refuse_an_interrupted_reencryption() {
    use std::os::unix::fs::PermissionsExt;
    if euid() == 0 {
        // The root path sanitizer drops the fake tool directory.
        return;
    }
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, b"secret").unwrap();
    let new_key = dir.path().join("new.key");
    std::fs::write(&new_key, b"new secret").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!("data\t{}\tnone\tluks\n", device.display()),
    )
    .unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let script = bin.join("cryptsetup");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         if [ \"$1\" = \"luksDump\" ]; then\n\
           printf 'LUKS header information\\nVersion:        2\\nUUID:           fake-uuid\\nRequirements:   online-reencrypt\\n'\n\
           exit 0\n\
         fi\n\
         exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let device_arg = device.to_str().unwrap();
    let key_arg = key.to_str().unwrap();
    let new_key_arg = new_key.to_str().unwrap();
    let cases = [
        vec![
            "--dry-run",
            "add-key",
            device_arg,
            "--existing-key-file",
            key_arg,
            "--new-key-file",
            new_key_arg,
        ],
        vec![
            "--dry-run",
            "remove-key",
            device_arg,
            "--key-file",
            key_arg,
            "--key-slot",
            "0",
        ],
        vec![
            "--dry-run",
            "change-key",
            device_arg,
            "--key-file",
            key_arg,
            "--new-key-file",
            new_key_arg,
        ],
        vec!["--dry-run", "wipe", device_arg, "--confirm", device_arg],
    ];
    for args in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
            .env("PATH", &path)
            .args(["--crypttab", crypttab.to_str().unwrap()])
            .args(&args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?} should be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("reencryption is in progress"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn detached_header_dry_runs_carry_the_header_option() {
    let dir = tempfile::TempDir::new().unwrap();
    let device = dir.path().join("device.img");
    std::fs::write(&device, b"").unwrap();
    let header = dir.path().join("hdr.img");
    std::fs::write(&header, b"").unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, b"secret").unwrap();
    let new_key = dir.path().join("new.key");
    std::fs::write(&new_key, b"new secret").unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(
        &crypttab,
        format!(
            "data\t{}\tnone\tluks,header={}\n",
            device.display(),
            header.display()
        ),
    )
    .unwrap();
    let device_arg = device.to_str().unwrap();
    let header_arg = header.to_str().unwrap();
    let key_arg = key.to_str().unwrap();
    let new_key_arg = new_key.to_str().unwrap();
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec![
                "--dry-run",
                "add-key",
                "data",
                "--existing-key-file",
                key_arg,
                "--new-key-file",
                new_key_arg,
            ],
            "luksAddKey",
        ),
        (
            vec![
                "--dry-run",
                "remove-key",
                "data",
                "--key-file",
                key_arg,
                "--key-slot",
                "0",
            ],
            "luksKillSlot",
        ),
        (
            vec![
                "--dry-run",
                "change-key",
                "data",
                "--key-file",
                key_arg,
                "--new-key-file",
                new_key_arg,
            ],
            "luksChangeKey",
        ),
        (
            vec!["--dry-run", "backup-header", "data"],
            "luksHeaderBackup",
        ),
        (
            vec!["--dry-run", "wipe", "data", "--confirm", device_arg],
            "luksErase",
        ),
    ];
    for (args, action) in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
            .args(["--crypttab", crypttab.to_str().unwrap()])
            .args(&args)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}");
        assert!(out.status.success(), "{args:?} failed: {combined}");
        assert!(combined.contains(action), "{args:?}: {combined}");
        assert!(
            combined.contains(&format!("--header {header_arg}")),
            "{args:?} lost the detached header: {combined}"
        );
        assert!(
            combined.contains(device_arg),
            "{args:?} lost the data device: {combined}"
        );
    }
    // open still targets the data device; header= travels as a crypttab option.
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args(["--crypttab", crypttab.to_str().unwrap()])
        .args(["--dry-run", "open", "data"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("--header={header_arg}")),
        "{stdout}"
    );
}
