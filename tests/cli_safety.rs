//! CLI safety gates that must trigger before touching a device.

use std::process::Command;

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
