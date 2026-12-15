//! Advanced system tests: drive the real `volcrypt` binary against a real
//! `cryptsetup` on disposable file images.
//!
//! Every test is `#[ignore]`d because it needs a real `cryptsetup` and spends
//! seconds creating, rewriting and restoring LUKS headers. Run them with:
//!
//! ```console
//! cargo test --test system_cryptsetup -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `open_close_round_trips_data_through_a_real_mapping` additionally needs
//! root and a usable device-mapper; it is skipped otherwise.
//! `scripts/test-system.sh` runs this suite.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tempfile::TempDir;

/// Large enough for a LUKS2 header with several keyslots plus a payload.
const IMAGE_SIZE: u64 = 64 * 1024 * 1024;
const KEY_LEN: usize = 64;

struct Fixture {
    dir: TempDir,
    image: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = TempDir::new().expect("temporary directory");
        // Keyfiles and header backups are only written into private dirs; do
        // not depend on tempfile's mode or the process umask.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restrict temporary directory");
        let image = dir.path().join(name);
        let file = std::fs::File::create(&image).expect("create image");
        file.set_len(IMAGE_SIZE).expect("size image");
        Self { dir, image }
    }

    fn image(&self) -> &Path {
        &self.image
    }

    fn image_str(&self) -> &str {
        self.image.to_str().expect("UTF-8 temporary path")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn key(&self, name: &str, fill: u8) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, [fill; KEY_LEN]).expect("write keyfile");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict keyfile");
        path
    }
}

fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_nanos()
}

/// Build a command with cryptsetup's output pinned to English: the assertions
/// parse its field names and markers.
fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env("LC_ALL", "C");
    command
}

fn command_works(program: &str, args: &[&str]) -> bool {
    command(program)
        .args(args)
        .output()
        .is_ok_and(|output| output.status.success())
}

fn require_cryptsetup() -> bool {
    // `--version` alone would accept a mock; compiled-in defaults identify a
    // real cryptsetup, the same check the drift suite uses.
    let real = command("cryptsetup")
        .arg("--help")
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("Default compiled-in")
        });
    if !real {
        eprintln!("skipping: a real cryptsetup is not installed");
    }
    real
}

fn device_mapper_ready() -> bool {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: opening a real mapping needs root");
        return false;
    }
    if !command_works("dmsetup", &["version"]) {
        eprintln!("skipping: device-mapper is not usable in this environment");
        return false;
    }
    if !Path::new("/dev/loop-control").exists() {
        eprintln!("skipping: loop devices are not available for a file-backed mapping");
        return false;
    }
    true
}

fn volcrypt(args: &[&str]) -> Output {
    command(env!("CARGO_BIN_EXE_volcrypt"))
        .args(args)
        .output()
        .expect("run volcrypt")
}

fn volcrypt_stdin(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = command(env!("CARGO_BIN_EXE_volcrypt"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn volcrypt");
    child
        .stdin
        .take()
        .expect("volcrypt stdin")
        .write_all(stdin)
        .expect("write volcrypt stdin");
    child.wait_with_output().expect("wait for volcrypt")
}

fn cryptsetup(args: &[&str]) -> Output {
    command("cryptsetup")
        .args(args)
        .output()
        .expect("run cryptsetup")
}

fn cryptsetup_stdin(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = command("cryptsetup")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cryptsetup");
    child
        .stdin
        .take()
        .expect("cryptsetup stdin")
        .write_all(stdin)
        .expect("write cryptsetup stdin");
    child.wait_with_output().expect("wait for cryptsetup")
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failed(output: &Output, what: &str, expected: &str) {
    assert!(!output.status.success(), "{what} unexpectedly succeeded");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains(expected),
        "{what} output does not contain {expected:?}:\n{text}"
    );
}

fn key_opens(image: &Path, key: &Path) -> bool {
    cryptsetup(&[
        "open",
        "--test-passphrase",
        "--key-file",
        key.to_str().expect("UTF-8 key path"),
        image.to_str().expect("UTF-8 image path"),
    ])
    .status
    .success()
}

fn passphrase_opens(image: &Path, passphrase: &[u8]) -> bool {
    cryptsetup_stdin(
        &[
            "open",
            "--test-passphrase",
            "--key-file=-",
            image.to_str().expect("UTF-8 image path"),
        ],
        passphrase,
    )
    .status
    .success()
}

fn luks2_metadata(image: &Path) -> Value {
    let output = cryptsetup(&[
        "luksDump",
        "--dump-json-metadata",
        image.to_str().expect("UTF-8 image path"),
    ]);
    assert_ok(&output, "cryptsetup luksDump --dump-json-metadata");
    serde_json::from_slice(&output.stdout).expect("LUKS2 JSON metadata")
}

fn enabled_slots(metadata: &Value) -> Vec<u64> {
    let Some(slots) = metadata["keyslots"].as_object() else {
        return Vec::new();
    };
    let mut ids: Vec<u64> = slots
        .keys()
        .map(|id| id.parse().expect("numeric keyslot id"))
        .collect();
    ids.sort_unstable();
    ids
}

fn inspect_json(target: &str) -> Value {
    let output = volcrypt(&["--json", "inspect", target]);
    assert_ok(&output, "volcrypt --json inspect");
    serde_json::from_slice(&output.stdout).expect("inspect JSON")
}

fn format_luks2(fixture: &Fixture, key: &Path, extra: &[&str]) {
    let mut args = vec![
        "format",
        fixture.image_str(),
        "--key-file",
        key.to_str().expect("UTF-8 key path"),
        "--yes",
        "--memory-kib",
        "65536",
        "--iter-time",
        "100",
        "--threads",
        "1",
    ];
    args.extend_from_slice(extra);
    assert_ok(&volcrypt(&args), "volcrypt format (LUKS2)");
}

fn format_luks1(fixture: &Fixture, key: &Path, extra: &[&str]) {
    let mut args = vec![
        "format",
        fixture.image_str(),
        "--luks1",
        "--key-file",
        key.to_str().expect("UTF-8 key path"),
        "--yes",
    ];
    args.extend_from_slice(extra);
    assert_ok(&volcrypt(&args), "volcrypt format (LUKS1)");
}

fn add_key(fixture: &Fixture, existing: &Path, new: &Path, slot: u32) {
    let output = volcrypt(&[
        "add-key",
        fixture.image_str(),
        "--existing-key-file",
        existing.to_str().expect("UTF-8 key path"),
        "--new-key-file",
        new.to_str().expect("UTF-8 key path"),
        "--key-slot",
        &slot.to_string(),
    ]);
    assert_ok(&output, "volcrypt add-key");
}

fn add_key_with_options(
    fixture: &Fixture,
    existing: &Path,
    new: &Path,
    options: &volcrypt::actions::KeySlotOptions,
) {
    let plan = volcrypt::actions::add_key_plan(fixture.image_str(), existing, new, options);
    let output = command(&plan.program)
        .args(&plan.args)
        .output()
        .expect("run cryptsetup luksAddKey");
    assert_ok(&output, "cryptsetup luksAddKey with PBKDF options");
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn format_luks2_writes_a_header_cryptsetup_and_inspect_agree_on() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("luks2.img");
    let key = fixture.key("key", 7);
    format_luks2(
        &fixture,
        &key,
        &["--label", "backup", "--subsystem", "cryptsetup"],
    );

    let metadata = luks2_metadata(fixture.image());
    assert_eq!(metadata["keyslots"]["0"]["kdf"]["type"], "argon2id");
    assert_eq!(metadata["keyslots"]["0"]["key_size"], 64);
    assert_eq!(metadata["segments"]["0"]["encryption"], "aes-xts-plain64");
    assert_eq!(enabled_slots(&metadata), [0]);

    let dump = cryptsetup(&["luksDump", fixture.image_str()]);
    assert_ok(&dump, "cryptsetup luksDump");
    let text = String::from_utf8_lossy(&dump.stdout);
    assert!(text.contains("Label:") && text.contains("backup"), "{text}");
    assert!(
        text.contains("Subsystem:") && text.contains("cryptsetup"),
        "{text}"
    );

    let uuid = String::from_utf8_lossy(&cryptsetup(&["luksUUID", fixture.image_str()]).stdout)
        .trim()
        .to_string();
    let report = inspect_json(fixture.image_str());
    assert_eq!(report["device"]["header"]["state"], "valid");
    assert_eq!(report["device"]["header"]["header"]["version"], 2);
    assert_eq!(report["device"]["header"]["header"]["label"], "backup");
    assert_eq!(
        report["device"]["header"]["header"]["subsystem"],
        "cryptsetup"
    );
    assert_eq!(report["device"]["header"]["header"]["keyslots"][0]["id"], 0);
    assert_eq!(report["device"]["uid"], uuid);
    assert_eq!(report["device"]["format"], "luks2");

    assert!(key_opens(fixture.image(), &key));
    let wrong = fixture.key("wrong", 8);
    assert!(!key_opens(fixture.image(), &wrong));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn format_luks1_writes_a_pbkdf2_header_volcrypt_can_inspect() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("luks1.img");
    let key = fixture.key("key", 11);
    format_luks1(&fixture, &key, &[]);

    let dump = cryptsetup(&["luksDump", fixture.image_str()]);
    assert_ok(&dump, "cryptsetup luksDump");
    assert!(String::from_utf8_lossy(&dump.stdout).contains("Version:"));

    let report = inspect_json(fixture.image_str());
    assert_eq!(report["device"]["header"]["header"]["version"], 1);
    assert_eq!(
        report["device"]["header"]["header"]["cipher"],
        "aes-xts-plain64"
    );
    assert_eq!(
        report["device"]["header"]["header"]["keyslots"][0]["iterations"],
        100_000
    );
    assert_eq!(report["device"]["format"], "luks1");
    assert!(key_opens(fixture.image(), &key));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn format_with_passphrase_stdin_uses_stdin_without_echoing_the_secret() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("passphrase.img");
    let passphrase = b"correct horse battery staple";
    let mut stdin = passphrase.to_vec();
    stdin.push(b'\n');
    let output = volcrypt_stdin(
        &[
            "format",
            fixture.image_str(),
            "--passphrase-stdin",
            "--yes",
            "--memory-kib",
            "65536",
            "--iter-time",
            "100",
            "--threads",
            "1",
        ],
        &stdin,
    );
    assert_ok(&output, "volcrypt format --passphrase-stdin");
    let visible = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !visible.contains("correct horse"),
        "the passphrase leaked into output:\n{visible}"
    );
    assert!(passphrase_opens(fixture.image(), passphrase));
    assert!(!passphrase_opens(fixture.image(), b"wrong passphrase"));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn format_create_keyfile_and_write_crypttab_produce_a_usable_entry() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("keyfile.img");
    let keyfile = fixture.path("volume.key");
    let crypttab = fixture.path("crypttab");
    let output = volcrypt(&[
        "--crypttab",
        crypttab.to_str().expect("UTF-8 crypttab path"),
        "format",
        fixture.image_str(),
        "--create-keyfile",
        keyfile.to_str().expect("UTF-8 keyfile path"),
        "--write-crypttab",
        "data",
        "--yes",
        "--memory-kib",
        "65536",
        "--iter-time",
        "100",
        "--threads",
        "1",
    ]);
    assert_ok(&output, "volcrypt format --create-keyfile --write-crypttab");
    assert!(keyfile.exists());
    let mode = std::fs::metadata(&keyfile)
        .expect("keyfile metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "generated keyfile mode");
    let text = std::fs::read_to_string(&crypttab).expect("read crypttab");
    assert!(text.contains("data"), "{text}");
    assert!(text.contains(fixture.image_str()), "{text}");
    assert!(
        text.contains(keyfile.to_str().expect("UTF-8 keyfile path")),
        "{text}"
    );
    assert!(key_opens(fixture.image(), &keyfile));

    let listed = volcrypt(&[
        "--crypttab",
        crypttab.to_str().expect("UTF-8 crypttab path"),
        "crypttab",
        "list",
    ]);
    assert_ok(&listed, "volcrypt crypttab list");
    assert!(String::from_utf8_lossy(&listed.stdout).contains("data"));
}

#[test]
#[ignore = "system test: needs a real cryptsetup, root for executing format"]
fn format_size_creates_and_formats_a_file_container() {
    if !require_cryptsetup() {
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: executing a format needs root");
        return;
    }
    let fixture = Fixture::new("created.img");
    let image = fixture.image().to_path_buf();
    std::fs::remove_file(&image).expect("remove the placeholder image");
    let keyfile = fixture.path("created.key");
    let crypttab = fixture.path("crypttab");

    let output = volcrypt(&[
        "--crypttab",
        crypttab.to_str().expect("UTF-8 crypttab path"),
        "format",
        image.to_str().expect("UTF-8 image path"),
        "--size",
        "64M",
        "--create-keyfile",
        keyfile.to_str().expect("UTF-8 keyfile path"),
        "--write-crypttab",
        "data",
        "--yes",
        "--memory-kib",
        "65536",
        "--iter-time",
        "100",
        "--threads",
        "1",
    ]);
    assert_ok(&output, "volcrypt format --size --create-keyfile");
    let meta = std::fs::metadata(&image).expect("created image metadata");
    assert_eq!(meta.len(), 64 * 1024 * 1024);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(key_opens(&image, &keyfile));

    let report = inspect_json(image.to_str().expect("UTF-8 image path"));
    assert_eq!(report["device"]["header"]["state"], "valid");
    assert_eq!(report["device"]["format"], "luks2");
    assert_eq!(
        report["device"]["backing"]["size"].as_str(),
        Some("64M"),
        "{report}"
    );

    let listed = volcrypt(&[
        "--crypttab",
        crypttab.to_str().expect("UTF-8 crypttab path"),
        "--json",
        "list",
    ]);
    assert_ok(&listed, "volcrypt --json list with crypttab file container");
    let listed: Value = serde_json::from_slice(&listed.stdout).expect("list JSON");
    let row = listed
        .as_array()
        .and_then(|devices| {
            devices
                .iter()
                .find(|device| device["name"] == "data")
                .cloned()
        })
        .expect("crypttab file container listed");
    assert_eq!(row["container"], image.to_str().expect("UTF-8 image path"));
    assert_eq!(row["source"]["kind"], "crypttab");

    // With device-mapper available, opening the file container attaches a
    // loop device: `cryptsetup status` reports the loop backing file, and
    // volCrypt's list keeps showing the file while open.
    if device_mapper_ready() {
        let name = "data";
        let guard = MappingGuard::new(name.to_string());
        let output = volcrypt(&[
            "--crypttab",
            crypttab.to_str().expect("UTF-8 crypttab path"),
            "open",
            name,
        ]);
        assert_ok(&output, "volcrypt open file container");
        let status = cryptsetup(&["status", name]);
        assert_ok(&status, "cryptsetup status for file container");
        let status_text = String::from_utf8_lossy(&status.stdout);
        assert!(
            status_text.contains("loop:") && status_text.contains(image.to_str().unwrap()),
            "status does not report the loop backing file:\n{status_text}"
        );
        let listed = volcrypt(&[
            "--crypttab",
            crypttab.to_str().expect("UTF-8 crypttab path"),
            "--json",
            "list",
        ]);
        assert_ok(&listed, "volcrypt --json list while open");
        let listed: Value = serde_json::from_slice(&listed.stdout).expect("list JSON");
        let row = listed
            .as_array()
            .and_then(|devices| {
                devices
                    .iter()
                    .find(|device| device["name"] == "data")
                    .cloned()
            })
            .expect("open file container listed");
        assert_eq!(row["open"], "opened");
        assert_eq!(row["container"], image.to_str().expect("UTF-8 image path"));
        let output = volcrypt(&[
            "--crypttab",
            crypttab.to_str().expect("UTF-8 crypttab path"),
            "close",
            name,
        ]);
        assert_ok(&output, "volcrypt close file container");
        guard.disarm();
        assert!(
            !command_works("cryptsetup", &["status", name]),
            "mapping {name} survived close"
        );
    }
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn add_key_and_remove_key_change_real_slots_and_the_last_slot_guard_holds() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("slots.img");
    let first = fixture.key("first.key", 21);
    let second = fixture.key("second.key", 22);
    format_luks2(&fixture, &first, &[]);

    add_key(&fixture, &first, &second, 1);
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0, 1]);
    assert!(key_opens(fixture.image(), &first));
    assert!(key_opens(fixture.image(), &second));

    let output = volcrypt(&[
        "remove-key",
        fixture.image_str(),
        "--key-file",
        first.to_str().expect("UTF-8 key path"),
        "--key-slot",
        "1",
        "--yes",
    ]);
    assert_ok(&output, "volcrypt remove-key");
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0]);
    assert!(key_opens(fixture.image(), &first));
    assert!(!key_opens(fixture.image(), &second));

    let output = volcrypt(&[
        "remove-key",
        fixture.image_str(),
        "--key-file",
        first.to_str().expect("UTF-8 key path"),
        "--key-slot",
        "0",
        "--yes",
    ]);
    assert_failed(
        &output,
        "remove-key on the last slot",
        "last usable key slot",
    );
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0]);
    assert!(key_opens(fixture.image(), &first));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn add_key_accepts_generated_pbkdf_flags_on_luks1_and_luks2() {
    if !require_cryptsetup() {
        return;
    }
    use volcrypt::actions::{KeySlotOptions, KeySlotPbkdf};

    let luks2 = Fixture::new("pbkdf2.img");
    let first = luks2.key("first.key", 51);
    let second = luks2.key("second.key", 52);
    format_luks2(&luks2, &first, &[]);
    let argon2 = KeySlotOptions {
        slot: Some(1),
        pbkdf: KeySlotPbkdf::Argon2id {
            iter_time_ms: Some(100),
            memory_kib: Some(65536),
            threads: Some(1),
        },
    };
    add_key_with_options(&luks2, &first, &second, &argon2);
    assert!(key_opens(luks2.image(), &second));

    let luks1 = Fixture::new("pbkdf1.img");
    let first = luks1.key("first.key", 53);
    let second = luks1.key("second.key", 54);
    format_luks1(&luks1, &first, &[]);
    let pbkdf2 = KeySlotOptions {
        slot: Some(1),
        pbkdf: KeySlotPbkdf::Pbkdf2 {
            iterations: Some(100_000),
        },
    };
    add_key_with_options(&luks1, &first, &second, &pbkdf2);
    assert!(key_opens(luks1.image(), &second));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn change_key_replaces_the_passphrase_in_place() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("change.img");
    let old = fixture.key("old.key", 31);
    let new = fixture.key("new.key", 32);
    format_luks2(&fixture, &old, &[]);

    let output = volcrypt(&[
        "change-key",
        fixture.image_str(),
        "--key-file",
        old.to_str().expect("UTF-8 key path"),
        "--new-key-file",
        new.to_str().expect("UTF-8 key path"),
    ]);
    assert_ok(&output, "volcrypt change-key");
    assert!(!key_opens(fixture.image(), &old));
    assert!(key_opens(fixture.image(), &new));
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0]);
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn header_backup_and_restore_round_trip_the_real_header() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("header.img");
    let first = fixture.key("first.key", 41);
    let second = fixture.key("second.key", 42);
    format_luks2(&fixture, &first, &[]);
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0]);

    let backup = fixture.path("header.bak");
    let output = volcrypt(&[
        "backup-header",
        fixture.image_str(),
        "--output",
        backup.to_str().expect("UTF-8 backup path"),
    ]);
    assert_ok(&output, "volcrypt backup-header");
    let metadata = std::fs::metadata(&backup).expect("backup metadata");
    assert_ne!(metadata.len(), 0, "header backup is empty");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    // Change the live header after the backup, then restore it.
    add_key(&fixture, &first, &second, 1);
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0, 1]);

    // A mismatched read-back must leave the current header untouched.
    let output = volcrypt_stdin(
        &[
            "restore-header",
            fixture.image_str(),
            "--input",
            backup.to_str().expect("UTF-8 backup path"),
            "--i-know-this-device",
            "--yes",
        ],
        b"/dev/not-the-target\n",
    );
    assert_failed(
        &output,
        "restore-header with a wrong read-back",
        "did not match",
    );
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0, 1]);

    let read_back = format!("{}\n", fixture.image_str());
    let output = volcrypt_stdin(
        &[
            "restore-header",
            fixture.image_str(),
            "--input",
            backup.to_str().expect("UTF-8 backup path"),
            "--i-know-this-device",
            "--yes",
        ],
        read_back.as_bytes(),
    );
    assert_ok(&output, "volcrypt restore-header");
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0]);
    assert!(key_opens(fixture.image(), &first));
    assert!(!key_opens(fixture.image(), &second));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn label_edits_and_clears_real_luks2_metadata() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("label.img");
    let key = fixture.key("key", 51);
    format_luks2(&fixture, &key, &["--label", "initial"]);

    let output = volcrypt(&[
        "label",
        fixture.image_str(),
        "backup",
        "--subsystem",
        "cryptsetup",
    ]);
    assert_ok(&output, "volcrypt label");
    let report = inspect_json(fixture.image_str());
    assert_eq!(report["device"]["header"]["header"]["label"], "backup");
    assert_eq!(
        report["device"]["header"]["header"]["subsystem"],
        "cryptsetup"
    );

    let output = volcrypt(&["label", fixture.image_str(), "--clear", "--subsystem", ""]);
    assert_ok(&output, "volcrypt label --clear");
    let report = inspect_json(fixture.image_str());
    assert!(report["device"]["header"]["header"].get("label").is_none());
    assert!(report["device"]["header"]["header"]
        .get("subsystem")
        .is_none());
    // Metadata edits must not disturb the key material.
    assert!(key_opens(fixture.image(), &key));
}

#[test]
#[ignore = "system test: needs a real cryptsetup"]
fn wipe_erases_every_real_key_slot_after_confirmation() {
    if !require_cryptsetup() {
        return;
    }
    let fixture = Fixture::new("wipe.img");
    let first = fixture.key("first.key", 61);
    let second = fixture.key("second.key", 62);
    format_luks2(&fixture, &first, &[]);
    add_key(&fixture, &first, &second, 1);
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0, 1]);

    let output = volcrypt(&["wipe", fixture.image_str(), "--confirm", "wrong"]);
    assert_failed(&output, "wipe with a wrong confirmation", "does not match");
    assert_eq!(enabled_slots(&luks2_metadata(fixture.image())), [0, 1]);

    let output = volcrypt(&[
        "wipe",
        fixture.image_str(),
        "--confirm",
        fixture.image_str(),
    ]);
    assert_ok(&output, "volcrypt wipe");
    assert!(enabled_slots(&luks2_metadata(fixture.image())).is_empty());
    assert!(!key_opens(fixture.image(), &first));
    assert!(!key_opens(fixture.image(), &second));
}

/// Close a mapping left behind by a panicking test.
struct MappingGuard {
    name: String,
    armed: bool,
}

impl MappingGuard {
    fn new(name: String) -> Self {
        Self { name, armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for MappingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = command("cryptsetup").args(["close", &self.name]).output();
        }
    }
}

#[test]
#[ignore = "system test: needs a real cryptsetup, root and device-mapper"]
fn open_close_round_trips_data_through_a_real_mapping() {
    if !require_cryptsetup() || !device_mapper_ready() {
        return;
    }
    let fixture = Fixture::new("mapping.img");
    let key = fixture.key("key", 71);
    format_luks2(&fixture, &key, &[]);

    let name = format!("volcrypt-sys-{}-{}", std::process::id(), unique_suffix());
    let crypttab = fixture.path("crypttab");
    std::fs::write(
        &crypttab,
        format!("{name}\t{}\t{}\tluks\n", fixture.image_str(), key.display()),
    )
    .expect("write crypttab");
    let crypttab = crypttab.to_str().expect("UTF-8 crypttab path");
    let mapper = format!("/dev/mapper/{name}");
    let marker = b"volcrypt system test marker";

    {
        let guard = MappingGuard::new(name.clone());
        let output = volcrypt(&["--crypttab", crypttab, "open", &name]);
        assert_ok(&output, "volcrypt open");
        assert!(Path::new(&mapper).exists(), "{mapper} was not created");
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&mapper)
                .expect("open mapping for writing");
            file.write_all(marker).expect("write through mapping");
            file.sync_all().expect("sync mapping");
        }
        let output = volcrypt(&["--crypttab", crypttab, "close", &name]);
        assert_ok(&output, "volcrypt close");
        guard.disarm();
    }
    assert!(
        !command_works("cryptsetup", &["status", &name]),
        "mapping {name} survived close"
    );

    {
        let guard = MappingGuard::new(name.clone());
        let output = volcrypt(&["--crypttab", crypttab, "open", &name]);
        assert_ok(&output, "volcrypt reopen");
        let mut file = std::fs::File::open(&mapper).expect("open mapping for reading");
        let mut read_back = vec![0u8; marker.len()];
        file.read_exact(&mut read_back)
            .expect("read through mapping");
        assert_eq!(read_back, marker);
        drop(file);
        let output = volcrypt(&["--crypttab", crypttab, "close", &name]);
        assert_ok(&output, "volcrypt close after reopen");
        guard.disarm();
    }
}
