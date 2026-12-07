//! Parser unit tests over the checked-in fixtures (the Rust port of the
//! `test_luksstatus_extra.bats` fixtures).

use std::path::Path;

use volcrypt::backend::cryptsetup::{parse_luks_dump, parse_status};
use volcrypt::crypttab::{find_by_name, load_entries};

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn parses_luks1_fixture() {
    let header = parse_luks_dump(&fixture("luks1_dump.txt")).unwrap();
    assert_eq!(header.version, 1);
    assert_eq!(header.uuid, "uuid-1-42");
    assert_eq!(header.label.as_deref(), Some("dump-one-label"));
    assert_eq!(header.cipher.as_deref(), Some("aes-xts-plain64"));
    assert_eq!(header.key_size.as_deref(), Some("256 bits"));
    assert_eq!(
        header.pbkdf.as_deref(),
        Some("pbkdf2-sha512, 1000 iterations")
    );
    assert_eq!(header.enabled_slots().len(), 2);
}

#[test]
fn parses_luks2_fixture_with_slots_and_tokens() {
    let header = parse_luks_dump(&fixture("luks2_dump.txt")).unwrap();
    assert_eq!(header.version, 2);
    assert_eq!(header.uuid, "uuid-2-42");
    assert_eq!(header.label.as_deref(), Some("l2-label"));
    assert_eq!(
        header.pbkdf.as_deref(),
        Some("argon2id (time cost 4, memory 1048576, threads 4)")
    );
    assert_eq!(header.keyslots.len(), 2);
    assert_eq!(header.keyslots[1].pbkdf.as_deref(), Some("argon2i"));
    assert_eq!(header.keyslots[1].memory_kib, Some(524288));
    assert_eq!(header.tokens, ["0:systemd-fido2"]);
}

#[test]
fn parses_status_fixture() {
    let status = parse_status(&fixture("cryptsetup_status.txt"));
    assert_eq!(status.device.as_deref(), Some("/dev/sda2"));
    assert_eq!(status.r#type.as_deref(), Some("LUKS2"));
    assert_eq!(status.cipher.as_deref(), Some("aes-xts-plain64"));
    assert_eq!(status.keysize.as_deref(), Some("512 bits"));
    assert!(!status.open_mode().read_only);
}

#[test]
fn parses_crypttab_fixture_and_resolves_exact_names() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypttab.sample");
    let entries = load_entries(&path).unwrap();
    assert_eq!(entries.len(), 3);
    let data = find_by_name(&entries, "data").unwrap();
    assert_eq!(data.keyfile, "/etc/keys/data.key");
    assert_eq!(data.options, ["luks", "discard", "key-slot=1"]);
    assert!(find_by_name(&entries, "dat").is_none());
    assert!(!find_by_name(&entries, "cryptroot").unwrap().has_keyfile());
}
