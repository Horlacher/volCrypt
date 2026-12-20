//! Parser unit tests over the checked-in fixtures (the Rust port of the
//! `test_luksstatus_extra.bats` fixtures).

use std::path::Path;

use volcrypt::backend::cryptsetup::{
    parse_bitlk_dump, parse_luks_dump, parse_status, parse_tcrypt_dump,
};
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
    assert_eq!(header.subsystem, None);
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
    assert_eq!(header.subsystem.as_deref(), Some("crypt"));
    assert_eq!(
        header.pbkdf.as_deref(),
        Some("argon2id (time cost 4, memory 1048576, threads 4)")
    );
    assert_eq!(header.keyslots.len(), 3);
    assert_eq!(header.keyslots[1].pbkdf.as_deref(), Some("argon2i"));
    assert_eq!(header.keyslots[1].memory_kib, Some(524288));
    assert_eq!(header.keyslots[2].pbkdf.as_deref(), Some("pbkdf2"));
    assert_eq!(header.keyslots[2].iterations, Some(1000));
    assert_eq!(header.tokens.len(), 1);
    assert_eq!(header.tokens[0].id, 0);
    assert_eq!(header.tokens[0].kind, "systemd-fido2");
    assert_eq!(header.tokens[0].keyslots, vec![1]);
}

#[test]
fn token_keyslot_lines_accumulate() {
    // cryptsetup prints one `Keyslot:` line per link, and older dumps may use
    // a single `Keyslots:` line with a comma-separated list. Both must survive.
    let text = "\
LUKS header information
Version:        2
UUID:           uuid-2-42
Keyslots:
  0: luks2
  1: luks2
  2: luks2
Tokens:
  0: systemd-fido2
\tKeyslot:    0
\tKeyslot:    2
  1: systemd-tpm2
\tKeyslots:   0, 1
";
    let header = parse_luks_dump(text).unwrap();
    assert_eq!(header.tokens.len(), 2);
    assert_eq!(header.tokens[0].keyslots, vec![0, 2]);
    assert_eq!(header.tokens[1].keyslots, vec![0, 1]);
}

#[test]
fn luks2_placeholders_parse_as_unset() {
    let text = "\
LUKS header information
Version:        2
UUID:           uuid-2-42
Label:          (no label)
Subsystem:      (no subsystem)
Cipher:         aes-xts-plain64
Cipher key:     512 bits
";
    let header = parse_luks_dump(text).unwrap();
    assert_eq!(header.label, None);
    assert_eq!(header.subsystem, None);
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
fn parses_bitlk_dump_fixture() {
    let header = parse_bitlk_dump(&fixture("bitlk_dump.txt")).unwrap();
    assert_eq!(header.version.as_deref(), Some("2"));
    assert_eq!(
        header.guid.as_deref(),
        Some("0f6c1e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b")
    );
    assert_eq!(header.description.as_deref(), Some("BitLocker volume"));
    assert_eq!(header.cipher.as_deref(), Some("AES-XTS-Plain64"));
    assert_eq!(header.key_size.as_deref(), Some("256 bits"));
    assert_eq!(header.created.as_deref(), Some("2024-01-02 03:04:05"));
    assert_eq!(header.keyslots.len(), 2);
    assert_eq!(header.keyslots[0].id, "0");
    assert_eq!(
        header.keyslots[0].protection.as_deref(),
        Some("VMK protected with passphrase")
    );
}

#[test]
fn bitlk_parser_rejects_unrelated_output() {
    assert!(parse_bitlk_dump(&fixture("luks2_dump.txt")).is_none());
    assert!(parse_bitlk_dump("").is_none());
}

#[test]
fn parses_tcrypt_dump_fixture() {
    let header = parse_tcrypt_dump(&fixture("tcrypt_dump.txt")).unwrap();
    assert_eq!(header.cipher.as_deref(), Some("aes-xts-plain64"));
    assert_eq!(header.key_size.as_deref(), Some("256 bits"));
    assert!(!header.veracrypt);
    assert!(!header.hidden);
    assert!(!header.system);
}

#[test]
fn tcrypt_parser_reads_header_type_and_veracrypt_marker() {
    let text = "\
VeraCrypt header information
\tHeader type:\thidden
\tCipher:\tserpent
\tCipher mode:\txts-plain64
\tKey size:\t256 bits
";
    let header = parse_tcrypt_dump(text).unwrap();
    assert!(header.veracrypt);
    assert!(header.hidden);
    assert!(!header.system);
    assert_eq!(header.cipher.as_deref(), Some("serpent-xts-plain64"));
    assert!(parse_tcrypt_dump(&fixture("luks2_dump.txt")).is_none());
}

#[test]
fn parses_non_luks_status_types() {
    let bitlk = parse_status(&fixture("status_bitlk.txt"));
    assert_eq!(bitlk.r#type.as_deref(), Some("BITLK"));
    assert_eq!(bitlk.device.as_deref(), Some("/dev/sda1"));
    let plain = parse_status(&fixture("status_plain.txt"));
    assert_eq!(plain.r#type.as_deref(), Some("PLAIN"));
    assert_eq!(plain.cipher.as_deref(), Some("aes-cbc-essiv:sha256"));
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

#[test]
fn tokens_from_json_extracts_metadata_and_masks_secrets() {
    let json = serde_json::json!({
        "tokens": {
            "0": {
                "type": "systemd-fido2",
                "keyslots": ["1"],
                "fido2-rp": "io.systemd.cryptsetup",
                "fido2-clientPin-required": false,
                "fido2-salt": "abc",
                "fido2-pin": "1234",
                "fido2-pin-retries": 3
            }
        }
    });
    let tokens = volcrypt::backend::cryptsetup::tokens_from_json(&json);
    assert_eq!(tokens.len(), 1);
    let t = &tokens[0];
    assert_eq!(t.id, 0);
    assert_eq!(t.kind, "systemd-fido2");
    assert_eq!(t.keyslots, vec![1]);
    assert_eq!(
        t.metadata.get("fido2-rp").map(String::as_str),
        Some("io.systemd.cryptsetup")
    );
    assert_eq!(
        t.metadata
            .get("fido2-clientPin-required")
            .map(String::as_str),
        Some("no")
    );
    assert!(!t.metadata.contains_key("type"));
    assert!(!t.metadata.contains_key("keyslots"));
    // secret-like string fields are masked
    assert_eq!(
        t.metadata.get("fido2-pin").map(String::as_str),
        Some("<redacted>")
    );
    // numbers are policy/data, never secrets, even under a secret-like name
    assert_eq!(
        t.metadata.get("fido2-pin-retries").map(String::as_str),
        Some("3")
    );
}

#[test]
fn tokens_from_json_tpm2_boolean_pin_visible_and_blobs_truncated() {
    let long = "A".repeat(80);
    let json = serde_json::json!({
        "tokens": {
            "1": {
                "type": "systemd-tpm2",
                "keyslots": ["2"],
                "tpm2-pcrs": ["0","7"],
                "tpm2-pcr-bank": "sha256",
                "tpm2-pin": true,
                "tpm2_pcrlock": true,
                "tpm2_salt": long,
                "tpm2-blob": [long, "short"]
            }
        }
    });
    let tokens = volcrypt::backend::cryptsetup::tokens_from_json(&json);
    let t = &tokens[0];
    assert_eq!(t.metadata.get("tpm2-pin").map(String::as_str), Some("yes"));
    assert_eq!(
        t.metadata.get("tpm2_pcrlock").map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        t.metadata.get("tpm2-pcrs").map(String::as_str),
        Some("0, 7")
    );
    let salt = t.metadata.get("tpm2_salt").unwrap();
    assert!(salt.contains("… (80 chars)"), "salt not truncated: {salt}");
    assert!(!salt.contains(&"A".repeat(80)));
    let blob = t.metadata.get("tpm2-blob").unwrap();
    assert!(
        blob.contains("… (80 chars)"),
        "blob element not truncated: {blob}"
    );
    assert!(blob.contains("short"), "short element lost: {blob}");
    assert!(!t.metadata.contains_key("type"));
    assert!(!t.metadata.contains_key("keyslots"));
}

#[test]
fn tokens_from_json_masks_secret_named_arrays_whole() {
    let json = serde_json::json!({
        "tokens": {
            "0": {
                "type": "vendor-handler",
                "pin-retries": [3, 5],
                "tpm2-pcrs": ["0", "7"]
            }
        }
    });
    let tokens = volcrypt::backend::cryptsetup::tokens_from_json(&json);
    let t = &tokens[0];
    // Secret-named arrays are masked whatever the element types, so the
    // dialog's string-level re-check cannot disagree with the parser.
    assert_eq!(
        t.metadata.get("pin-retries").map(String::as_str),
        Some("<redacted>")
    );
    // Ordinary arrays still render per element.
    assert_eq!(
        t.metadata.get("tpm2-pcrs").map(String::as_str),
        Some("0, 7")
    );
}
