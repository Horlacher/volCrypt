//! crypttab compatibility: distro variants, quoting and option classification.

use std::path::{Path, PathBuf};

use volcrypt::actions::{cryptsetup_args_for_options, parse_crypttab_mode};
use volcrypt::crypttab::{find_by_name, load_entries, parse_line, CrypttabDocument, OpenKind};
use volcrypt::model::CrypttabEntry;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn parses_distro_crypttab_variants() {
    let entries = load_entries(&fixture("crypttab.variants")).unwrap();
    assert_eq!(entries.len(), 11);

    let home = find_by_name(&entries, "home").unwrap();
    assert_eq!(
        home.options,
        [
            "luks",
            "discard",
            "x-systemd.device-timeout=10s",
            "password-cache=no"
        ]
    );

    assert_eq!(
        find_by_name(&entries, "quoted").unwrap().keyfile,
        "/etc/keys/my key"
    );
    assert_eq!(
        find_by_name(&entries, "escaped").unwrap().keyfile,
        "/etc/keys/my key"
    );
    assert_eq!(find_by_name(&entries, "dup").unwrap().device, "/dev/sde1");

    let cryptroot = find_by_name(&entries, "cryptroot").unwrap();
    assert!(cryptroot.keyfile.eq_ignore_ascii_case("none"));
    assert!(cryptroot
        .options
        .iter()
        .any(|option| option.starts_with("keyscript=")));
}

#[test]
fn trailing_hash_is_kept_as_option_data() {
    let entry = parse_line("trailing /dev/sdd1 - luks # not-a-comment").unwrap();
    assert_eq!(entry.options, ["luks", "#", "not-a-comment"]);
}

#[test]
fn keyfile_with_space_roundtrips_through_document() {
    let entry = CrypttabEntry {
        name: "data".into(),
        device: "UUID=abc".into(),
        keyfile: "/etc/keys/my key".into(),
        options: vec!["luks".into()],
    };
    let mut doc = CrypttabDocument::default();
    doc.upsert(entry.clone());

    let reparsed = CrypttabDocument::parse(&doc.serialize());
    let entries = reparsed.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], &entry);
}

#[test]
fn cryptsetup_options_are_forwarded() {
    let (args, warnings) = cryptsetup_args_for_options(&[
        "luks".into(),
        "discard".into(),
        "key-slot=1".into(),
        "header=/tmp/header".into(),
        "noauto".into(),
        "x-systemd.device-timeout=10s".into(),
    ]);
    assert_eq!(
        args,
        ["--allow-discards", "--key-slot=1", "--header=/tmp/header"]
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn boot_only_options_are_reported_not_forwarded() {
    let (args, warnings) = cryptsetup_args_for_options(&[
        "keyscript=/lib/cryptsetup/scripts/passdev".into(),
        "check=ext2".into(),
        "precheck".into(),
        "keyfile-erase".into(),
        "mystery=1".into(),
    ]);
    assert!(args.is_empty(), "{args:?}");
    assert_eq!(warnings.len(), 5, "{warnings:?}");
    assert!(warnings[0].contains("keyscript"), "{warnings:?}");
    assert!(warnings
        .iter()
        .any(|warning| warning.contains("check=ext2")));
    assert!(warnings.iter().any(|warning| warning.contains("precheck")));
    assert!(warnings
        .iter()
        .any(|warning| warning.contains("keyfile-erase")));
    assert!(warnings.iter().any(|warning| warning.contains("mystery=1")));
}

#[test]
fn mode_keywords_follow_common_spellings() {
    let swap = parse_crypttab_mode(&["swap".into()]);
    assert_eq!(swap.kind, OpenKind::Plain);
    assert!(swap.random_key);

    let tmp = parse_crypttab_mode(&["tmp=ext4".into()]);
    assert_eq!(tmp.kind, OpenKind::Plain);
    assert!(tmp.random_key);

    let tcrypt = parse_crypttab_mode(&["tcrypt-veracrypt".into()]);
    assert_eq!(tcrypt.kind, OpenKind::Tcrypt);
    assert!(tcrypt.veracrypt);
}
