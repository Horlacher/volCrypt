//! Conservative device findings shared by list, JSON and inspect.

use volcrypt::model::{
    compute_warnings, compute_warnings_with_keyfile, CrypttabEntry, Device, DeviceSource,
    HeaderProbe, KeySlot, LuksHeader, OpenState, Severity, Warning, WarningIndicator,
};

fn healthy_header(version: u8) -> LuksHeader {
    LuksHeader {
        version,
        uuid: "uuid".into(),
        label: None,
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some(if version == 1 { "256 bits" } else { "512 bits" }.into()),
        pbkdf: Some(if version == 1 { "pbkdf2" } else { "argon2id" }.into()),
        keyslots: vec![KeySlot {
            id: 0,
            kind: if version == 1 { "luks1" } else { "luks2" }.into(),
            enabled: true,
            pbkdf: (version == 2).then(|| "argon2id".into()),
            iterations: None,
            memory_kib: None,
            threads: None,
        }],
        tokens: Vec::new(),
        requirements: Vec::new(),
    }
}

fn device(header: HeaderProbe) -> Device {
    Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: Some(CrypttabEntry {
            name: "data".into(),
            device: "/dev/sda1".into(),
            keyfile: "-".into(),
            options: vec!["luks".into()],
        }),
        mapper: None,
        open: OpenState::Closed,
        header,
        format: volcrypt::model::VolumeFormat::Unknown,
        uid: Some("uuid".into()),
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

fn has_code(warnings: &[Warning], code: &str, severity: Severity) -> bool {
    warnings
        .iter()
        .any(|warning| warning.code == code && warning.severity == severity)
}

#[test]
fn invalid_header_on_crypttab_managed_present_device_is_error() {
    let warnings = compute_warnings(&device(HeaderProbe::Invalid));
    assert!(has_code(&warnings, "invalid-header", Severity::Error));
}

#[test]
fn invalid_header_on_standalone_or_offline_is_not_duplicated() {
    let mut standalone = device(HeaderProbe::Invalid);
    standalone.source = DeviceSource::Standalone;
    standalone.crypttab = None;
    assert!(!has_code(
        &compute_warnings(&standalone),
        "invalid-header",
        Severity::Error
    ));

    let mut offline = device(HeaderProbe::Na);
    offline.open = OpenState::Offline;
    assert!(compute_warnings(&offline).is_empty());
}

#[test]
fn offline_device_is_not_assessed_instead_of_ok() {
    let mut offline = device(HeaderProbe::Na);
    offline.open = OpenState::Offline;
    assert_eq!(offline.warning_indicator(), WarningIndicator::NotAssessed);
    assert_eq!(offline.warning_indicator().label(), "N/A");
}

#[test]
fn warning_indicator_reports_severity_when_assessed() {
    let healthy = device(HeaderProbe::Valid(healthy_header(2)));
    assert_eq!(
        healthy.warning_indicator(),
        WarningIndicator::Assessed(Severity::Ok)
    );

    let mut invalid = device(HeaderProbe::Invalid);
    invalid.warnings = compute_warnings(&invalid);
    assert_eq!(
        invalid.warning_indicator(),
        WarningIndicator::Assessed(Severity::Error)
    );
}

#[test]
fn offline_device_with_a_missing_keyfile_still_reports_error() {
    let mut offline = device(HeaderProbe::Na);
    offline.open = OpenState::Offline;
    offline.crypttab.as_mut().unwrap().keyfile = "/missing.key".into();
    offline.warnings = compute_warnings_with_keyfile(&offline, Some(true));
    assert_eq!(
        offline.warning_indicator(),
        WarningIndicator::Assessed(Severity::Error)
    );
}

#[test]
fn healthy_luks2_has_no_warnings() {
    let warnings = compute_warnings(&device(HeaderProbe::Valid(healthy_header(2))));
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn luks2_pbkdf2_is_warn() {
    let mut header = healthy_header(2);
    header.pbkdf = Some("pbkdf2 (time cost 4)".into());
    header.keyslots[0].pbkdf = Some("pbkdf2".into());
    let warnings = compute_warnings(&device(HeaderProbe::Valid(header)));
    assert!(has_code(&warnings, "keyslot-pbkdf2", Severity::Warn));
    assert!(
        warnings
            .iter()
            .any(|w| w.code == "keyslot-pbkdf2" && w.message.contains("slot 0")),
        "{warnings:?}"
    );
}

#[test]
fn legacy_or_non_xts_cipher_is_warn() {
    for cipher in ["aes-cbc-essiv:sha256", "twofish-xts-plain64", "aes-ecb"] {
        let mut header = healthy_header(2);
        header.cipher = Some(cipher.into());
        let warnings = compute_warnings(&device(HeaderProbe::Valid(header)));
        assert!(
            has_code(&warnings, "legacy-or-non-xts-cipher", Severity::Warn),
            "cipher {cipher}: {warnings:?}"
        );
    }
}

#[test]
fn every_pbkdf2_slot_is_reported_with_its_id() {
    let mut header = healthy_header(2);
    header.keyslots = vec![
        KeySlot {
            id: 0,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: Some(4),
            memory_kib: Some(1024),
            threads: Some(2),
        },
        KeySlot {
            id: 1,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("pbkdf2".into()),
            iterations: Some(100_000),
            memory_kib: None,
            threads: None,
        },
        KeySlot {
            id: 2,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("PBKDF2".into()),
            iterations: Some(200_000),
            memory_kib: None,
            threads: None,
        },
    ];
    let warnings = compute_warnings(&device(HeaderProbe::Valid(header)));
    let messages: Vec<&str> = warnings
        .iter()
        .filter(|w| w.code == "keyslot-pbkdf2")
        .map(|w| w.message.as_str())
        .collect();
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(messages[0].contains("slot 1"), "{messages:?}");
    assert!(messages[1].contains("slot 2"), "{messages:?}");
}

#[test]
fn luks1_notice_is_skipped_for_an_open_volume() {
    let mut open = device(HeaderProbe::Valid(healthy_header(1)));
    open.open = OpenState::Opened;
    let warnings = compute_warnings(&open);
    assert!(!has_code(&warnings, "luks1-header", Severity::Info));
}

#[test]
fn info_only_device_stays_ok_in_the_warn_column() {
    let mut dev = device(HeaderProbe::Valid(healthy_header(1)));
    dev.warnings = compute_warnings(&dev);
    assert_eq!(dev.warning_severity(), Severity::Info);
    assert_eq!(dev.warning_indicator().label(), "OK");
    assert_eq!(dev.warning_indicator().rank(), Severity::Ok.rank());
}

#[test]
fn unusually_small_key_size_is_warn_with_explicit_minimum() {
    let mut header = healthy_header(2);
    header.key_size = Some("128 bits".into());
    let warnings = compute_warnings(&device(HeaderProbe::Valid(header)));
    assert!(has_code(&warnings, "small-key-size", Severity::Warn));
}

#[test]
fn luks1_is_not_flagged_for_luks1_only_legacy_details() {
    let warnings = compute_warnings(&device(HeaderProbe::Valid(healthy_header(1))));
    assert!(has_code(&warnings, "luks1-header", Severity::Info));
    assert!(
        !warnings
            .iter()
            .any(|w| w.severity == Severity::Warn || w.severity == Severity::Error),
        "{warnings:?}"
    );
}

#[test]
fn missing_keyfile_is_error_when_checked() {
    let mut device = device(HeaderProbe::Valid(healthy_header(2)));
    device.crypttab.as_mut().unwrap().keyfile = "/etc/volume-keys/data.key".into();
    let warnings = compute_warnings_with_keyfile(&device, Some(true));
    assert!(has_code(&warnings, "missing-keyfile", Severity::Error));
    assert!(!has_code(
        &compute_warnings_with_keyfile(&device, Some(false)),
        "missing-keyfile",
        Severity::Error
    ));
}

#[test]
fn missing_sops_secret_mentions_sops_nix() {
    let mut device = device(HeaderProbe::Valid(healthy_header(2)));
    device.crypttab.as_mut().unwrap().keyfile = "/run/secrets/luks/ophion-shared-key".into();
    let keyfile = volcrypt::model::KeyfileInfo {
        path: "/run/secrets/luks/ophion-shared-key".into(),
        exists: false,
        mode: None,
        perms: None,
        insecure: false,
        kind: volcrypt::model::KeyfileKind::Sops,
        secret_name: Some("luks/ophion-shared-key".into()),
    };
    let warnings = volcrypt::model::compute_warnings_with_keyfile_source(&device, Some(&keyfile));
    let warning = warnings
        .iter()
        .find(|w| w.code == "missing-keyfile")
        .expect("missing-keyfile warning");
    assert_eq!(warning.severity, Severity::Error);
    assert!(warning.message.contains("sops secret not materialized"));
    assert!(warning.message.contains("luks/ophion-shared-key"));
    assert!(warning.message.contains("is sops-nix running?"));
}

#[test]
fn random_and_block_device_keyfiles_do_not_trigger_mode_or_missing_warnings() {
    let mut device = device(HeaderProbe::Valid(healthy_header(2)));
    device.crypttab.as_mut().unwrap().keyfile = "/dev/urandom".into();
    let random = volcrypt::model::KeyfileInfo {
        path: "/dev/urandom".into(),
        exists: true,
        mode: Some("666".into()),
        perms: Some("crw-rw-rw-".into()),
        insecure: false,
        kind: volcrypt::model::KeyfileKind::Random,
        secret_name: None,
    };
    let warnings = volcrypt::model::compute_warnings_with_keyfile_source(&device, Some(&random));
    assert!(!has_code(&warnings, "missing-keyfile", Severity::Error));
    assert!(!has_code(
        &warnings,
        "insecure-keyfile-mode",
        Severity::Warn
    ));

    let block = volcrypt::model::KeyfileInfo {
        path: "/dev/disk/by-id/usb-key".into(),
        exists: true,
        mode: Some("660".into()),
        perms: Some("brw-rw----".into()),
        insecure: false,
        kind: volcrypt::model::KeyfileKind::BlockDevice,
        secret_name: None,
    };
    let warnings = volcrypt::model::compute_warnings_with_keyfile_source(&device, Some(&block));
    assert!(!has_code(&warnings, "missing-keyfile", Severity::Error));
    assert!(!has_code(
        &warnings,
        "insecure-keyfile-mode",
        Severity::Warn
    ));
}

#[test]
fn token_bound_pbkdf2_slot_is_not_warned() {
    let mut header = healthy_header(2);
    header.keyslots.push(KeySlot {
        id: 1,
        kind: "luks2".into(),
        enabled: true,
        pbkdf: Some("pbkdf2".into()),
        iterations: Some(1000),
        memory_kib: None,
        threads: None,
    });
    header.tokens.push(volcrypt::model::LuksToken {
        id: 0,
        kind: "systemd-fido2".into(),
        keyslots: vec![1],
        metadata: std::collections::BTreeMap::new(),
    });
    let warnings = compute_warnings(&device(HeaderProbe::Valid(header)));
    assert!(
        !has_code(&warnings, "keyslot-pbkdf2", Severity::Warn),
        "token-bound pbkdf2 slot should not warn: {warnings:?}"
    );
}
