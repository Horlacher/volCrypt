//! Stable JSON contract for `--json list/status/inspect`.

use volcrypt::model::{
    BitlkHeader, BitlkKeyslot, Device, DeviceSource, FsInfo, HeaderProbe, InspectReport, KeySlot,
    LsblkInfo, LuksHeader, OpenState, Severity, StackKind, StackNode, TcryptHeader, VolumeFormat,
    Warning,
};

fn header() -> LuksHeader {
    LuksHeader {
        version: 2,
        uuid: "uuid-1".into(),
        label: Some("data".into()),
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("512 bits".into()),
        pbkdf: Some("argon2id".into()),
        keyslots: vec![KeySlot {
            id: 0,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: Some(4),
            memory_kib: Some(1048576),
            threads: Some(4),
        }],
        tokens: vec![],
        requirements: Vec::new(),
    }
}

fn device() -> Device {
    Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: None,
        open: OpenState::Closed,
        header: HeaderProbe::Valid(header()),
        format: volcrypt::model::VolumeFormat::Luks2,
        uid: Some("uuid-1".into()),
        backing: None,
        fs: Some(FsInfo {
            fstype: "crypto_LUKS".into(),
            uuid: Some("uuid-1".into()),
            label: None,
        }),
        mounts: vec![],
        lvm: Default::default(),
        warnings: vec![],
    }
}

#[test]
fn device_json_has_stable_keys_and_no_ansi() {
    let value = serde_json::to_value(device()).unwrap();
    let object = value.as_object().unwrap();
    for key in [
        "key", "name", "source", "open", "header", "uid", "fs", "lvm",
    ] {
        assert!(object.contains_key(key), "missing key {key}: {value}");
    }
    assert_eq!(value["open"], "closed");
    assert_eq!(value["source"]["kind"], "crypttab");
    assert_eq!(value["source"]["name"], "data");
    assert_eq!(value["header"]["state"], "valid");
    assert_eq!(value["header"]["header"]["version"], 2);
    assert_eq!(value["header"]["header"]["keyslots"][0]["id"], 0);
    let text = serde_json::to_string(&value).unwrap();
    assert!(!text.contains('\u{1b}'), "ANSI escape leaked into JSON");
}

#[test]
fn size_and_warnings_are_additive_and_luks_payload_is_unchanged() {
    let original = device();
    let without_new_fields = serde_json::to_value(&original).unwrap();
    assert!(!without_new_fields
        .as_object()
        .unwrap()
        .contains_key("warnings"));
    assert!(!without_new_fields
        .as_object()
        .unwrap()
        .contains_key("backing"));
    assert!(!without_new_fields
        .as_object()
        .unwrap()
        .contains_key("stack"));

    let mut with_new_fields = original.clone();
    with_new_fields.stack = vec![StackNode {
        name: "sda2".into(),
        kind: StackKind::Partition,
        size: Some("499.8G".into()),
    }];
    with_new_fields.backing = Some(LsblkInfo {
        size: Some("499.8G".into()),
        ..Default::default()
    });
    with_new_fields.warnings = vec![
        Warning {
            code: "keyslot-pbkdf2".into(),
            severity: Severity::Warn,
            message: "key slot 0 uses pbkdf2; prefer argon2id (re-derive it from the slot row)"
                .into(),
        },
        Warning {
            code: "luks1-header".into(),
            severity: Severity::Info,
            message: "LUKS1 header".into(),
        },
    ];
    let value = serde_json::to_value(with_new_fields).unwrap();
    assert_eq!(value["backing"]["size"], "499.8G");
    assert_eq!(value["stack"][0]["name"], "sda2");
    assert_eq!(value["stack"][0]["kind"], "partition");
    assert_eq!(value["warnings"][0]["code"], "keyslot-pbkdf2");
    assert_eq!(value["warnings"][0]["severity"], "warn");
    assert_eq!(
        value["warnings"][0]["message"],
        "key slot 0 uses pbkdf2; prefer argon2id (re-derive it from the slot row)"
    );
    assert_eq!(value["warnings"][1]["severity"], "info");
    assert_eq!(
        value["header"],
        serde_json::to_value(original.header).unwrap()
    );
    let text = serde_json::to_string(&value).unwrap();
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn subsystem_is_additive_and_omitted_when_unset() {
    let original = header();
    let value = serde_json::to_value(&original).unwrap();
    assert!(!value.as_object().unwrap().contains_key("subsystem"));

    let mut with_subsystem = original;
    with_subsystem.subsystem = Some("cryptsetup".into());
    let value = serde_json::to_value(with_subsystem).unwrap();
    assert_eq!(value["subsystem"], "cryptsetup");
}

#[test]
fn device_round_trips_through_json() {
    let original = device();
    let text = serde_json::to_string(&original).unwrap();
    let parsed: Device = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed, original);
}

#[test]
fn standalone_source_serializes_without_content() {
    let value = serde_json::to_value(DeviceSource::Standalone).unwrap();
    assert_eq!(value, serde_json::json!({"kind": "standalone"}));
}

#[test]
fn header_probe_variants_serialize_stably() {
    assert_eq!(
        serde_json::to_value(HeaderProbe::Invalid).unwrap(),
        serde_json::json!({"state": "invalid"})
    );
    assert_eq!(
        serde_json::to_value(HeaderProbe::Na).unwrap(),
        serde_json::json!({"state": "na"})
    );
    let valid = serde_json::to_value(HeaderProbe::Valid(header())).unwrap();
    assert_eq!(valid["state"], "valid");
}

#[test]
fn non_luks_header_states_are_additive() {
    assert_eq!(
        serde_json::to_value(HeaderProbe::Plain).unwrap(),
        serde_json::json!({"state": "plain"})
    );
    let bitlk = HeaderProbe::Bitlk(BitlkHeader {
        version: Some("2".into()),
        guid: Some("guid-1".into()),
        description: None,
        cipher: Some("AES-XTS-Plain64".into()),
        key_size: Some("256 bits".into()),
        created: None,
        keyslots: vec![BitlkKeyslot {
            id: "0".into(),
            protection: Some("passphrase".into()),
        }],
    });
    let value = serde_json::to_value(&bitlk).unwrap();
    assert_eq!(value["state"], "bitlk");
    assert_eq!(value["header"]["guid"], "guid-1");
    assert_eq!(value["header"]["keyslots"][0]["id"], "0");

    let tcrypt = HeaderProbe::Tcrypt(TcryptHeader {
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("256 bits".into()),
        veracrypt: true,
        hidden: false,
        system: false,
    });
    let value = serde_json::to_value(&tcrypt).unwrap();
    assert_eq!(value["state"], "tcrypt");
    assert_eq!(value["header"]["veracrypt"], true);
}

#[test]
fn format_field_is_additive_and_old_payloads_deserialize() {
    let mut row = device();
    row.format = VolumeFormat::Bitlk;
    let text = serde_json::to_string(&row).unwrap();
    assert!(text.contains("\"format\":\"bitlk\""));
    let parsed: Device = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed.format, VolumeFormat::Bitlk);

    let mut legacy = serde_json::to_value(device()).unwrap();
    legacy.as_object_mut().unwrap().remove("format");
    let parsed: Device = serde_json::from_value(legacy).unwrap();
    assert_eq!(parsed.format, VolumeFormat::Unknown);
}

#[test]
fn inspect_report_round_trips_and_has_fstab_field() {
    let report = InspectReport {
        device: device(),
        keyfile: Some(volcrypt::model::KeyfileInfo {
            path: "/run/secrets/luks/ophion-shared-key".into(),
            exists: true,
            mode: Some("400".into()),
            perms: Some("-r--------".into()),
            insecure: false,
            kind: volcrypt::model::KeyfileKind::Sops,
            secret_name: Some("luks/ophion-shared-key".into()),
        }),
        open_mode: None,
        fstab: vec![volcrypt::model::FstabRef {
            spec: "UUID=uuid-1".into(),
            target: "/data".into(),
            fstype: "ext4".into(),
            options: "defaults".into(),
        }],
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let text = serde_json::to_string(&report).unwrap();
    let parsed: InspectReport = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed, report);
    assert!(text.contains("fstab"));
    assert!(text.contains("\"kind\":\"sops\""));
    assert!(text.contains("\"secret_name\":\"luks/ophion-shared-key\""));

    // Legacy payload without kind/secret_name defaults to file.
    let legacy = r#"{
        "path": "/etc/keys/data.key",
        "exists": true,
        "mode": "600",
        "perms": "-rw-------",
        "insecure": false
    }"#;
    let parsed: volcrypt::model::KeyfileInfo = serde_json::from_str(legacy).unwrap();
    assert_eq!(parsed.kind, volcrypt::model::KeyfileKind::File);
    assert_eq!(parsed.secret_name, None);
}

#[test]
fn header_backup_check_round_trips_and_is_additive() {
    let check = volcrypt::model::HeaderBackupCheck {
        path: std::path::PathBuf::from("/var/backups/volcrypt/headers/data.bak"),
        exists: true,
        size: 123,
        age_secs: Some(42),
        backup_header: None,
        live_header: None,
        uuid_match: Some(true),
        version_match: Some(true),
        metadata_limited: false,
        differences: vec![volcrypt::model::MetadataDifference {
            section: "keyslot".into(),
            id: Some("1".into()),
            kind: "only_in_live".into(),
        }],
        verdict: volcrypt::model::HeaderBackupVerdict::Stale,
        permission_warning: None,
        error: None,
    };
    let text = serde_json::to_string(&check).unwrap();
    let parsed: volcrypt::model::HeaderBackupCheck = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed, check);

    // InspectReport without header_backup still parses (additive field).
    let report = InspectReport {
        device: device(),
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: Some(check),
        container_file: None,
    };
    let mut value = serde_json::to_value(&report).unwrap();
    assert!(value.get("header_backup").is_some());
    value.as_object_mut().unwrap().remove("header_backup");
    let parsed2: volcrypt::model::InspectReport = serde_json::from_value(value).unwrap();
    assert!(parsed2.header_backup.is_none());
}

#[test]
fn token_json_is_structured_and_omits_metadata() {
    let token = volcrypt::model::LuksToken {
        id: 0,
        kind: "systemd-fido2".into(),
        keyslots: vec![1],
        metadata: std::collections::BTreeMap::from([(
            "fido2-rp".into(),
            "io.systemd.cryptsetup".into(),
        )]),
    };
    let value = serde_json::to_value(&token).unwrap();
    assert_eq!(value["id"], 0);
    assert_eq!(value["kind"], "systemd-fido2");
    assert_eq!(value["keyslots"], serde_json::json!([1]));
    assert!(
        value.get("metadata").is_none(),
        "metadata must not be serialized: {value}"
    );
}

#[test]
fn display_name_is_additive_and_backward_compatible() {
    let mut dev = device();
    dev.display = Some("cachy".into());
    let value = serde_json::to_value(dev).unwrap();
    assert_eq!(value["display_name"], "cachy");

    let mut legacy = value;
    legacy.as_object_mut().unwrap().remove("display_name");
    let parsed: Device = serde_json::from_value(legacy).unwrap();
    assert!(parsed.display.is_none());
}
