//! Stable JSON contract for `--json list/status/inspect`.

use volcrypt::model::{
    Device, DeviceSource, FsInfo, HeaderProbe, InspectReport, KeySlot, LuksHeader, OpenState,
};

fn header() -> LuksHeader {
    LuksHeader {
        version: 2,
        uuid: "uuid-1".into(),
        label: Some("data".into()),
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
    }
}

fn device() -> Device {
    Device {
        key: "data".into(),
        name: "data".into(),
        source: DeviceSource::Crypttab("data".into()),
        container: Some("/dev/sda1".into()),
        device_path: Some("/dev/sda1".into()),
        crypttab: None,
        mapper: None,
        open: OpenState::Closed,
        header: HeaderProbe::Valid(header()),
        uid: Some("uuid-1".into()),
        backing: None,
        fs: Some(FsInfo {
            fstype: "crypto_LUKS".into(),
            uuid: Some("uuid-1".into()),
            label: None,
        }),
        mounts: vec![],
        lvm: Default::default(),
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
fn inspect_report_round_trips_and_has_fstab_field() {
    let report = InspectReport {
        device: device(),
        keyfile: None,
        open_mode: None,
        fstab: vec![volcrypt::model::FstabRef {
            spec: "UUID=uuid-1".into(),
            target: "/data".into(),
            fstype: "ext4".into(),
            options: "defaults".into(),
        }],
    };
    let text = serde_json::to_string(&report).unwrap();
    let parsed: InspectReport = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed, report);
    assert!(text.contains("fstab"));
}
