use std::fs;
use std::path::{Path, PathBuf};

use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

use volcrypt::actions::{FormatOptions, LuksVersion};
use volcrypt::app::key_source::KeySourceCaps;
use volcrypt::app::{App, ConfirmAction, Form, FormPurpose, FormatState, HelpView, Screen};
use volcrypt::benchmark::Recommendation;
use volcrypt::crypttab::CrypttabDocument;
use volcrypt::gather::Context;
use volcrypt::model::{
    AvailableMount, BitlkHeader, CrypttabEntry, Device, DeviceSource, DfUsage, FsInfo, FstabRef,
    HeaderBackupCheck, HeaderBackupVerdict, HeaderProbe, InspectReport, KeySlot, KeyfileInfo,
    KeyfileKind, LsblkInfo, LuksHeader, LvInfo, LvmInfo, LvmReport, MountPoint, OpenMode,
    OpenState, Severity, StackKind, StackNode, ThinPoolInfo, VgInfo, VolumeFormat, Warning,
};
use volcrypt::picker::{Browse, Picker, PickerEntry};
use volcrypt::testkit::{FakeFs, MockRunner};

fn empty_context<'a>(runner: &'a MockRunner, fs: &'a FakeFs, dir: &Path) -> Context<'a> {
    let path = dir.join("crypttab");
    fs::write(
        &path,
        "backup /dev/sdb1 none luks\n\
         cryptroot UUID=0f8e-1111 /etc/keys/cryptroot.key luks,discard\n\
         data UUID=1111-2222 /etc/keys/data.key luks,discard\n\
         media UUID=5555-6666 none luks\n\
         offline UUID=dead-beef none luks\n\
         olddisk /dev/sdf1 /etc/keys/olddisk.key luks\n\
         vault /dev/sde1 /etc/keys/vault.key luks\n",
    )
    .unwrap();
    Context::new(runner, fs).with_crypttab(path)
}

fn base_device(key: &str) -> Device {
    Device {
        stack: Vec::new(),
        key: key.into(),
        name: key.into(),
        display: None,
        source: DeviceSource::Standalone,
        container: None,
        device_path: None,
        crypttab: None,
        mapper: None,
        open: OpenState::Closed,
        header: HeaderProbe::Na,
        format: VolumeFormat::Unknown,
        uid: None,
        backing: None,
        fs: None,
        mounts: Vec::new(),
        lvm: Default::default(),
        warnings: Vec::new(),
    }
}

fn ctab(name: &str, device: &str, keyfile: &str, options: &[&str]) -> CrypttabEntry {
    CrypttabEntry {
        name: name.into(),
        device: device.into(),
        keyfile: keyfile.into(),
        options: options.iter().map(|option| (*option).into()).collect(),
    }
}

fn luks2(uuid: &str, label: Option<&str>, pbkdf: &str, slots: &[(u32, u64, u32)]) -> HeaderProbe {
    HeaderProbe::Valid(LuksHeader {
        version: 2,
        uuid: uuid.into(),
        label: label.map(str::to_string),
        subsystem: None,
        cipher: Some("aes-xts-plain64".into()),
        key_size: Some("512 bits".into()),
        pbkdf: Some(pbkdf.into()),
        keyslots: slots
            .iter()
            .map(|&(id, memory_kib, threads)| KeySlot {
                id,
                kind: "luks2".into(),
                enabled: true,
                pbkdf: Some(pbkdf.into()),
                iterations: None,
                memory_kib: Some(memory_kib),
                threads: Some(threads),
            })
            .collect(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    })
}

fn luks1(uuid: &str) -> HeaderProbe {
    HeaderProbe::Valid(LuksHeader {
        version: 1,
        uuid: uuid.into(),
        label: None,
        subsystem: None,
        cipher: Some("aes-cbc-essiv:sha256".into()),
        key_size: Some("256 bits".into()),
        pbkdf: Some("pbkdf2".into()),
        keyslots: vec![KeySlot {
            id: 0,
            kind: "ENABLED".into(),
            enabled: true,
            pbkdf: None,
            iterations: Some(123456),
            memory_kib: None,
            threads: None,
        }],
        tokens: Vec::new(),
        requirements: Vec::new(),
    })
}

fn size(size: &str) -> Option<LsblkInfo> {
    Some(LsblkInfo {
        size: Some(size.into()),
        ..Default::default()
    })
}

fn picker_entry(name: &str, is_dir: bool) -> PickerEntry {
    PickerEntry {
        name: name.into(),
        is_dir,
    }
}

fn sample_devices() -> Vec<Device> {
    vec![
        Device {
            stack: Vec::new(),
            name: "backup".into(),
            display: None,
            source: DeviceSource::Crypttab("backup".into()),
            container: Some("/dev/sdb1".into()),
            device_path: Some("/dev/sdb1".into()),
            crypttab: Some(ctab("backup", "/dev/sdb1", "none", &["luks"])),
            header: luks2("aaaa-bbbb-cccc-dddd", None, "argon2id", &[(0, 1048576, 4)]),
            format: VolumeFormat::Luks2,
            uid: Some("aaaa-bbbb-cccc-dddd".into()),
            backing: size("2.0T"),
            ..base_device("backup")
        },
        Device {
            stack: Vec::new(),
            name: "cryptroot".into(),
            display: None,
            source: DeviceSource::Crypttab("cryptroot".into()),
            container: Some("/dev/disk/by-uuid/0f8e-1111".into()),
            device_path: Some("/dev/nvme0n1p2".into()),
            crypttab: Some(ctab(
                "cryptroot",
                "UUID=0f8e-1111",
                "/etc/keys/cryptroot.key",
                &["luks", "discard"],
            )),
            mapper: Some("cryptroot".into()),
            open: OpenState::Opened,
            header: luks2(
                "0f8e-1111-2222-3333",
                Some("root"),
                "argon2id",
                &[(0, 1048576, 4)],
            ),
            format: VolumeFormat::Luks2,
            uid: Some("0f8e-1111-2222-3333".into()),
            backing: size("64.0G"),
            fs: Some(FsInfo {
                fstype: "ext4".into(),
                label: Some("root".into()),
                uuid: Some("root-fs-uuid".into()),
            }),
            mounts: vec![MountPoint {
                target: "/".into(),
                source: "/dev/mapper/cryptroot".into(),
                fstype: Some("ext4".into()),
                options: Some("rw,relatime".into()),
                label: Some("root".into()),
                uuid: None,
                df: Some(DfUsage {
                    size: "64G".into(),
                    used: "21G".into(),
                    avail: "40G".into(),
                    percent: "35%".into(),
                    estimated: false,
                }),
                capacity_key: None,
                fsroot: None,
                stack: Vec::new(),
                stack_nodes: Vec::new(),
            }],
            lvm: LvmInfo::LvmOnLuks {
                lv_path: "/dev/vg0/root".into(),
                vg: Some("vg0".into()),
                lv: Some("root".into()),
            },
            ..base_device("cryptroot")
        },
        Device {
            stack: Vec::new(),
            name: "data".into(),
            display: None,
            source: DeviceSource::Crypttab("data".into()),
            container: Some("/dev/disk/by-uuid/1111-2222".into()),
            device_path: Some("/dev/sda1".into()),
            crypttab: Some(ctab(
                "data",
                "UUID=1111-2222",
                "/etc/keys/data.key",
                &["luks", "discard"],
            )),
            mapper: Some("data".into()),
            open: OpenState::Opened,
            header: luks2(
                "1111-2222-3333-4444",
                Some("data"),
                "argon2id",
                &[(0, 1048576, 4), (1, 524288, 4)],
            ),
            format: VolumeFormat::Luks2,
            uid: Some("1111-2222-3333-4444".into()),
            backing: size("500.0G"),
            fs: Some(FsInfo {
                fstype: "ext4".into(),
                label: Some("data".into()),
                uuid: Some("data-fs-uuid".into()),
            }),
            mounts: vec![MountPoint {
                target: "/mnt/data".into(),
                source: "/dev/mapper/data".into(),
                fstype: Some("ext4".into()),
                options: Some("rw,relatime".into()),
                label: Some("data".into()),
                uuid: None,
                df: Some(DfUsage {
                    size: "500G".into(),
                    used: "120G".into(),
                    avail: "355G".into(),
                    percent: "26%".into(),
                    estimated: false,
                }),
                capacity_key: None,
                fsroot: None,
                stack: vec!["sda".into(), "sda1".into(), "data".into()],
                stack_nodes: vec![
                    stack_node("sda", StackKind::Disk, "2.0T"),
                    stack_node("sda1", StackKind::Partition, "500G"),
                    stack_node("data", StackKind::Crypt, "500G"),
                ],
            }],
            ..base_device("data")
        },
        Device {
            stack: Vec::new(),
            name: "media".into(),
            display: None,
            source: DeviceSource::Crypttab("media".into()),
            container: Some("/dev/sdc1".into()),
            device_path: Some("/dev/sdc1".into()),
            crypttab: Some(ctab("media", "UUID=5555-6666", "none", &["luks"])),
            mapper: Some("media".into()),
            open: OpenState::Opened,
            header: luks1("5555-6666-7777-8888"),
            format: VolumeFormat::Luks1,
            uid: Some("5555-6666-7777-8888".into()),
            backing: size("1.0T"),
            // INFO-only: the Warn column still shows OK, while inspect exposes
            // the badge (docs/screenshots.md covers the INFO tier).
            warnings: vec![Warning {
                code: "luks1-header".into(),
                severity: Severity::Info,
                message: "LUKS1 header; LUKS2 adds labels, tokens and keyslot PBKDF \
                          re-derivation (X converts)"
                    .into(),
            }],
            ..base_device("media")
        },
        Device {
            stack: Vec::new(),
            name: "offline".into(),
            display: None,
            source: DeviceSource::Crypttab("offline".into()),
            crypttab: Some(ctab("offline", "UUID=dead-beef", "none", &["luks"])),
            open: OpenState::Offline,
            uid: Some("dead-beef".into()),
            ..base_device("offline")
        },
        Device {
            stack: Vec::new(),
            name: "olddisk".into(),
            display: None,
            source: DeviceSource::Crypttab("olddisk".into()),
            container: Some("/dev/sdf1".into()),
            device_path: Some("/dev/sdf1".into()),
            crypttab: Some(ctab(
                "olddisk",
                "/dev/sdf1",
                "/etc/keys/olddisk.key",
                &["luks"],
            )),
            header: HeaderProbe::Invalid,
            backing: size("40.0G"),
            warnings: vec![Warning {
                code: "invalid-header".into(),
                severity: Severity::Error,
                message: "no supported encryption header found".into(),
            }],
            ..base_device("olddisk")
        },
        Device {
            name: "portable".into(),
            display: None,
            container: Some("/home/me/portable.img".into()),
            device_path: Some("/home/me/portable.img".into()),
            header: luks2(
                "9999-8888-7777-6666",
                Some("portable"),
                "argon2id",
                &[(0, 1048576, 4)],
            ),
            format: VolumeFormat::Luks2,
            uid: Some("9999-8888-7777-6666".into()),
            backing: size("128.0G"),
            stack: vec![stack_node("portable.img", StackKind::File, "128G")],
            ..base_device("portable")
        },
        Device {
            stack: Vec::new(),
            name: "scratch".into(),
            display: None,
            source: DeviceSource::Session,
            device_path: Some("/dev/loop0".into()),
            mapper: Some("scratch".into()),
            open: OpenState::Opened,
            header: HeaderProbe::Plain,
            format: VolumeFormat::Plain,
            backing: size("8.0G"),
            ..base_device("scratch")
        },
        Device {
            stack: Vec::new(),
            name: "vault".into(),
            display: None,
            source: DeviceSource::Crypttab("vault".into()),
            container: Some("/dev/sde1".into()),
            device_path: Some("/dev/sde1".into()),
            crypttab: Some(ctab("vault", "/dev/sde1", "/etc/keys/vault.key", &["luks"])),
            mapper: Some("vault".into()),
            open: OpenState::Opened,
            header: luks2("3333-4444-5555-6666", Some("vault"), "pbkdf2", &[(0, 0, 1)]),
            format: VolumeFormat::Luks2,
            uid: Some("3333-4444-5555-6666".into()),
            backing: size("250.0G"),
            fs: Some(FsInfo {
                fstype: "ext4".into(),
                label: Some("vault".into()),
                uuid: Some("vault-fs-uuid".into()),
            }),
            warnings: vec![Warning {
                code: "luks2-pbkdf2".into(),
                severity: Severity::Warn,
                message: "LUKS2 uses pbkdf2; prefer argon2id".into(),
            }],
            ..base_device("vault")
        },
        Device {
            stack: Vec::new(),
            name: "win".into(),
            display: None,
            container: Some("/dev/nvme1n1p2".into()),
            device_path: Some("/dev/nvme1n1p2".into()),
            header: HeaderProbe::Bitlk(BitlkHeader {
                version: Some("2".into()),
                guid: Some("b7d1e2a4-...".into()),
                description: Some("Windows".into()),
                cipher: Some("aes-xts".into()),
                key_size: Some("128 bits".into()),
                ..Default::default()
            }),
            format: VolumeFormat::Bitlk,
            backing: size("476.9G"),
            ..base_device("win")
        },
    ]
}

fn device_by_key<'a>(devices: &'a [Device], key: &str) -> &'a Device {
    devices
        .iter()
        .find(|device| device.key == key)
        .expect("sample device")
}

fn df_usage(size: &str, used: &str, avail: &str, percent: &str) -> DfUsage {
    DfUsage {
        size: size.into(),
        used: used.into(),
        avail: avail.into(),
        percent: percent.into(),
        estimated: false,
    }
}

fn stack_node(name: &str, kind: StackKind, size: &str) -> StackNode {
    StackNode {
        name: name.into(),
        kind,
        size: Some(size.into()),
    }
}

/// LUKS2 capabilities for form fixtures: hardware sources stay listed but
/// disabled, since the fixture environment has no systemd-cryptenroll or
/// tokens.
fn luks2_caps() -> KeySourceCaps {
    KeySourceCaps {
        luks2: true,
        ..KeySourceCaps::passphrase_only()
    }
}

#[allow(clippy::too_many_arguments)]
fn mounted(
    target: &str,
    source: &str,
    fstype: &str,
    label: &str,
    uuid: &str,
    df: DfUsage,
    capacity_key: &str,
    fsroot: Option<&str>,
    stack_nodes: &[StackNode],
) -> MountPoint {
    MountPoint {
        target: target.into(),
        source: source.into(),
        fstype: Some(fstype.into()),
        options: fsroot.map(|fsroot| format!("rw,relatime,subvol={fsroot}")),
        label: Some(label.into()),
        uuid: Some(uuid.into()),
        df: Some(df),
        capacity_key: Some(capacity_key.into()),
        fsroot: fsroot.map(str::to_string),
        stack: Vec::new(),
        stack_nodes: stack_nodes.to_vec(),
    }
}

/// One opened LUKS2 volume whose mount set spans a disk with three partitions:
/// a shared btrfs (three subvolume mounts), a thin-provisioned LVM branch and an
/// ext4 root. The keyfile comes from SOPS, one key slot is PBKDF2 and the btrfs
/// filesystem is nearly full, so Findings has two entries.
fn full_inspect_report() -> InspectReport {
    let disk = stack_node("nvme0n1", StackKind::Disk, "1.8T");
    let media_stack = [
        disk.clone(),
        stack_node("nvme0n1p1", StackKind::Partition, "512G"),
        stack_node("data", StackKind::Crypt, "512G"),
    ];
    let vm_stack = [
        disk.clone(),
        stack_node("nvme0n1p2", StackKind::Partition, "1T"),
        stack_node("vg0-vm", StackKind::Lvm, "800G"),
    ];
    let srv_stack = [
        disk.clone(),
        stack_node("nvme0n1p2", StackKind::Partition, "1T"),
        stack_node("vg0-srv", StackKind::Lvm, "200G"),
    ];
    let root_stack = [disk, stack_node("nvme0n1p3", StackKind::Partition, "400G")];

    let media_df = df_usage("512G", "476G", "36G", "93%");
    let mounts = vec![
        mounted(
            "/mnt/media",
            "/dev/mapper/data",
            "btrfs",
            "media",
            "btrfs-media-uuid",
            media_df.clone(),
            "fs:8:1",
            Some("/@media"),
            &media_stack,
        ),
        mounted(
            "/mnt/media/backups",
            "/dev/mapper/data",
            "btrfs",
            "media",
            "btrfs-media-uuid",
            media_df.clone(),
            "fs:8:1",
            Some("/@backups"),
            &media_stack,
        ),
        mounted(
            "/mnt/media/snapshots",
            "/dev/mapper/data",
            "btrfs",
            "media",
            "btrfs-media-uuid",
            media_df,
            "fs:8:1",
            Some("/@snapshots"),
            &media_stack,
        ),
        mounted(
            "/var/lib/libvirt",
            "/dev/mapper/vg0-vm",
            "ext4",
            "vm",
            "vm-lv-uuid",
            df_usage("800G", "410G", "390G", "51%"),
            "fs:8:2",
            None,
            &vm_stack,
        ),
        mounted(
            "/srv",
            "/dev/mapper/vg0-srv",
            "ext4",
            "srv",
            "srv-lv-uuid",
            df_usage("200G", "120G", "80G", "60%"),
            "fs:8:3",
            None,
            &srv_stack,
        ),
        mounted(
            "/",
            "/dev/nvme0n1p3",
            "ext4",
            "root",
            "root-fs-uuid",
            df_usage("400G", "180G", "220G", "45%"),
            "fs:8:4",
            None,
            &root_stack,
        ),
    ];

    let mut header = luks2(
        "0f8e-1111-2222-3333",
        Some("data"),
        "argon2id",
        &[(0, 1048576, 4), (2, 524288, 2)],
    );
    if let HeaderProbe::Valid(header) = &mut header {
        header.keyslots.push(KeySlot {
            id: 1,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("pbkdf2".into()),
            iterations: Some(600123),
            memory_kib: None,
            threads: None,
        });
        // Not bound to a token, so it also produces a keyslot-pbkdf2 finding.
        header.keyslots.push(KeySlot {
            id: 3,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("pbkdf2".into()),
            iterations: Some(450000),
            memory_kib: None,
            threads: None,
        });
        header.keyslots.sort_by_key(|slot| slot.id);
        header.tokens = vec![
            volcrypt::model::LuksToken {
                id: 0,
                kind: "systemd-tpm2".into(),
                keyslots: vec![2],
                metadata: std::collections::BTreeMap::new(),
            },
            volcrypt::model::LuksToken {
                id: 1,
                kind: "systemd-fido2".into(),
                keyslots: vec![1],
                metadata: std::collections::BTreeMap::new(),
            },
        ];
    }

    let mut device = Device {
        stack: Vec::new(),
        key: "data".into(),
        name: "data".into(),
        display: None,
        source: DeviceSource::Crypttab("data".into()),
        container: Some("/dev/nvme0n1p1".into()),
        device_path: Some("/dev/nvme0n1p1".into()),
        crypttab: Some(ctab(
            "data",
            "UUID=0f8e-1111",
            "/run/secrets/luks/data",
            &[
                "luks",
                "discard",
                "tpm2-device=/dev/tpmrm0",
                "tpm2-pcrs=7+14",
                "fido2-device=/dev/hidraw3",
                "fido2-pin=no",
                "fido2-up=yes",
            ],
        )),
        mapper: Some("data".into()),
        open: OpenState::Opened,
        header,
        format: VolumeFormat::Luks2,
        uid: Some("0f8e-1111-2222-3333".into()),
        backing: Some(LsblkInfo {
            model: Some("Samsung SSD 990 PRO 2TB".into()),
            size: Some("1.8T".into()),
            logical_sector: Some(512),
            physical_sector: Some(4096),
            read_only: false,
            partname: Some("crypt-data".into()),
            partlabel: None,
            pkname: Some("nvme0n1".into()),
            serial: Some("S6Z2NJ0T512345".into()),
            wwn: Some("0x0025385a1b2c3d4e".into()),
        }),
        fs: Some(FsInfo {
            fstype: "btrfs".into(),
            label: Some("media".into()),
            uuid: Some("btrfs-media-uuid".into()),
        }),
        mounts,
        lvm: volcrypt::model::LvmInfo::None,
        warnings: Vec::new(),
    };
    device.warnings = volcrypt::model::compute_warnings(&device);

    InspectReport {
        device,
        keyfile: Some(KeyfileInfo {
            path: "/run/secrets/luks/data".into(),
            exists: true,
            mode: Some("0400".into()),
            perms: Some("-r--------".into()),
            insecure: false,
            kind: KeyfileKind::Sops,
            secret_name: Some("luks/data".into()),
        }),
        open_mode: Some(OpenMode {
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some("512 bits".into()),
            device: Some("/dev/mapper/data".into()),
            loop_backing: None,
            r#type: Some("LUKS2".into()),
            read_only: false,
        }),
        fstab: vec![
            FstabRef {
                spec: "UUID=btrfs-media-uuid".into(),
                target: "/mnt/media".into(),
                fstype: "btrfs".into(),
                options: "subvol=@media,compress=zstd".into(),
            },
            FstabRef {
                spec: "UUID=vm-lv-uuid".into(),
                target: "/var/lib/libvirt".into(),
                fstype: "ext4".into(),
                options: "defaults".into(),
            },
            FstabRef {
                spec: "UUID=srv-lv-uuid".into(),
                target: "/srv".into(),
                fstype: "ext4".into(),
                options: "defaults".into(),
            },
            FstabRef {
                spec: "UUID=root-fs-uuid".into(),
                target: "/".into(),
                fstype: "ext4".into(),
                options: "defaults".into(),
            },
            FstabRef {
                spec: "UUID=backup-uuid".into(),
                target: "/mnt/backup".into(),
                fstype: "xfs".into(),
                options: "defaults,noauto".into(),
            },
        ],
        lvm: Some(LvmReport {
            vgs: vec![VgInfo {
                name: "vg0".into(),
                size: "999.5G".into(),
                free: "120.5G".into(),
                lv_count: 3,
            }],
            lvs: vec![
                LvInfo {
                    path: "/dev/vg0/vm".into(),
                    vg: "vg0".into(),
                    name: "vm".into(),
                    size: "800G".into(),
                    pool: Some("pool0".into()),
                    attr: "Vwi-aotz--".into(),
                },
                LvInfo {
                    path: "/dev/vg0/srv".into(),
                    vg: "vg0".into(),
                    name: "srv".into(),
                    size: "200G".into(),
                    pool: Some("pool0".into()),
                    attr: "Vwi-aotz--".into(),
                },
                LvInfo {
                    path: "/dev/vg0/pool0".into(),
                    vg: "vg0".into(),
                    name: "pool0".into(),
                    size: "1.0T".into(),
                    pool: None,
                    attr: "twi-aotz--".into(),
                },
            ],
            pools: vec![ThinPoolInfo {
                vg: "vg0".into(),
                name: "pool0".into(),
                size: "1.0T".into(),
                data_percent: Some(67),
                metadata_percent: Some(12),
            }],
        }),
        available: vec![AvailableMount {
            source: "/dev/mapper/vg0-data".into(),
            fstype: Some("xfs".into()),
            uuid: Some("backup-uuid".into()),
            label: Some("backup".into()),
            size: Some("100G".into()),
        }],
        header_backup: Some(HeaderBackupCheck {
            path: "/var/backups/volcrypt/headers/data.img".into(),
            exists: true,
            size: 16_777_216,
            age_secs: Some(3 * 86_400 + 7_200),
            backup_header: None,
            live_header: None,
            uuid_match: Some(true),
            version_match: Some(true),
            metadata_limited: false,
            differences: Vec::new(),
            verdict: HeaderBackupVerdict::Match,
            permission_warning: None,
            error: None,
        }),
        container_file: None,
    }
}

fn render_screen(app: &App, width: u16, height: u16) -> ratatui::buffer::Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, app))
        .unwrap();
    terminal.backend().buffer().clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

fn color_to_rgb(color: Color, fg: bool) -> Rgb {
    match color {
        Color::Reset => {
            if fg {
                Rgb(0xd4, 0xd4, 0xd4)
            } else {
                Rgb(0x1e, 0x1e, 0x1e)
            }
        }
        Color::Black => Rgb(0x1e, 0x1e, 0x1e),
        Color::Red => Rgb(0xf4, 0x47, 0x47),
        Color::Green => Rgb(0x6a, 0x99, 0x55),
        Color::Yellow => Rgb(0xd7, 0xba, 0x7d),
        Color::Blue => Rgb(0x56, 0x9c, 0xd6),
        Color::Magenta => Rgb(0xc5, 0x86, 0xc0),
        Color::Cyan => Rgb(0x4e, 0xc9, 0xb0),
        Color::Gray => Rgb(0xcc, 0xcc, 0xcc),
        Color::DarkGray => Rgb(0x80, 0x80, 0x80),
        Color::LightRed => Rgb(0xf4, 0x87, 0x71),
        Color::LightGreen => Rgb(0xb5, 0xce, 0xa8),
        Color::LightYellow => Rgb(0xdc, 0xdc, 0xaa),
        Color::LightBlue => Rgb(0x9c, 0xdc, 0xfe),
        Color::LightMagenta => Rgb(0xd7, 0xa0, 0xd7),
        Color::LightCyan => Rgb(0x9c, 0xdc, 0xfe),
        Color::White => Rgb(0xff, 0xff, 0xff),
        Color::Rgb(r, g, b) => Rgb(r, g, b),
        _ => {
            if fg {
                Rgb(0xd4, 0xd4, 0xd4)
            } else {
                Rgb(0x1e, 0x1e, 0x1e)
            }
        }
    }
}

fn cell_colors(cell: &ratatui::buffer::Cell) -> (Rgb, Rgb) {
    let mut fg = color_to_rgb(cell.fg, true);
    let mut bg = color_to_rgb(cell.bg, false);
    // Modifiers apply to the foreground before a reverse video swap, like a
    // terminal computes them.
    if cell.modifier.contains(Modifier::DIM) {
        fg = Rgb(fg.0 / 2 + 40, fg.1 / 2 + 40, fg.2 / 2 + 40);
    }
    if cell.modifier.contains(Modifier::BOLD) {
        fg = Rgb(
            fg.0.saturating_add(30),
            fg.1.saturating_add(30),
            fg.2.saturating_add(30),
        );
    }
    if cell.modifier.contains(Modifier::REVERSED) {
        std::mem::swap(&mut fg, &mut bg);
    }
    (fg, bg)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// One terminal cell in SVG user units. Text runs are forced onto this grid
// with textLength, and box-drawing characters are drawn as rectangles, so the
// table borders line up regardless of the viewer's font.
const CELL_W: f64 = 9.0;
const CELL_H: f64 = 18.0;
const FONT_SIZE: f64 = 14.0;
const BASELINE: f64 = 14.0;

fn single_char(symbol: &str) -> Option<char> {
    let mut chars = symbol.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    }
}

/// Line segments of a box-drawing character, in cell-relative directions.
#[derive(Clone, Copy, Default)]
struct LineDirs {
    left: bool,
    right: bool,
    up: bool,
    down: bool,
    heavy: bool,
}

fn box_dirs(c: char) -> Option<LineDirs> {
    let light = |left, right, up, down| {
        Some(LineDirs {
            left,
            right,
            up,
            down,
            heavy: false,
        })
    };
    let heavy = |left, right, up, down| {
        Some(LineDirs {
            left,
            right,
            up,
            down,
            heavy: true,
        })
    };
    match c {
        // light
        '─' | '┄' | '┈' | '╌' | '╍' => light(true, true, false, false),
        '│' | '┆' | '┊' | '╎' | '╏' => light(false, false, true, true),
        '┌' => light(false, true, false, true),
        '┐' => light(true, false, false, true),
        '└' => light(false, true, true, false),
        '┘' => light(true, false, true, false),
        '├' => light(false, true, true, true),
        '┤' => light(true, false, true, true),
        '┬' => light(true, true, false, true),
        '┴' => light(true, true, true, false),
        '┼' => light(true, true, true, true),
        // rounded
        '╭' => light(false, true, false, true),
        '╮' => light(true, false, false, true),
        '╰' => light(false, true, true, false),
        '╯' => light(true, false, true, false),
        // heavy
        '━' => heavy(true, true, false, false),
        '┃' => heavy(false, false, true, true),
        '┏' => heavy(false, true, false, true),
        '┓' => heavy(true, false, false, true),
        '┗' => heavy(false, true, true, false),
        '┛' => heavy(true, false, true, false),
        '┣' => heavy(false, true, true, true),
        '┫' => heavy(true, false, true, true),
        '┳' => heavy(true, true, false, true),
        '┻' => heavy(true, true, true, false),
        '╋' => heavy(true, true, true, true),
        // double (drawn as single lines so they stay straight)
        '═' => light(true, true, false, false),
        '║' => light(false, false, true, true),
        '╔' => light(false, true, false, true),
        '╗' => light(true, false, false, true),
        '╚' => light(false, true, true, false),
        '╝' => light(true, false, true, false),
        '╠' => light(false, true, true, true),
        '╣' => light(true, false, true, true),
        '╦' => light(true, true, false, true),
        '╩' => light(true, true, true, false),
        '╬' => light(true, true, true, true),
        // half lines
        '╴' => light(true, false, false, false),
        '╵' => light(false, false, true, false),
        '╶' => light(false, true, false, false),
        '╷' => light(false, false, false, true),
        '╸' => heavy(true, false, false, false),
        '╹' => heavy(false, false, true, false),
        '╺' => heavy(false, true, false, false),
        '╻' => heavy(false, false, false, true),
        _ => None,
    }
}

/// Block-element coverage: (x, y, width, height, opacity) in cell fractions.
fn block_shape(c: char) -> Option<(f64, f64, f64, f64, f64)> {
    match c {
        '█' => Some((0.0, 0.0, 1.0, 1.0, 1.0)),
        '▀' => Some((0.0, 0.0, 1.0, 0.5, 1.0)),
        '▄' => Some((0.0, 0.5, 1.0, 0.5, 1.0)),
        '▌' => Some((0.0, 0.0, 0.5, 1.0, 1.0)),
        '▐' => Some((0.5, 0.0, 0.5, 1.0, 1.0)),
        '░' => Some((0.0, 0.0, 1.0, 1.0, 0.25)),
        '▒' => Some((0.0, 0.0, 1.0, 1.0, 0.45)),
        '▓' => Some((0.0, 0.0, 1.0, 1.0, 0.7)),
        _ => None,
    }
}

fn push_rect(out: &mut String, x: f64, y: f64, w: f64, h: f64, color: Rgb, opacity: f64) {
    let alpha = if opacity < 1.0 {
        format!(" fill-opacity='{opacity:.2}'")
    } else {
        String::new()
    };
    out.push_str(&format!(
        "<rect x='{x:.2}' y='{y:.2}' width='{w:.2}' height='{h:.2}' fill='rgb({},{},{})'{alpha}/>\n",
        color.0, color.1, color.2
    ));
}

/// Draw box/block characters as geometry. Returns false for ordinary glyphs.
fn draw_shape(out: &mut String, x: u16, y: u16, c: char, color: Rgb) -> bool {
    let x0 = f64::from(x) * CELL_W;
    let y0 = f64::from(y) * CELL_H;
    if let Some((fx, fy, fw, fh, opacity)) = block_shape(c) {
        push_rect(
            out,
            x0 + fx * CELL_W,
            y0 + fy * CELL_H,
            fw * CELL_W,
            fh * CELL_H,
            color,
            opacity,
        );
        return true;
    }
    let Some(dirs) = box_dirs(c) else {
        return false;
    };
    let cx = x0 + CELL_W / 2.0;
    let cy = y0 + CELL_H / 2.0;
    let thickness = if dirs.heavy { 2.6 } else { 1.5 };
    let half = thickness / 2.0;
    if dirs.left {
        push_rect(out, x0, cy - half, cx + half - x0, thickness, color, 1.0);
    }
    if dirs.right {
        push_rect(
            out,
            cx - half,
            cy - half,
            x0 + CELL_W - (cx - half),
            thickness,
            color,
            1.0,
        );
    }
    if dirs.up {
        push_rect(out, cx - half, y0, thickness, cy + half - y0, color, 1.0);
    }
    if dirs.down {
        push_rect(
            out,
            cx - half,
            cy - half,
            thickness,
            y0 + CELL_H - (cy - half),
            color,
            1.0,
        );
    }
    true
}

fn close_text_group(out: &mut String, open: &mut Option<(Rgb, bool, bool)>) {
    if open.take().is_some() {
        out.push_str("</g>\n");
    }
}

fn buffer_to_svg(buf: &ratatui::buffer::Buffer) -> String {
    let area = buf.area;
    let width = f64::from(area.width) * CELL_W;
    let height = f64::from(area.height) * CELL_H;
    let mut out = String::new();
    out.push_str(&format!(
        "<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' viewBox='0 0 {width} {height}'>\n"
    ));
    out.push_str("<rect width='100%' height='100%' fill='rgb(30,30,30)'/>\n");
    out.push_str(&format!(
        "<g font-family='DejaVu Sans Mono, monospace' font-size='{FONT_SIZE}' xml:space='preserve'>\n"
    ));

    // Background rectangles per cell (only non-default).
    for y in 0..area.height {
        for x in 0..area.width {
            let cell = &buf[(x, y)];
            let (_fg, bg) = cell_colors(cell);
            if bg.0 != 30 || bg.1 != 30 || bg.2 != 30 {
                out.push_str(&format!(
                    "<rect x='{:.2}' y='{:.2}' width='{CELL_W}' height='{CELL_H}' fill='rgb({},{},{})'/>\n",
                    f64::from(x) * CELL_W,
                    f64::from(y) * CELL_H,
                    bg.0,
                    bg.1,
                    bg.2
                ));
            }
        }
    }

    // Foreground: box/block characters as geometry, everything else as one
    // text element per cell. Per-cell positioning keeps columns aligned even
    // in renderers that ignore `textLength` and per-glyph `x` lists.
    for y in 0..area.height {
        let mut x = 0u16;
        let mut open: Option<(Rgb, bool, bool)> = None;
        while x < area.width {
            let cell = &buf[(x, y)];
            let (fg, _bg) = cell_colors(cell);
            let style = cell.modifier;
            let symbol = cell.symbol();

            if let Some(c) = single_char(symbol) {
                if draw_shape(&mut out, x, y, c, fg) {
                    close_text_group(&mut out, &mut open);
                    x += 1;
                    continue;
                }
            }
            if symbol == " " {
                x += 1;
                continue;
            }

            let wanted = (
                fg,
                style.contains(Modifier::BOLD),
                style.contains(Modifier::DIM),
            );
            if open != Some(wanted) {
                close_text_group(&mut out, &mut open);
                let (color, bold, dim) = wanted;
                let weight = if bold { " font-weight='bold'" } else { "" };
                let opacity = if dim { " opacity='0.75'" } else { "" };
                out.push_str(&format!(
                    "<g fill='rgb({},{},{})'{weight}{opacity}>\n",
                    color.0, color.1, color.2
                ));
                open = Some(wanted);
            }
            out.push_str(&format!(
                "<text x='{:.2}' y='{:.2}'>{}</text>\n",
                f64::from(x) * CELL_W,
                f64::from(y) * CELL_H + BASELINE,
                xml_escape(symbol)
            ));
            x += 1;
        }
        close_text_group(&mut out, &mut open);
    }

    out.push_str("</g>\n</svg>\n");
    out
}

fn write_svg(path: &Path, buf: &ratatui::buffer::Buffer) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, buffer_to_svg(buf))
}

const WIDTH: u16 = 100;
const HEIGHT: u16 = 35;
/// Tall enough for the fully expanded inspect accordion.
const FULL_INSPECT_HEIGHT: u16 = 98;

fn shot(out_dir: &Path, app: &App, name: &str) {
    shot_sized(out_dir, app, name, WIDTH, HEIGHT);
}

fn shot_sized(out_dir: &Path, app: &App, name: &str, width: u16, height: u16) {
    let buf = render_screen(app, width, height);
    let path = out_dir.join(format!("{name}.svg"));
    write_svg(&path, &buf).unwrap();
    println!("wrote {}", path.display());
}

fn main() {
    let out_dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "docs/media".into()),
    );
    fs::create_dir_all(&out_dir).expect("create output dir");

    let dir = std::env::temp_dir().join(format!("volcrypt-screenshots-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let runner = MockRunner::new();
    let fs_fake = FakeFs::new()
        .with_block("/dev/sda1")
        .with_block("/dev/sdb1")
        .with_block("/dev/sdc1")
        .with_block("/dev/sdd1")
        .with_block("/dev/sde1")
        .with_block("/dev/sdf1")
        .with_block("/dev/loop0")
        .with_block("/dev/nvme0n1p2")
        .with_block("/dev/nvme1n1p2")
        .with_exists("/etc/keys/cryptroot.key")
        .with_exists("/etc/keys/data.key")
        .with_exists("/etc/keys/vault.key");
    let ctx = empty_context(&runner, &fs_fake, &dir);
    let mut app = App::new(&ctx);
    // Reference images always show the coloured TUI; an ambient NO_COLOR in
    // the build environment must not change what is generated.
    app.settings.color = true;
    // Show the default crypttab path, not the fixture's temp path, so the
    // crypttab/settings frames are deterministic across runs.
    app.ctx.crypttab_path = PathBuf::from("/etc/crypttab");
    app.devices = sample_devices();
    app.selected = 2; // data, opened and mounted

    // 1. Main table
    app.screen = Screen::Main;
    shot(&out_dir, &app, "main");

    // 2. Inspect panel (opened device), a full-screen view without dimming.
    let report = InspectReport {
        device: device_by_key(&app.devices, "data").clone(),
        keyfile: Some(KeyfileInfo {
            path: "/etc/keys/data.key".into(),
            exists: true,
            mode: Some("0600".into()),
            perms: None,
            insecure: false,
            kind: volcrypt::model::KeyfileKind::File,
            secret_name: None,
        }),
        open_mode: None,
        fstab: vec![volcrypt::model::FstabRef {
            spec: "UUID=data-fs-uuid".into(),
            target: "/mnt/data".into(),
            fstype: "ext4".into(),
            options: "defaults".into(),
        }],
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let sections = volcrypt::inspect_view::build_sections(
        &report,
        &volcrypt::app::action_items_for(&report.device),
    );
    let collapsed = volcrypt::inspect_view::default_collapsed(&sections);
    app.screen = Screen::Inspect {
        report: Box::new(report),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed,
        loading: false,
    };
    shot(&out_dir, &app, "inspect");

    // 3. Full inspect: every section expanded. A SOPS-supplied key, a disk
    // with three partition branches (shared btrfs, thin LVM, ext4), an
    // expanded key-slot grid and findings.
    let full_report = full_inspect_report();
    let full_sections = volcrypt::inspect_view::build_sections(
        &full_report,
        &volcrypt::app::action_items_for(&full_report.device),
    );
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Inspect {
        report: Box::new(full_report.clone()),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::KeySlot(1),
        collapsed: std::collections::BTreeSet::new(),
        loading: false,
    };
    shot_sized(&out_dir, &app, "inspect-full", WIDTH, FULL_INSPECT_HEIGHT);

    // 3a. Preview frames, all on the same rich volume: the default view,
    // Findings open, then the key-slot grid expanded on a token-bound slot.
    app.screen = Screen::Inspect {
        report: Box::new(full_report.clone()),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: volcrypt::inspect_view::default_collapsed(&full_sections),
        loading: false,
    };
    shot(&out_dir, &app, "preview-inspect");

    app.screen = Screen::Inspect {
        report: Box::new(full_report.clone()),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::Finding {
            code: "filesystem-nearly-full".into(),
            ordinal: 0,
        },
        collapsed: volcrypt::inspect_view::default_collapsed(&full_sections),
        loading: false,
    };
    shot(&out_dir, &app, "inspect-findings");

    // ... and with the key-slot grid expanded on a token-bound slot.
    let mut keyslots_collapsed = volcrypt::inspect_view::default_collapsed(&full_sections);
    keyslots_collapsed.remove(&volcrypt::inspect_view::SectionId::KeySlots);
    app.screen = Screen::Inspect {
        report: Box::new(full_report),
        device_key: "data".into(),
        selected: volcrypt::inspect_view::RowKey::KeySlot(1),
        collapsed: keyslots_collapsed,
        loading: false,
    };
    shot(&out_dir, &app, "inspect-keyslots");

    // 4. Key slots for the opened data volume.
    let keys_header = match &device_by_key(&app.devices, "data").header {
        HeaderProbe::Valid(header) => Some(header.clone()),
        _ => None,
    };
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Keys {
        device: "/dev/sda1".into(),
        header: keys_header,
        selected: 0,
        backup_exists: false,
        backup_check: None,
        legacy_hint: None,
    };
    shot(&out_dir, &app, "keys");

    // 5. Unlock story: pick a closed volume, open inspect, unlock it.
    app.selected = 0; // backup
    app.screen = Screen::Main;
    shot(&out_dir, &app, "story-unlock-main");

    let unlock_report = InspectReport {
        device: device_by_key(&app.devices, "backup").clone(),
        keyfile: None,
        open_mode: None,
        fstab: Vec::new(),
        lvm: None,
        available: Vec::new(),
        header_backup: None,
        container_file: None,
    };
    let unlock_sections = volcrypt::inspect_view::build_sections(
        &unlock_report,
        &volcrypt::app::action_items_for(&unlock_report.device),
    );
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Inspect {
        report: Box::new(unlock_report),
        device_key: "backup".into(),
        selected: volcrypt::inspect_view::RowKey::Section(
            volcrypt::inspect_view::SectionId::Overview,
        ),
        collapsed: volcrypt::inspect_view::default_collapsed(&unlock_sections),
        loading: false,
    };
    shot(&out_dir, &app, "story-unlock-inspect");

    let mut form = Form::new(
        "Unlock backup",
        FormPurpose::Unlock {
            target: "backup".into(),
        },
        Vec::new(),
    );
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &KeySourceCaps::passphrase_only(),
    );
    form.focus = 1;
    if let Some(field) = form.fields.iter_mut().find(|f| f.label == "passphrase") {
        field.value = "correct horse battery staple".into();
    }
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Form(form);
    shot(&out_dir, &app, "unlock");

    app.screen = Screen::Message {
        title: "unlock ok".into(),
        text: "$ cryptsetup open /dev/sdb1 backup --key-file=-\n\nbackup: ok".into(),
    };
    shot(&out_dir, &app, "story-unlock-ok");
    app.selected = 2; // data, for the remaining screens

    // 6. Destructive confirmation with the typed token.
    let confirm_text = "This erases ALL key slots on /dev/sde1.\n\
                        The data stays but becomes unreadable without a header backup.\n\
                        Type 'WIPE' to confirm.";
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Confirm {
        title: "Wipe keys".into(),
        text: confirm_text.into(),
        typed: "WIPE".into(),
        action: ConfirmAction::Wipe {
            device: "/dev/sde1".into(),
            header: volcrypt::actions::HeaderSource::default(),
        },
    };
    shot(&out_dir, &app, "confirm");

    // 7. Crypttab editor with a modified document.
    let crypttab_text = "\
# /etc/crypttab: encrypted volumes
cryptroot UUID=0f8e-1111 /etc/keys/cryptroot.key luks,discard
data UUID=1111-2222 /etc/keys/data.key luks,discard
backup /dev/sdb1 none luks
vault /dev/sde1 /etc/keys/vault.key luks
olddisk /dev/sdf1 /etc/keys/olddisk.key luks
";
    app.screen = Screen::Crypttab {
        doc: CrypttabDocument::parse(crypttab_text),
        selected: 1,
        dirty: true,
    };
    shot(&out_dir, &app, "crypttab");

    // 8. Format wizard target selection.
    let mut options = FormatOptions::defaults("/dev/sda1", LuksVersion::Luks2);
    options.label = Some("data".into());
    let targets = vec![
        volcrypt::app::format::TargetRow {
            target: volcrypt::app::format::FormatTarget::Block {
                path: "/dev/sda".into(),
                kind: volcrypt::app::format::BlockKind::Disk,
            },
            size: Some("500G".into()),
            identity: None,
            warnings: vec![],
            probed: true,
            pkname: None,
        },
        volcrypt::app::format::TargetRow {
            target: volcrypt::app::format::FormatTarget::Block {
                path: "/dev/sdb".into(),
                kind: volcrypt::app::format::BlockKind::Disk,
            },
            size: Some("7.5G".into()),
            identity: Some("USB".into()),
            warnings: vec![],
            probed: true,
            pkname: None,
        },
        volcrypt::app::format::TargetRow {
            target: volcrypt::app::format::FormatTarget::Block {
                path: "/dev/sda1".into(),
                kind: volcrypt::app::format::BlockKind::Partition,
            },
            size: Some("500G".into()),
            identity: Some("ext4".into()),
            warnings: vec!["mounted at /home".into()],
            probed: true,
            pkname: Some("sda".into()),
        },
        volcrypt::app::format::TargetRow {
            target: volcrypt::app::format::FormatTarget::Block {
                path: "/dev/nvme0n1p2".into(),
                kind: volcrypt::app::format::BlockKind::Partition,
            },
            size: Some("64G".into()),
            identity: Some("LUKS2 root".into()),
            warnings: vec![],
            probed: true,
            pkname: Some("nvme0n1".into()),
        },
        volcrypt::app::format::TargetRow::file_picker(),
    ];
    app.screen = Screen::Format(FormatState {
        targets,
        selected: 2,
        version: LuksVersion::Luks2,
        options,
        recommendation: Some(Recommendation::Argon2id {
            memory_kib: 1048576,
            time_cost: 6,
            threads: 4,
            estimated_secs: 2,
            explanation: "argon2id: 1 GiB memory, 6 iterations, 4 threads (~2 s)".into(),
        }),
        benchmark: None,
        error: None,
        target: Some(volcrypt::app::format::FormatTarget::Block {
            path: "/dev/sda1".into(),
            kind: volcrypt::app::format::BlockKind::Partition,
        }),
    });
    shot(&out_dir, &app, "format");

    // 9. Key dialog over the dimmed main screen.
    let mut form = Form {
        title: "Remove key".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 1,
            token_ids: vec![],
            kept_token_ids: vec![],
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    };
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &luks2_caps(),
    );
    if let Some(field) = form.fields.iter_mut().find(|f| f.label == "passphrase") {
        field.value = "correct horse battery staple".into();
    }
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Form(form);
    shot(&out_dir, &app, "key-dialog");

    // 10. Confirm removing the key slot.
    let remove_plan =
        volcrypt::actions::remove_key_plan("/dev/sda1", Path::new("/etc/keys/data.key"), 1);
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Confirm {
        title: "Remove key slot 1".into(),
        text: format!("{}\nType 'remove' to confirm.", remove_plan.shell_line()),
        typed: "remove".into(),
        action: ConfirmAction::RunPlan {
            title: "remove key".into(),
            plan: remove_plan,
            token: Some("remove".into()),
            device: Some("/dev/sda1".into()),
            secrets: Vec::new(),
        },
    };
    shot(&out_dir, &app, "key-confirm");

    // 11. Removal result.
    app.screen = Screen::Message {
        title: "remove key ok".into(),
        text: "key slot 1 removed from /dev/sda1".into(),
    };
    shot(&out_dir, &app, "key-removed");

    // 12. Add-key dialog with mixed sources selected.
    let mut form = Form {
        title: "Create key".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: None,
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    };
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &luks2_caps(),
    );
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing source")
    {
        field.value = "passphrase".into();
    }
    if let Some(field) = form.fields.iter_mut().find(|f| f.label == "new source") {
        field.value = "key file".into();
    }
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &luks2_caps(),
    );
    // Fill example values for readability.
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
    {
        field.value = "hunter2".into();
    }
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
    {
        field.value = "/etc/keys/data.key".into();
    }
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Form(form);
    shot(&out_dir, &app, "add-key-dialog");

    // 12b. Add-key dialog with TPM2 hardware source selected.
    let mut hw_form = Form {
        title: "Create key".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::AddKey {
            device: "/dev/sda1".into(),
            crypttab_entry: Some("data".into()),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: None,
        warning_confirmed: false,
        parked_fields: Vec::new(),
    };
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut hw_form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::all_supported(),
    );
    if let Some(field) = hw_form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing source")
    {
        field.value = "passphrase".into();
    }
    if let Some(field) = hw_form.fields.iter_mut().find(|f| f.label == "new source") {
        field.value = "tpm2".into();
    }
    volcrypt::app::sync_key_form_with_backup_dir(
        &mut hw_form,
        std::path::Path::new("/etc/volume-keys"),
        std::path::Path::new(volcrypt::paths::DEFAULT_BACKUP_DIR),
        &volcrypt::app::key_source::KeySourceCaps::all_supported(),
    );
    if let Some(field) = hw_form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
    {
        field.value = "hunter2".into();
    }
    if let Some(field) = hw_form.fields.iter_mut().find(|f| f.label == "tpm2 pcrs") {
        field.value = "7+14".into();
    }
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Form(hw_form);
    shot(&out_dir, &app, "add-key-hardware-dialog");

    // 13. Built-in file picker inside a form.
    let picker = Picker {
        mode: Browse::OpenFile,
        cwd: PathBuf::from("/etc/keys"),
        entries: vec![
            picker_entry("..", true),
            picker_entry("backup.img", false),
            picker_entry("cryptroot.key", false),
            picker_entry("data.key", false),
            picker_entry("headers", true),
            picker_entry("notes.txt", false),
            picker_entry("vault.key", false),
        ],
        selected: 3,
        show_hidden: false,
        filter: String::new(),
        filter_input: None,
        name: String::new(),
        name_cursor: 0,
        name_focus: false,
        save_dir: None,
        creating_dir: false,
        error: None,
    };
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Form(Form {
        title: "Unlock data".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::Unlock {
            target: "data".into(),
        },
        error: None,
        note: None,
        warnings: Vec::new(),
        cursor: 0,
        picker: Some(picker),
        warning_confirmed: false,
        parked_fields: Vec::new(),
    });
    shot(&out_dir, &app, "picker");

    // 14. Help popup over the dimmed main screen.
    app.back_stack = vec![Screen::Main];
    app.screen = Screen::Help {
        scroll: 0,
        view: HelpView::Volumes,
    };
    shot(&out_dir, &app, "help");

    // 15. Settings popup over the dimmed main screen.
    app.screen = Screen::Settings {
        selected: 0,
        picker: None,
    };
    shot(&out_dir, &app, "settings");

    // 16. Result message over the dimmed main screen.
    let message_text = "$ cryptsetup luksHeaderBackup /dev/sda1 \
                        --header-backup-file /var/backups/volcrypt/headers/data.img\n\n\
                        Header backup: /var/backups/volcrypt/headers/data.img (0600, root)";
    app.screen = Screen::Message {
        title: "Backup ok".into(),
        text: message_text.into(),
    };
    shot(&out_dir, &app, "message");

    let _ = fs::remove_dir_all(&dir);
    println!("done");
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;
    use ratatui::style::Style;

    #[test]
    fn modifiers_apply_before_reverse_video() {
        let mut cell = ratatui::buffer::Cell::default();
        cell.set_fg(Color::Red);
        cell.set_bg(Color::Blue);
        cell.modifier = Modifier::BOLD | Modifier::REVERSED;
        let (fg, bg) = cell_colors(&cell);
        // The bold red foreground becomes the background after the swap.
        assert_eq!(fg, color_to_rgb(Color::Blue, true));
        assert_eq!(bg, Rgb(255, 101, 101));
    }

    #[test]
    fn text_is_positioned_per_cell() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 4, 1));
        buf.set_string(0, 0, "ab", Style::default());
        buf.set_string(2, 0, "c", Style::default().fg(Color::Red));
        let svg = buffer_to_svg(&buf);
        assert!(!svg.contains("textLength"));
        assert!(svg.contains("<text x='0.00' y='14.00'>a</text>"));
        assert!(svg.contains("<text x='9.00' y='14.00'>b</text>"));
        assert!(svg.contains("<text x='18.00' y='14.00'>c</text>"));
        for fragment in svg.split("<text x='").skip(1) {
            let x: f64 = fragment
                .split('\'')
                .next()
                .expect("x coordinate")
                .parse()
                .expect("numeric x coordinate");
            assert_eq!(x % CELL_W, 0.0, "text x {x} is off the cell grid");
        }
    }

    #[test]
    fn full_inspect_fixture_covers_every_section() {
        use volcrypt::inspect_view::{capacity_groups, SectionId, SECTION_ORDER};

        let report = full_inspect_report();
        let sections = volcrypt::inspect_view::build_sections(
            &report,
            &volcrypt::app::action_items_for(&report.device),
        );
        let ids: Vec<SectionId> = sections.iter().map(|section| section.id).collect();
        assert_eq!(ids, SECTION_ORDER, "{ids:?}");

        assert_eq!(
            report.keyfile.as_ref().map(|keyfile| keyfile.kind),
            Some(KeyfileKind::Sops)
        );

        let partitions: std::collections::BTreeSet<&str> = report
            .device
            .mounts
            .iter()
            .flat_map(|mount| mount.stack_nodes.iter())
            .filter(|node| node.kind == StackKind::Partition)
            .map(|node| node.name.as_str())
            .collect();
        assert_eq!(partitions.len(), 3, "{partitions:?}");

        let groups = capacity_groups(&report.device.mounts);
        assert!(groups
            .iter()
            .any(|group| group.fstype.as_deref() == Some("btrfs") && group.mounts.len() == 3));

        let findings = sections
            .iter()
            .find(|section| section.id == SectionId::Findings)
            .expect("findings section");
        assert!(findings
            .rows
            .iter()
            .any(|row| matches!(row.key(), volcrypt::inspect_view::RowKey::Finding { .. })));

        // docs/screenshots.md promises both warnings: a PBKDF2 key slot and a
        // nearly-full filesystem.
        let codes: std::collections::BTreeSet<&str> = report
            .device
            .warnings
            .iter()
            .map(|warning| warning.code.as_str())
            .collect();
        assert_eq!(report.device.warnings.len(), 2, "{codes:?}");
        assert!(codes.contains("keyslot-pbkdf2"), "{codes:?}");
        assert!(codes.contains("filesystem-nearly-full"), "{codes:?}");
    }
}
