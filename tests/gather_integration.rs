//! Integration tests for the merged device list (11 scenarios), using mocked
//! commands and stubbed device presence.

use std::collections::HashMap;
use std::path::PathBuf;

use tempfile::TempDir;
use volcrypt::backend::CommandOutput;
use volcrypt::gather::{gather_devices, Context};
use volcrypt::model::{Device, HeaderProbe, OpenState, VolumeFormat};
use volcrypt::testkit::{FakeFs, MockRunner};

#[derive(Default)]
struct Fixture {
    crypttab: String,
    luks: HashMap<String, String>,
    bitlk: HashMap<String, String>,
    status: HashMap<String, String>,
    loop_backing: HashMap<String, String>,
    losetup_backing: HashMap<String, String>,
    file_sizes: HashMap<String, u64>,
    open: Vec<String>,
    parts: Vec<String>,
    block: Vec<String>,
    regular: Vec<String>,
    exists: Vec<String>,
    links: HashMap<String, String>,
    lsblk_fields: HashMap<(String, String), String>,
    dump: Option<String>,
    dumps: HashMap<String, String>,
    labels: HashMap<String, String>,
    subsystems: HashMap<String, String>,
    mounts: HashMap<String, Vec<String>>,
    /// Child graph name (`dm-0`, `sda2`) -> parent graph name.
    graph_parents: HashMap<String, String>,
}

impl Fixture {
    fn new() -> Self {
        Self::default()
    }

    fn build(&mut self) -> (TempDir, PathBuf, MockRunner, FakeFs) {
        let dir = TempDir::new().unwrap();
        let crypttab = dir.path().join("crypttab");
        std::fs::write(&crypttab, &self.crypttab).unwrap();

        let luks = self.luks.clone();
        let bitlk = self.bitlk.clone();
        let dump = self.dump.clone();
        let dumps = self.dumps.clone();
        let status = self.status.clone();
        let loop_backing = self.loop_backing.clone();
        let labels = self.labels.clone();
        let subsystems = self.subsystems.clone();
        let runner = MockRunner::new();
        runner.on("cryptsetup", move |args, _| {
            match args.first().map(String::as_str) {
                Some("luksDump") => {
                    let dev = args.get(1).map(String::as_str).unwrap_or("");
                    if let Some(dump) = dumps.get(dev) {
                        return CommandOutput::ok(dump.clone());
                    }
                    if let Some(dump) = &dump {
                        return CommandOutput::ok(dump.clone());
                    }
                    if let Some(uuid) = luks.get(dev) {
                        CommandOutput::ok(format!("Version: 2\nUUID: {uuid}\n"))
                    } else {
                        CommandOutput::fail(1, "not a LUKS device")
                    }
                }
                Some("bitlkDump") => {
                    let dev = args.get(1).map(String::as_str).unwrap_or("");
                    match bitlk.get(dev) {
                        Some(dump) => CommandOutput::ok(dump.clone()),
                        None => CommandOutput::fail(1, "not a BitLocker device"),
                    }
                }
                Some("luksUUID") => {
                    let dev = args.get(1).map(String::as_str).unwrap_or("");
                    match luks.get(dev) {
                        Some(uuid) => CommandOutput::ok(format!("{uuid}\n")),
                        None => CommandOutput::fail(1, "not a LUKS device"),
                    }
                }
                Some("status") => {
                    let mapper = args.get(1).map(String::as_str).unwrap_or("");
                    match status.get(mapper) {
                        Some(dev) => {
                            let loop_line = loop_backing
                                .get(mapper)
                                .map(|file| format!("  loop: {file}\n"))
                                .unwrap_or_default();
                            CommandOutput::ok(format!("  device: {dev}\n{loop_line}"))
                        }
                        None => CommandOutput::fail(1, "not open"),
                    }
                }
                Some("config") => {
                    let flag = args.get(1).map(String::as_str).unwrap_or("");
                    let dev = args.get(2).map(String::as_str).unwrap_or("");
                    let value = if flag == "--subsystem-get" {
                        subsystems.get(dev)
                    } else {
                        labels.get(dev)
                    };
                    match value {
                        Some(value) => CommandOutput::ok(format!("{value}\n")),
                        None => CommandOutput::fail(1, ""),
                    }
                }
                _ => CommandOutput::fail(1, "unsupported"),
            }
        });

        let losetup_backing = self.losetup_backing.clone();
        runner.on("losetup", move |args, _| {
            if args.iter().any(|arg| arg == "NAME,BACK-FILE") {
                let text: String = losetup_backing
                    .iter()
                    .map(|(dev, file)| format!("{dev} {file}\n"))
                    .collect();
                CommandOutput::ok(text)
            } else {
                CommandOutput::ok("")
            }
        });

        let open = self.open.clone();
        runner.on("dmsetup", move |_, _| {
            if open.is_empty() {
                CommandOutput::ok("")
            } else {
                CommandOutput::ok(format!("{}\n", open.join("\n")))
            }
        });

        let parts = self.parts.clone();
        let fields = self.lsblk_fields.clone();
        let open_for_lsblk = self.open.clone();
        let graph_parents = self.graph_parents.clone();
        runner.on("lsblk", move |args, _| {
            if args.iter().any(|arg| arg == "NAME,SIZE,TYPE") {
                let text: String = parts
                    .iter()
                    .map(|name| format!("{name} 1G part\n"))
                    .collect();
                return CommandOutput::ok(text);
            }
            if args.iter().any(|arg| arg == "NAME,TYPE,FSTYPE,UUID,PKNAME") {
                return CommandOutput::ok("");
            }
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                // Graph scan: synthesize dm nodes for open mappers.
                let mut out = String::new();
                for (i, _name) in open_for_lsblk.iter().enumerate() {
                    let dm = format!("dm-{i}");
                    let devno = format!("253:{i}");
                    let pkname = graph_parents.get(&dm).cloned().unwrap_or_default();
                    out.push_str(&format!(
                        "NAME=\"{dm}\" TYPE=\"crypt\" PKNAME=\"{pkname}\" SIZE=\"1G\" MAJ:MIN=\"{devno}\"\n"
                    ));
                }
                for p in &parts {
                    let pkname = graph_parents.get(p).cloned().unwrap_or_default();
                    out.push_str(&format!(
                        "NAME=\"{p}\" TYPE=\"part\" PKNAME=\"{pkname}\" SIZE=\"1G\" MAJ:MIN=\"8:1\"\n"
                    ));
                }
                return CommandOutput::ok(out);
            }
            if args.iter().any(|arg| arg == "NAME,TYPE") {
                let text: String = parts.iter().map(|name| format!("{name} part\n")).collect();
                return CommandOutput::ok(text);
            }
            if args.iter().any(|arg| arg == "-P") {
                if let Some(pos) = args.iter().position(|arg| arg == "-o") {
                    let cols = args.get(pos + 1).map(String::as_str).unwrap_or("");
                    if cols == "FSTYPE,UUID,LABEL" || cols.contains("MODEL") {
                        let dev = args.last().map(String::as_str).unwrap_or("");
                        let line: Vec<String> = cols
                            .split(',')
                            .map(|col| {
                                let value = fields
                                    .get(&(dev.to_string(), col.to_string()))
                                    .cloned()
                                    .unwrap_or_default();
                                format!("{col}=\"{value}\"")
                            })
                            .collect();
                        return CommandOutput::ok(format!("{}\n", line.join(" ")));
                    }
                }
            }
            let field = args.get(1).map(String::as_str).unwrap_or("");
            let dev = args.get(3).map(String::as_str).unwrap_or("");
            match fields.get(&(dev.to_string(), field.to_string())) {
                Some(value) => CommandOutput::ok(format!("{value}\n")),
                None => CommandOutput::ok(""),
            }
        });

        runner.on("findfs", |_, _| CommandOutput::fail(1, ""));
        runner.on("blkid", |_, _| CommandOutput::fail(1, ""));
        runner.on("stat", |_, _| CommandOutput::ok("600\n"));
        runner.on("pvs", |_, _| CommandOutput::ok(""));
        runner.on("lvs", |_, _| CommandOutput::ok(""));
        runner.on("vgs", |_, _| CommandOutput::ok(""));
        runner.on("df", |_, _| CommandOutput::ok(""));
        let mounts = self.mounts.clone();
        let open_for_findmnt = self.open.clone();
        runner.on("findmnt", move |args, _| {
            let is_global = args.iter().any(|a| a.contains("MAJ:MIN"));
            if is_global {
                let mut out = String::new();
                for (i, name) in open_for_findmnt.iter().enumerate() {
                    let devno = format!("253:{i}");
                    let source = format!("/dev/mapper/{name}");
                    if let Some(targets) = mounts.get(&source) {
                        for t in targets {
                            out.push_str(&format!(
                                "TARGET=\"{t}\" SOURCE=\"{source}\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"\" LABEL=\"\" MAJ:MIN=\"{devno}\"\n"
                            ));
                        }
                    }
                }
                return CommandOutput::ok(out);
            }
            let source = if let Some(pos) = args.iter().position(|a| a == "--") {
                args.get(pos + 1).map(String::as_str).unwrap_or("")
            } else {
                args.last().map(String::as_str).unwrap_or("")
            };
            match mounts.get(source) {
                Some(targets) => CommandOutput::ok(format!("{}\n", targets.join("\n"))),
                None => CommandOutput::ok(""),
            }
        });

        let mut fs = FakeFs::new();
        for path in self.block.iter().chain(self.exists.iter()) {
            fs = fs.with_exists(path);
        }
        for path in &self.block {
            fs = fs.with_block(path);
        }
        for path in &self.regular {
            fs = fs.with_regular(path);
        }
        for (path, size) in &self.file_sizes {
            fs = fs.with_file_size(path, *size);
        }
        for (from, to) in &self.links {
            fs = fs.with_link(from, to);
        }
        // Synthesize /dev/mapper symlinks for open mappers so mount discovery
        // (graph + mapper_devno) works in tests.
        if !self.open.is_empty() {
            let mut names = self.open.clone();
            // Merge with any existing dir entries.
            let mut existing = fs.dirs.get("/dev/mapper").cloned().unwrap_or_default();
            for n in &names {
                if !existing.iter().any(|e| e == n) {
                    existing.push(n.clone());
                }
            }
            fs.dirs.insert("/dev/mapper".into(), existing);
            for (i, name) in names.drain(..).enumerate() {
                let link = format!("/dev/mapper/{name}");
                if !fs.links.contains_key(&link) {
                    fs = fs.with_link(link, format!("/dev/dm-{i}"));
                }
            }
        }

        (dir, crypttab, runner, fs)
    }
}

fn gather(fixture: &mut Fixture) -> Vec<Device> {
    let (_dir, crypttab, runner, fs) = fixture.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    gather_devices(&ctx).unwrap()
}

fn row<'a>(devices: &'a [Device], name: &str) -> &'a Device {
    devices
        .iter()
        .find(|device| device.name == name || device.key == name)
        .unwrap_or_else(|| {
            panic!(
                "row {name} not found in {:?}",
                devices.iter().map(|d| &d.name).collect::<Vec<_>>()
            )
        })
}

#[test]
fn scenario_1_offline_uuid_entry() {
    let mut fx = Fixture::new();
    fx.crypttab = "mycrypt\tUUID=abc-123-def\t-\t-\n".into();
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.name, "mycrypt");
    assert!(device.in_crypttab());
    assert_eq!(device.open, OpenState::Offline);
    assert_eq!(device.header, HeaderProbe::Na);
    assert_eq!(device.uid.as_deref(), Some("abc-123-def"));
    assert!(device.device_path.is_none());
}

#[test]
fn scenario_2_offline_by_uuid_path() {
    let mut fx = Fixture::new();
    fx.crypttab = "other\t/dev/disk/by-uuid/deadbeef-00\t-\t-\n".into();
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.name, "other");
    assert_eq!(
        device.device_path.as_deref(),
        Some("/dev/disk/by-uuid/deadbeef-00")
    );
    assert_eq!(device.open, OpenState::Offline);
    assert_eq!(device.uid.as_deref(), Some("deadbeef-00"));
}

#[test]
fn scenario_3_present_regular_file_without_header_is_closed_invalid() {
    let mut fx = Fixture::new();
    let src = "/tmp/volcrypt-sdasrc";
    fx.crypttab = format!("plain\t{src}\t-\t-\n");
    fx.regular = vec![src.into()];
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.device_path.as_deref(), Some(src));
    assert_eq!(device.open, OpenState::Closed);
    assert_eq!(device.header, HeaderProbe::Invalid);
}

#[test]
fn file_container_in_crypttab_shows_header_format_and_size() {
    let mut fx = Fixture::new();
    let src = "/tmp/container.img";
    fx.crypttab = format!("vault\t{src}\t-\tluks,noauto\n");
    fx.luks.insert(src.into(), "FILE-UUID-1".into());
    fx.file_sizes.insert(src.into(), 1024 * 1024 * 1024);
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.name, "vault");
    assert!(device.in_crypttab());
    assert_eq!(device.device_path.as_deref(), Some(src));
    assert_eq!(device.container.as_deref(), Some(src));
    assert_eq!(device.open, OpenState::Closed);
    assert!(matches!(device.header, HeaderProbe::Valid(_)));
    assert_eq!(device.volume_format(), VolumeFormat::Luks2);
    assert_eq!(device.uid.as_deref(), Some("FILE-UUID-1"));
    assert_eq!(
        device.backing.as_ref().and_then(|b| b.size.as_deref()),
        Some("1G")
    );
}

#[test]
fn open_loop_backed_mapper_not_in_crypttab_resolves_to_backing_file() {
    let mut fx = Fixture::new();
    let src = "/tmp/open-container.img";
    fx.open = vec!["mapperx".into()];
    fx.status.insert("mapperx".into(), "/dev/loop0".into());
    fx.loop_backing.insert("mapperx".into(), src.into());
    fx.regular = vec![src.into()];
    fx.luks.insert(src.into(), "OPEN-FILE-UUID".into());
    fx.file_sizes.insert(src.into(), 512 * 1024 * 1024);
    fx.block = vec!["/dev/loop0".into()];
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1, "{devices:?}");
    let device = &devices[0];
    assert_eq!(device.name, "mapperx");
    assert!(!device.in_crypttab());
    assert_eq!(device.ctab_label(), "NO");
    assert_eq!(device.open, OpenState::Opened);
    assert_eq!(device.mapper.as_deref(), Some("mapperx"));
    assert_eq!(device.device_path.as_deref(), Some(src));
    assert_eq!(device.container.as_deref(), Some(src));
    assert!(matches!(device.header, HeaderProbe::Valid(_)));
    assert_eq!(
        device.backing.as_ref().and_then(|b| b.size.as_deref()),
        Some("512M")
    );
}

#[test]
fn open_loop_backed_mapper_discovered_via_losetup_without_loop_line() {
    let mut fx = Fixture::new();
    let src = "/tmp/losetup-container.img";
    fx.open = vec!["mapperx".into()];
    fx.status.insert("mapperx".into(), "/dev/loop0".into());
    // No `loop:` line in status: only losetup knows the backing file.
    fx.losetup_backing.insert("/dev/loop0".into(), src.into());
    fx.regular = vec![src.into()];
    fx.luks.insert(src.into(), "OPEN-FILE-UUID".into());
    fx.file_sizes.insert(src.into(), 512 * 1024 * 1024);
    fx.block = vec!["/dev/loop0".into()];
    fx.mounts
        .insert("/dev/mapper/mapperx".into(), vec!["/mnt/vault".into()]);
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1, "{devices:?}");
    let device = &devices[0];
    assert_eq!(device.name, "mapperx");
    assert_eq!(device.open, OpenState::Opened);
    assert_eq!(device.mapper.as_deref(), Some("mapperx"));
    assert_eq!(device.device_path.as_deref(), Some(src));
    assert_eq!(device.container.as_deref(), Some(src));
    assert!(matches!(device.header, HeaderProbe::Valid(_)));
    assert_eq!(
        device.backing.as_ref().and_then(|b| b.size.as_deref()),
        Some("512M")
    );
    assert_eq!(device.mounts.len(), 1);
    assert_eq!(device.mounts[0].target, "/mnt/vault");
}

#[test]
fn open_loop_backed_crypttab_file_shows_file_not_loop_device() {
    let mut fx = Fixture::new();
    let src = "/tmp/vault.img";
    fx.crypttab = format!("vault\t{src}\t-\tluks,noauto\n");
    fx.open = vec!["vault".into()];
    fx.status.insert("vault".into(), "/dev/loop3".into());
    fx.loop_backing.insert("vault".into(), src.into());
    fx.regular = vec![src.into()];
    fx.luks.insert(src.into(), "VAULT-UUID".into());
    fx.file_sizes.insert(src.into(), 2 * 1024 * 1024 * 1024);
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1, "{devices:?}");
    let device = &devices[0];
    assert_eq!(device.open, OpenState::Opened);
    assert_eq!(device.device_path.as_deref(), Some(src));
    assert_eq!(device.container.as_deref(), Some(src));
    assert_eq!(device.ctab_label(), "YES");
    assert_eq!(
        device.backing.as_ref().and_then(|b| b.size.as_deref()),
        Some("2G")
    );
}

#[test]
fn scenario_4_empty_crypttab_and_scan() {
    let mut fx = Fixture::new();
    assert!(gather(&mut fx).is_empty());
}

#[test]
fn scenario_6_online_uuid_is_not_duplicated() {
    let mut fx = Fixture::new();
    fx.crypttab = "mycrypt\tUUID=ABC-123\t-\t-\n".into();
    fx.parts = vec!["sda1".into()];
    fx.luks = HashMap::from([
        ("/dev/sda1".to_string(), "ABC-123".to_string()),
        (
            "/dev/disk/by-uuid/ABC-123".to_string(),
            "ABC-123".to_string(),
        ),
    ]);
    fx.block = vec!["/dev/sda1".into(), "/dev/disk/by-uuid/ABC-123".into()];
    fx.links
        .insert("/dev/disk/by-uuid/ABC-123".into(), "/dev/sda1".into());
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.name, "mycrypt");
    assert_eq!(device.device_path.as_deref(), Some("/dev/sda1"));
    assert_eq!(device.open, OpenState::Closed);
    assert!(matches!(device.header, HeaderProbe::Valid(_)));
    assert_eq!(device.uid.as_deref(), Some("ABC-123"));
}

#[test]
fn scenario_7_standalone_scan_skips_non_luks() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into(), "sda2".into()];
    fx.luks = HashMap::from([("/dev/sda1".to_string(), "STANDALONE-UUID".to_string())]);
    fx.block = vec!["/dev/sda1".into(), "/dev/sda2".into()];
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.name, "-");
    assert!(!device.in_crypttab());
    assert!(matches!(device.header, HeaderProbe::Valid(_)));
    assert_eq!(device.uid.as_deref(), Some("STANDALONE-UUID"));
}

#[test]
fn missing_keyfile_on_crypttab_managed_device_is_error_when_checked() {
    let mut fx = Fixture::new();
    fx.crypttab = "secret /dev/sda1 /etc/volume-keys/secret.key luks\n".into();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    let devices = gather(&mut fx);
    let warnings = &row(&devices, "secret").warnings;
    assert!(
        warnings
            .iter()
            .any(|warning| warning.code == "missing-keyfile"
                && warning.severity == volcrypt::model::Severity::Error),
        "{warnings:?}"
    );
}

#[test]
fn size_uses_batched_scan_for_open_and_closed_and_dash_source_for_offline() {
    let mut fx = Fixture::new();
    fx.crypttab =
        "closed /dev/sda1 - luks\nopen /dev/sda2 - luks\nmissing UUID=absent - luks\n".into();
    fx.parts = vec!["sda1".into(), "sda2".into()];
    fx.block = vec!["/dev/sda1".into(), "/dev/sda2".into()];
    fx.open = vec!["open".into()];
    fx.status.insert("open".into(), "/dev/sda2".into());
    let (_dir, crypttab, runner, fs) = fx.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let devices = gather_devices(&ctx).unwrap();

    assert_eq!(
        row(&devices, "closed")
            .backing
            .as_ref()
            .unwrap()
            .size
            .as_deref(),
        Some("1G")
    );
    assert_eq!(
        row(&devices, "open")
            .backing
            .as_ref()
            .unwrap()
            .size
            .as_deref(),
        Some("1G")
    );
    assert!(row(&devices, "missing").backing.is_none());
    assert!(row(&devices, "missing").device_path.is_none());
}

#[test]
fn scenario_8_valid_and_invalid_crypttab_rows() {
    let mut fx = Fixture::new();
    fx.crypttab = "valid\t/dev/sda1\t-\t-\nbroken\t/dev/sda2\t-\t-\n".into();
    fx.luks = HashMap::from([("/dev/sda1".to_string(), "UUID-V".to_string())]);
    fx.block = vec!["/dev/sda1".into(), "/dev/sda2".into()];
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 2);
    assert!(matches!(
        row(&devices, "valid").header,
        HeaderProbe::Valid(_)
    ));
    assert_eq!(row(&devices, "valid").uid.as_deref(), Some("UUID-V"));
    assert_eq!(row(&devices, "broken").header, HeaderProbe::Invalid);
}

#[test]
fn scenario_9_open_mapping_shows_opened() {
    let mut fx = Fixture::new();
    fx.crypttab = "mycrypt\tUUID=ABC-123\t-\t-\n".into();
    fx.open = vec!["mycrypt".into()];
    fx.links
        .insert("/dev/disk/by-uuid/ABC-123".into(), "/dev/sda1".into());
    fx.luks = HashMap::from([
        (
            "/dev/disk/by-uuid/ABC-123".to_string(),
            "ABC-123".to_string(),
        ),
        ("/dev/sda1".to_string(), "ABC-123".to_string()),
    ]);
    fx.block = vec!["/dev/disk/by-uuid/ABC-123".into()];
    fx.mounts
        .insert("/dev/mapper/mycrypt".into(), vec!["/data".into()]);
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.open, OpenState::Opened);
    assert_eq!(device.name, "mycrypt");
    assert_eq!(device.device_path.as_deref(), Some("/dev/sda1"));
    assert_eq!(device.mounts.len(), 1);
    assert_eq!(device.mounts[0].target, "/data");
}

#[test]
fn scenario_11_custom_mapper_regression() {
    let mut fx = Fixture::new();
    fx.luks = HashMap::from([("/dev/sda2".to_string(), "ROOT-UUID-7".to_string())]);
    fx.parts = vec!["sda2".into()];
    fx.open = vec!["cryptroot".into()];
    fx.status.insert("cryptroot".into(), "/dev/sda2".into());
    fx.block = vec!["/dev/sda2".into()];
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = row(&devices, "cryptroot");
    assert_eq!(device.open, OpenState::Opened);
    assert!(matches!(device.header, HeaderProbe::Valid(_)));
    assert_eq!(device.uid.as_deref(), Some("ROOT-UUID-7"));
}

#[test]
fn gathered_mount_stack_starts_at_the_luks_container() {
    let mut fx = Fixture::new();
    fx.crypttab = "cryptroot\t/dev/sda2\t-\tluks\n".into();
    fx.open = vec!["cryptroot".into()];
    fx.status.insert("cryptroot".into(), "/dev/sda2".into());
    fx.parts = vec!["sda2".into()];
    fx.block = vec!["/dev/sda2".into()];
    fx.mounts
        .insert("/dev/mapper/cryptroot".into(), vec!["/data".into()]);
    fx.graph_parents.insert("dm-0".into(), "sda2".into());
    let devices = gather(&mut fx);
    let device = row(&devices, "cryptroot");
    assert_eq!(device.mounts.len(), 1);
    assert_eq!(
        device.mounts[0].stack.first().map(String::as_str),
        Some("sda2"),
        "stack: {:?}",
        device.mounts[0].stack
    );
}

#[test]
fn gather_is_deterministic_and_sorted_by_mapping() {
    let mut fx = Fixture::new();
    fx.crypttab = "zeta /dev/sdz1 - luks\nalpha /dev/sda1 - luks\n".into();
    let devices = gather(&mut fx);
    let names: Vec<&str> = devices.iter().map(|d| d.key.as_str()).collect();
    assert_eq!(names, ["alpha", "zeta"]);
}

#[test]
fn worker_count_does_not_change_results() {
    let mut fx = Fixture::new();
    fx.crypttab = "a /dev/sda1 - luks\nb /dev/sdb1 - luks\n".into();
    fx.parts = vec!["sdc1".into(), "sdd1".into()];
    fx.luks = HashMap::from([
        ("/dev/sda1".to_string(), "A".to_string()),
        ("/dev/sdb1".to_string(), "B".to_string()),
        ("/dev/sdc1".to_string(), "C".to_string()),
        ("/dev/sdd1".to_string(), "D".to_string()),
    ]);
    fx.block = vec![
        "/dev/sda1".into(),
        "/dev/sdb1".into(),
        "/dev/sdc1".into(),
        "/dev/sdd1".into(),
    ];
    let (_dir, crypttab, runner, fs) = fx.build();
    let one = volcrypt::gather::gather_devices_workers(
        &Context::new(&runner, &fs)
            .with_crypttab(crypttab.clone())
            .with_workers(1),
        1,
    )
    .unwrap();
    let four = volcrypt::gather::gather_devices_workers(
        &Context::new(&runner, &fs)
            .with_crypttab(crypttab)
            .with_workers(4),
        4,
    )
    .unwrap();
    assert_eq!(one, four);
}

const BITLK: &str = "\
INFO: bitlk header information
\tVersion:\t2
\tGUID:\t\tBITLK-GUID
\tDescription:\tBitLocker volume
\tEncryption type:\tAES-XTS-Plain64
\tKey size:\t256 bits
\tKey slots:
\t\t0: VMK protected with passphrase
";

#[test]
fn standalone_bitlocker_partition_is_listed_as_bitlk() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.bitlk.insert("/dev/sda1".into(), BITLK.into());
    fx.lsblk_fields
        .insert(("/dev/sda1".into(), "FSTYPE".into()), "BitLocker".into());
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert!(matches!(device.header, HeaderProbe::Bitlk(_)));
    assert_eq!(device.format, VolumeFormat::Bitlk);
    assert_eq!(device.uid.as_deref(), Some("BITLK-GUID"));
}

#[test]
fn crypttab_modes_classify_plain_tcrypt_and_bitlk() {
    let mut fx = Fixture::new();
    fx.crypttab = "swapdev /dev/sda1 - plain\n\
                   tcdev /dev/sda2 - tcrypt-hidden\n\
                   bddev /dev/sda3 - bitlk\n"
        .into();
    fx.block = vec!["/dev/sda1".into(), "/dev/sda2".into(), "/dev/sda3".into()];
    fx.bitlk.insert("/dev/sda3".into(), BITLK.into());
    let devices = gather(&mut fx);

    assert_eq!(row(&devices, "swapdev").header, HeaderProbe::Plain);
    assert_eq!(row(&devices, "swapdev").format, VolumeFormat::Plain);
    assert!(matches!(
        row(&devices, "tcdev").header,
        HeaderProbe::Tcrypt(_)
    ));
    assert_eq!(row(&devices, "tcdev").format, VolumeFormat::Tcrypt);
    assert!(matches!(
        row(&devices, "bddev").header,
        HeaderProbe::Bitlk(_)
    ));
    assert_eq!(row(&devices, "bddev").format, VolumeFormat::Bitlk);
}

#[test]
fn scenario_10_subprocess_offline_uuid() {
    use std::process::Command;
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "diskcrypt\tUUID=zzz-999\t-\t-\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_volcrypt"))
        .args(["--crypttab", crypttab.to_str().unwrap(), "--json", "list"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let devices: Vec<Device> = serde_json::from_slice(&out.stdout).unwrap();
    let device = devices
        .iter()
        .find(|device| device.name == "diskcrypt")
        .expect("diskcrypt row");
    assert_eq!(device.open, OpenState::Offline);
    assert_eq!(device.uid.as_deref(), Some("zzz-999"));
    assert!(device.device_path.is_none());
}

#[test]
fn scenario_12_luks2_label_and_subsystem_are_exposed() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.dump = Some("Version: 2\nUUID: uuid-label\nLabel: backup\nSubsystem: cryptsetup\n".into());
    let devices = gather(&mut fx);
    let device = &devices[0];
    assert_eq!(device.luks_label(), Some("backup"));
    assert_eq!(device.luks_subsystem(), Some("cryptsetup"));
    assert_eq!(device.display_name(), "backup");
    assert_eq!(device.label_text(), "backup");
}

#[test]
fn duplicate_luks_labels_get_distinct_display_names() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into(), "sda2".into()];
    fx.block = vec!["/dev/sda1".into(), "/dev/sda2".into()];
    fx.dumps.insert(
        "/dev/sda1".into(),
        "Version: 2\nUUID: 11111111-1111-1111-1111-111111111111\nLabel: cachy\n".into(),
    );
    fx.dumps.insert(
        "/dev/sda2".into(),
        "Version: 2\nUUID: 22222222-2222-2222-2222-222222222222\nLabel: cachy\n".into(),
    );
    let devices = gather(&mut fx);
    let mut names: Vec<String> = devices
        .iter()
        .map(|d| d.display_name().to_string())
        .collect();
    names.sort();
    assert_eq!(names, vec!["cachy@sda1", "cachy@sda2"]);
}

#[test]
fn resolve_target_alias_resolves_unique_display_name() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.dump = Some("Version: 2\nUUID: u-1\nLabel: cachy\n".into());
    let (_dir, crypttab, runner, fs) = fx.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let resolved = volcrypt::gather::resolve_target_alias(&ctx, "cachy").unwrap();
    assert_eq!(resolved.target, "/dev/sda1");
    assert_eq!(resolved.display.as_deref(), Some("cachy"));
    let unknown = volcrypt::gather::resolve_target_alias(&ctx, "no-such-name").unwrap();
    assert_eq!(unknown.target, "no-such-name");
    assert!(unknown.display.is_none());
}

#[test]
fn resolve_inspect_target_returns_display_for_identity_and_alias() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.dump = Some("Version: 2\nUUID: u-1\nLabel: cachy\n".into());
    let (_dir, crypttab, runner, fs) = fx.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let by_alias = volcrypt::gather::resolve_inspect_target(&ctx, "cachy").unwrap();
    assert_eq!(by_alias.target, "/dev/sda1");
    assert_eq!(by_alias.display.as_deref(), Some("cachy"));
    let by_path = volcrypt::gather::resolve_inspect_target(&ctx, "/dev/sda1").unwrap();
    assert_eq!(by_path.target, "/dev/sda1");
    assert_eq!(by_path.display.as_deref(), Some("cachy"));
    let unknown = volcrypt::gather::resolve_inspect_target(&ctx, "no-such-name").unwrap();
    assert_eq!(unknown.target, "no-such-name");
    assert!(unknown.display.is_none());
}

#[test]
fn scenario_13_label_falls_back_to_cryptsetup_config() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.dump = Some("Version: 2\nUUID: uuid-label\n".into());
    fx.labels.insert("/dev/sda1".into(), "from-config".into());
    fx.subsystems.insert("/dev/sda1".into(), "sub".into());
    let devices = gather(&mut fx);
    let device = &devices[0];
    assert_eq!(device.luks_label(), Some("from-config"));
    assert_eq!(device.luks_subsystem(), Some("sub"));
}

#[test]
fn inspect_resolves_uuid_specifier() {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "").unwrap();
    let runner = MockRunner::new();
    runner.on("findfs", |args, _| {
        if args.first().map(String::as_str) == Some("UUID=1234-abcd") {
            CommandOutput::ok("/dev/sda1\n")
        } else {
            CommandOutput::fail(1, "")
        }
    });
    let fs = FakeFs::new().with_block("/dev/sda1");
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let report = volcrypt::gather::inspect_target(&ctx, "UUID=1234-abcd").unwrap();
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda1"));
}

#[test]
fn scenario_uuid_without_by_uuid_symlink_resolves_and_does_not_duplicate() {
    let mut fx = Fixture::new();
    fx.crypttab = "data\tUUID=DATA-UUID\t-\tluks\n".into();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.luks = HashMap::from([("/dev/sda1".to_string(), "DATA-UUID".to_string())]);
    let (_dir, crypttab, runner, fs) = fx.build();
    runner.on("findfs", |args, _| {
        if args.first().map(String::as_str) == Some("UUID=DATA-UUID") {
            CommandOutput::ok("/dev/sda1\n")
        } else {
            CommandOutput::fail(1, "")
        }
    });
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let devices = volcrypt::gather::gather_devices(&ctx).unwrap();
    assert_eq!(devices.len(), 1, "{devices:#?}");
    assert_eq!(devices[0].open, OpenState::Closed);
    assert_eq!(devices[0].device_path.as_deref(), Some("/dev/sda1"));
    assert!(devices[0].container.as_deref() == Some("/dev/sda1"));
    assert_ne!(devices[0].header, HeaderProbe::Na);
}

#[test]
fn crypttab_volume_open_under_different_mapper_name_shows_actual_open_mapping() {
    let mut fx = Fixture::new();
    fx.crypttab = "data\t/dev/sda1\t-\tluks\n".into();
    fx.block = vec!["/dev/sda1".into()];
    fx.luks = HashMap::from([("/dev/sda1".to_string(), "DATA".to_string())]);
    fx.open = vec!["luks-abc".into()];
    fx.status = HashMap::from([("luks-abc".to_string(), "/dev/sda1".to_string())]);
    fx.mounts
        .insert("/dev/mapper/luks-abc".into(), vec!["/mnt/data".into()]);
    let (_dir, crypttab, runner, fs) = fx.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let devices = volcrypt::gather::gather_devices(&ctx).unwrap();
    let data = row(&devices, "data");
    assert_eq!(devices.len(), 1, "{devices:#?}");
    assert_eq!(data.open, OpenState::Opened);
    assert_eq!(data.mapper.as_deref(), Some("luks-abc"));
    assert_eq!(data.mounts.len(), 1);
    assert_eq!(data.mounts[0].source, "/dev/mapper/luks-abc");
    assert_eq!(data.mounts[0].target, "/mnt/data");
}

#[test]
fn duplicate_crypttab_name_uses_first_entry_consistently() {
    let mut fx = Fixture::new();
    // Same mapping name twice, different devices. First entry must win for the
    // gathered device path and the attached crypttab record.
    fx.crypttab = "data\t/dev/sda1\t-\tluks\ndata\t/dev/sdb1\t-\tluks\n".into();
    fx.block = vec!["/dev/sda1".into(), "/dev/sdb1".into()];
    fx.luks = HashMap::from([
        ("/dev/sda1".to_string(), "UUID-A".to_string()),
        ("/dev/sdb1".to_string(), "UUID-B".to_string()),
    ]);
    let (_dir, crypttab, runner, fs) = fx.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let devices = volcrypt::gather::gather_devices(&ctx).unwrap();
    let data = devices
        .iter()
        .find(|d| d.name == "data")
        .expect("data row present");
    assert_eq!(data.device_path.as_deref(), Some("/dev/sda1"));
    let entry = data.crypttab.as_ref().expect("crypttab entry attached");
    assert_eq!(entry.device, "/dev/sda1");
}

#[test]
fn detached_header_is_probed_instead_of_the_data_device() {
    let mut fx = Fixture::new();
    fx.crypttab = "data\t/dev/sda1\t-\tluks,header=/mnt/usb/hdr.img\n".into();
    fx.block = vec!["/dev/sda1".into()];
    fx.regular = vec!["/mnt/usb/hdr.img".into()];
    // Only the header file answers luksDump; the data device has no header.
    fx.luks = HashMap::from([("/mnt/usb/hdr.img".to_string(), "DETACHED-UUID".to_string())]);
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    match &device.header {
        HeaderProbe::Valid(header) => assert_eq!(header.uuid, "DETACHED-UUID"),
        other => panic!("expected the detached header probe, got {other:?}"),
    }
    assert_eq!(device.uid.as_deref(), Some("DETACHED-UUID"));
    assert_eq!(device.container.as_deref(), Some("/dev/sda1"));
    assert_eq!(device.device_path.as_deref(), Some("/dev/sda1"));
    assert!(
        !device
            .warnings
            .iter()
            .any(|warning| warning.code == "missing-header-file"),
        "{:?}",
        device.warnings
    );
    assert!(
        !device
            .warnings
            .iter()
            .any(|warning| warning.code == "invalid-header"),
        "{:?}",
        device.warnings
    );
}

#[test]
fn missing_detached_header_file_is_an_error_in_the_list() {
    let mut fx = Fixture::new();
    fx.crypttab = "data\t/dev/sda1\t-\tluks,header=/mnt/usb/hdr.img\n".into();
    fx.block = vec!["/dev/sda1".into()];
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device.header, HeaderProbe::Na);
    let warning = device
        .warnings
        .iter()
        .find(|warning| warning.code == "missing-header-file")
        .expect("missing-header-file warning");
    assert!(warning.message.contains("/mnt/usb/hdr.img"), "{warning:?}");
}

#[test]
fn invalid_detached_header_option_never_probes_the_data_device() {
    let mut fx = Fixture::new();
    fx.crypttab = "data\t/dev/sda1\t-\tluks,header=relative.img\n".into();
    fx.block = vec!["/dev/sda1".into()];
    // The data device has a perfectly valid header; it must still not be used.
    fx.luks = HashMap::from([("/dev/sda1".to_string(), "ON-DEVICE-UUID".to_string())]);
    let devices = gather(&mut fx);
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(
        device.header,
        HeaderProbe::Na,
        "the data device header leaked into a detached-header row"
    );
    assert_eq!(device.uid, None);
    assert!(
        device
            .warnings
            .iter()
            .any(|warning| warning.code == "missing-header-file"),
        "{:?}",
        device.warnings
    );
}

#[test]
fn hex_looking_display_name_is_not_resolved_as_alias() {
    let mut fx = Fixture::new();
    fx.parts = vec!["sda1".into()];
    fx.block = vec!["/dev/sda1".into()];
    fx.dumps.insert(
        "/dev/sda1".into(),
        "Version: 2\nUUID: 11111111-2222-3333-4444-555555555555\nLabel: cafe\nCipher name: aes\nCipher mode: xts-plain64\nKeyslots:\n  0: luks2\nTokens:\nDigests:\n".into(),
    );
    fx.luks.insert(
        "/dev/sda1".into(),
        "11111111-2222-3333-4444-555555555555".into(),
    );
    fx.labels.insert("/dev/sda1".into(), "cafe".into());
    let (_dir, crypttab, runner, fs) = fx.build();
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let devices = gather_devices(&ctx).unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].display_name(), "cafe");

    let resolved = volcrypt::gather::resolve_target_alias(&ctx, "cafe").unwrap();
    assert_eq!(resolved.target, "cafe");
    assert_eq!(resolved.display, None);
}
