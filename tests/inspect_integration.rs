//! Inspect-panel resolution tests (open custom mapper, offline entry, UUID
//! resolution, btrfs-aware mounts, LVM stacking).

use std::collections::HashMap;
use std::path::PathBuf;

use tempfile::TempDir;
use volcrypt::backend::{CommandOutput, PathMetadata};
use volcrypt::gather::{inspect_target, Context};
use volcrypt::model::{DeviceSource, HeaderProbe, LvmInfo, OpenState, VolumeFormat};
use volcrypt::testkit::{FakeFs, MockRunner};

#[derive(Default)]
struct World {
    crypttab: String,
    luks: HashMap<String, String>,
    dump: Option<String>,
    /// `luksDump --dump-json-metadata` output per device; absent = failure.
    json: HashMap<String, String>,
    bitlk: HashMap<String, String>,
    status: HashMap<String, String>,
    loop_backing: HashMap<String, String>,
    losetup_backing: HashMap<String, String>,
    regular: Vec<String>,
    file_sizes: HashMap<String, u64>,
    metadata: HashMap<String, PathMetadata>,
    open: Vec<String>,
    block: Vec<String>,
    mappers: Vec<String>,
    links: HashMap<String, String>,
    fields: HashMap<(String, String), String>,
    uuid_listing: Vec<(String, String)>,
    mounts: HashMap<String, Vec<String>>,
    mount_fields: HashMap<(String, String), String>,
    /// Child graph name (`dm-0`, `sda2`, `loop0`) -> parent graph name.
    graph_parents: HashMap<String, String>,
    /// Extra parent edges visible only to `lsblk -s` fallback (not the MAJ:MIN scan).
    fallback_parents: HashMap<String, String>,
    df: String,
    pvs: String,
    lvs: String,
}

struct Built {
    _dir: TempDir,
    crypttab: PathBuf,
    runner: MockRunner,
    fs: FakeFs,
}

impl World {
    fn build(&self) -> Built {
        let dir = TempDir::new().unwrap();
        let crypttab = dir.path().join("crypttab");
        std::fs::write(&crypttab, &self.crypttab).unwrap();

        let runner = MockRunner::new();
        let luks = self.luks.clone();
        let dump = self.dump.clone();
        let json = self.json.clone();
        let bitlk = self.bitlk.clone();
        let status = self.status.clone();
        let loop_backing = self.loop_backing.clone();
        runner.on("cryptsetup", move |args, _| match args.first().map(String::as_str) {
            Some("luksDump") => {
                if args.iter().any(|arg| arg == "--dump-json-metadata") {
                    let dev = args.last().map(String::as_str).unwrap_or("");
                    return match json.get(dev) {
                        Some(json) => CommandOutput::ok(json.clone()),
                        None => CommandOutput::fail(1, "no json"),
                    };
                }
                if let Some(dump) = &dump {
                    return CommandOutput::ok(dump.clone());
                }
                let dev = args.get(1).map(String::as_str).unwrap_or("");
                if luks.contains_key(dev) {
                    CommandOutput::ok("")
                } else {
                    CommandOutput::fail(1, "not luks")
                }
            }
            Some("bitlkDump") => {
                let dev = args.get(1).map(String::as_str).unwrap_or("");
                match bitlk.get(dev) {
                    Some(dump) => CommandOutput::ok(dump.clone()),
                    None => CommandOutput::fail(1, "not bitlk"),
                }
            }
            Some("luksUUID") => {
                let dev = args.get(1).map(String::as_str).unwrap_or("");
                match luks.get(dev) {
                    Some(uuid) => CommandOutput::ok(format!("{uuid}\n")),
                    None => CommandOutput::fail(1, "not luks"),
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
                        CommandOutput::ok(format!(
                            "  type: LUKS2\n  cipher: aes-xts-plain64\n  keysize: 512 bits\n  device: {dev}\n{loop_line}  mode: read/write\n"
                        ))
                    }
                    None => CommandOutput::fail(1, "not open"),
                }
            }
            Some("config") => CommandOutput::fail(1, ""),
            _ => CommandOutput::fail(1, ""),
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
            CommandOutput::ok(if open.is_empty() {
                String::new()
            } else {
                format!("{}\n", open.join("\n"))
            })
        });

        let fields = self.fields.clone();
        let uuid_listing = self.uuid_listing.clone();
        let open_for_lsblk = self.open.clone();
        let mappers_for_lsblk = self.mappers.clone();
        let block_for_lsblk = self.block.clone();
        let graph_parents = self.graph_parents.clone();
        let fallback_parents = self.fallback_parents.clone();
        runner.on("lsblk", move |args, _| {
            if args.iter().any(|a| a == "-s") && args.iter().any(|a| a == "NAME,PKNAME") {
                let dev = args.last().map(String::as_str).unwrap_or("");
                let name = dev.rsplit('/').next().unwrap_or(dev).to_string();
                let mut out = String::new();
                // Top of the inverse tree: the queried device itself has no holder.
                out.push_str(&format!("NAME=\"{name}\" PKNAME=\"\"\n"));
                let mut cur = name;
                let mut seen = std::collections::BTreeSet::new();
                loop {
                    if !seen.insert(cur.clone()) {
                        break;
                    }
                    let pk = fallback_parents
                        .get(&cur)
                        .or_else(|| graph_parents.get(&cur))
                        .cloned()
                        .unwrap_or_default();
                    if pk.is_empty() {
                        break;
                    }
                    // pk is below cur: NAME=pk is held by PKNAME=cur.
                    out.push_str(&format!("NAME=\"{pk}\" PKNAME=\"{cur}\"\n"));
                    cur = pk;
                }
                return CommandOutput::ok(out);
            }
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                let mut out = String::new();
                let mut names: Vec<String> = open_for_lsblk.clone();
                for m in &mappers_for_lsblk {
                    if !names.iter().any(|n| n == m) {
                        names.push(m.clone());
                    }
                }
                for (i, _name) in names.iter().enumerate() {
                    let dm = format!("dm-{i}");
                    let devno = format!("253:{i}");
                    let pkname = graph_parents.get(&dm).cloned().unwrap_or_default();
                    out.push_str(&format!(
                        "NAME=\"{dm}\" TYPE=\"crypt\" PKNAME=\"{pkname}\" SIZE=\"1G\" MAJ:MIN=\"{devno}\"\n"
                    ));
                }
                for (i, path) in block_for_lsblk.iter().enumerate() {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    let devno = format!("8:{i}");
                    let pkname = graph_parents.get(name).cloned().unwrap_or_default();
                    out.push_str(&format!(
                        "NAME=\"{name}\" TYPE=\"part\" PKNAME=\"{pkname}\" SIZE=\"1G\" MAJ:MIN=\"{devno}\"\n"
                    ));
                }
                return CommandOutput::ok(out);
            }
            if args.iter().any(|arg| arg == "NAME,TYPE") {
                return CommandOutput::ok("");
            }
            if args.iter().any(|arg| arg == "NAME,TYPE,FSTYPE,UUID,PKNAME") {
                return CommandOutput::ok("");
            }
            if args.iter().any(|arg| arg == "NAME,UUID") {
                return CommandOutput::ok(
                    uuid_listing
                        .iter()
                        .map(|(name, uuid)| format!("{name} {uuid}"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
            }
            if args.iter().any(|arg| arg == "--json") {
                return CommandOutput::fail(1, "");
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

        let mounts = self.mounts.clone();
        let mount_fields = self.mount_fields.clone();
        let open_for_findmnt = self.open.clone();
        let mappers_for_findmnt = self.mappers.clone();
        runner.on("findmnt", move |args, _| {
            let is_global = args.iter().any(|a| a.contains("MAJ:MIN"));
            if is_global {
                let mut names: Vec<String> = open_for_findmnt.clone();
                for m in &mappers_for_findmnt {
                    if !names.iter().any(|n| n == m) {
                        names.push(m.clone());
                    }
                }
                let mut out = String::new();
                for (i, name) in names.iter().enumerate() {
                    let devno = format!("253:{i}");
                    let source = format!("/dev/mapper/{name}");
                    if let Some(targets) = mounts.get(&source) {
                        for t in targets {
                            let fstype = mount_fields
                                .get(&(t.clone(), "FSTYPE".to_string()))
                                .cloned()
                                .unwrap_or_default();
                            let options = mount_fields
                                .get(&(t.clone(), "OPTIONS".to_string()))
                                .cloned()
                                .unwrap_or_default();
                            let fsroot = mount_fields
                                .get(&(t.clone(), "FSROOT".to_string()))
                                .cloned()
                                .unwrap_or_else(|| "/".into());
                            let uuid = mount_fields
                                .get(&(t.clone(), "UUID".to_string()))
                                .cloned()
                                .unwrap_or_default();
                            let label = mount_fields
                                .get(&(t.clone(), "LABEL".to_string()))
                                .cloned()
                                .unwrap_or_default();
                            let src = mount_fields
                                .get(&(t.clone(), "SOURCE".to_string()))
                                .cloned()
                                .unwrap_or_else(|| source.clone());
                            out.push_str(&format!(
                                "TARGET=\"{t}\" SOURCE=\"{src}\" FSTYPE=\"{fstype}\" OPTIONS=\"{options}\" FSROOT=\"{fsroot}\" UUID=\"{uuid}\" LABEL=\"{label}\" MAJ:MIN=\"{devno}\"\n"
                            ));
                        }
                    }
                }
                return CommandOutput::ok(out);
            }
            let field = args.get(2).map(String::as_str).unwrap_or("");
            let target = if let Some(pos) = args.iter().position(|a| a == "--") {
                args.get(pos + 1).map(String::as_str).unwrap_or("")
            } else {
                args.get(3).map(String::as_str).unwrap_or("")
            };
            if field == "TARGET" {
                let list = mounts.get(target).cloned().unwrap_or_default();
                return CommandOutput::ok(list.join("\n"));
            }
            match mount_fields.get(&(target.to_string(), field.to_string())) {
                Some(value) => CommandOutput::ok(format!("{value}\n")),
                None => CommandOutput::ok(""),
            }
        });

        let df = self.df.clone();
        runner.on("df", move |_, _| CommandOutput::ok(df.clone()));
        runner.on("blkid", |_, _| CommandOutput::ok(""));
        runner.on("stat", |_, _| CommandOutput::ok("600\n"));
        runner.on("findfs", |args, _| match args.first().map(String::as_str) {
            Some("UUID=root-uuid") => CommandOutput::ok("/dev/sda2\n"),
            _ => CommandOutput::fail(1, ""),
        });
        let pvs = self.pvs.clone();
        runner.on("pvs", move |_, _| CommandOutput::ok(pvs.clone()));
        let lvs = self.lvs.clone();
        runner.on("lvs", move |_, _| CommandOutput::ok(lvs.clone()));
        runner.on("vgs", |_, _| CommandOutput::ok(""));

        let mut fs = FakeFs::new();
        for path in &self.block {
            fs = fs.with_block(path);
        }
        for path in &self.regular {
            fs = fs.with_regular(path);
        }
        for (path, size) in &self.file_sizes {
            fs = fs.with_file_size(path, *size);
        }
        for (path, metadata) in &self.metadata {
            fs = fs.with_metadata(path, *metadata);
        }
        for mapper in &self.mappers {
            fs = fs.with_mapper(mapper);
        }
        for (from, to) in &self.links {
            fs = fs.with_link(from, to);
        }
        // Synthesize /dev/mapper symlinks for mount discovery.
        let mut mapper_names: Vec<String> = self.open.clone();
        for m in &self.mappers {
            if !mapper_names.iter().any(|n| n == m) {
                mapper_names.push(m.clone());
            }
        }
        if !mapper_names.is_empty() {
            let mut existing = fs.dirs.get("/dev/mapper").cloned().unwrap_or_default();
            for n in &mapper_names {
                if !existing.iter().any(|e| e == n) {
                    existing.push(n.clone());
                }
            }
            fs.dirs.insert("/dev/mapper".into(), existing);
            for (i, name) in mapper_names.iter().enumerate() {
                let link = format!("/dev/mapper/{name}");
                if !fs.links.contains_key(&link) {
                    fs = fs.with_link(link, format!("/dev/dm-{i}"));
                }
            }
        }

        Built {
            _dir: dir,
            crypttab,
            runner,
            fs,
        }
    }
}

/// Devices targeted by `luksDump --dump-json-metadata` calls.
fn json_dump_targets(runner: &MockRunner) -> Vec<String> {
    runner
        .calls_for("cryptsetup")
        .into_iter()
        .filter(|call| call.args.iter().any(|arg| arg == "--dump-json-metadata"))
        .map(|call| call.args.last().cloned().unwrap_or_default())
        .collect()
}

const LUKS2: &str = "\
LUKS header information
Version:        2
UUID:           ROOT-UUID-7
Label:          root
Cipher:         aes-xts-plain64
Cipher key:     512 bits
PBKDF:          argon2id
Time cost:      4
Memory:         1048576
Threads:        4
Keyslots:
  0: luks2
\tPBKDF:      argon2id
\tTime cost:  4
\tMemory:     1048576
\tThreads:    4
";

/// LUKS2 header with a PBKDF2 keyslot and a token whose text dump carries no
/// `Keyslot:` link (old cryptsetup); only the JSON metadata knows the link.
const LUKS2_TOKEN_NO_LINK: &str = "\
LUKS header information
Version:        2
UUID:           TOKEN-UUID
Cipher:         aes-xts-plain64
Cipher key:     512 bits
PBKDF:          argon2id
Time cost:      4
Memory:         1048576
Threads:        4
Keyslots:
  0: luks2
\tPBKDF:      argon2id
\tTime cost:  4
\tMemory:     1048576
\tThreads:    4
  1: luks2
\tPBKDF:      pbkdf2
\tHash:       sha256
\tIterations: 1000
Tokens:
  0: systemd-fido2
";

#[test]
fn open_custom_mapper_resolves_container_and_header() {
    let world = World {
        crypttab: "cryptroot\tUUID=root-uuid\tnone\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        status: HashMap::from([("cryptroot".into(), "/dev/sda2".into())]),
        open: vec!["cryptroot".into()],
        block: vec!["/dev/sda2".into()],
        mappers: vec!["cryptroot".into()],
        fields: HashMap::from([
            (
                ("/dev/sda2".to_string(), "MODEL".to_string()),
                "Samsung SSD".to_string(),
            ),
            (
                ("/dev/sda2".to_string(), "SIZE".to_string()),
                "500G".to_string(),
            ),
            (
                ("/dev/mapper/cryptroot".to_string(), "FSTYPE".to_string()),
                "ext4".to_string(),
            ),
            (
                ("/dev/mapper/cryptroot".to_string(), "UUID".to_string()),
                "fs-uuid".to_string(),
            ),
        ]),
        mounts: HashMap::from([("/dev/mapper/cryptroot".into(), vec!["/data".into()])]),
        mount_fields: HashMap::from([
            (
                ("/data".to_string(), "SOURCE".to_string()),
                "/dev/mapper/cryptroot".to_string(),
            ),
            (
                ("/data".to_string(), "FSTYPE".to_string()),
                "ext4".to_string(),
            ),
            (
                ("/data".to_string(), "OPTIONS".to_string()),
                "rw".to_string(),
            ),
        ]),
        df: "Size Used Avail Use%\n100G 40G 60G 40%\n".into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();

    assert_eq!(report.device.open, OpenState::Opened);
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda2"));
    assert!(matches!(report.device.header, HeaderProbe::Valid(_)));
    assert_eq!(report.device.uid.as_deref(), Some("ROOT-UUID-7"));
    assert_eq!(
        report.device.backing.as_ref().unwrap().model.as_deref(),
        Some("Samsung SSD")
    );
    assert_eq!(report.device.fs.as_ref().unwrap().fstype, "ext4");
    assert_eq!(report.device.mounts.len(), 1);
    assert_eq!(report.device.mounts[0].df.as_ref().unwrap().used, "40G");
    assert_eq!(
        report.open_mode.as_ref().unwrap().key_size.as_deref(),
        Some("512 bits")
    );
}

#[test]
fn inspect_reports_missing_keyfile_finding() {
    let world = World {
        crypttab: "secret /dev/sda1 /etc/volume-keys/secret.key luks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "UUID".into())]),
        dump: Some(LUKS2.into()),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "secret").unwrap();
    assert!(report
        .keyfile
        .as_ref()
        .is_some_and(|keyfile| !keyfile.exists));
    assert!(report.device.warnings.iter().any(|warning| {
        warning.code == "missing-keyfile" && warning.message.contains("/etc/volume-keys/secret.key")
    }));
}

#[test]
fn offline_crypttab_entry_has_no_backing_or_header() {
    let world = World {
        crypttab: "missing\t/dev/never-here-xyz\t-\t-\n".into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "missing").unwrap();
    assert_eq!(report.device.open, OpenState::Offline);
    assert_eq!(report.device.header, HeaderProbe::Na);
    assert!(report.device.backing.is_none());
    assert!(report.device.mounts.is_empty());
}

#[test]
fn uuid_specifier_resolves_for_closed_device() {
    let world = World {
        crypttab: "luks-root\tUUID=root-uuid\t-\t-\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        block: vec!["/dev/sda2".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "luks-root").unwrap();
    assert_eq!(report.device.open, OpenState::Closed);
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda2"));
    assert!(matches!(report.device.header, HeaderProbe::Valid(_)));
}

#[test]
fn closed_volume_reports_the_container_stack_and_stops_there() {
    let world = World {
        crypttab: "cryptroot\t/dev/sda2\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        block: vec!["/dev/sda".into(), "/dev/sda2".into()],
        graph_parents: HashMap::from([("sda2".into(), "sda".into())]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();

    assert_eq!(report.device.open, OpenState::Closed);
    assert!(report.device.mounts.is_empty());
    let names: Vec<&str> = report
        .device
        .stack
        .iter()
        .map(|node| node.name.as_str())
        .collect();
    assert_eq!(names, ["sda", "sda2"]);
}

#[test]
fn closed_file_container_reports_a_file_stack() {
    let path = "/home/u/vault.img";
    let world = World {
        crypttab: format!("vault\t{path}\t-\tluks\n"),
        luks: HashMap::from([(path.into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        regular: vec![path.into()],
        file_sizes: HashMap::from([(path.into(), 10 * 1024 * 1024)]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "vault").unwrap();

    assert_eq!(report.device.open, OpenState::Closed);
    let names: Vec<&str> = report
        .device
        .stack
        .iter()
        .map(|node| node.name.as_str())
        .collect();
    assert_eq!(names, [path]);
    assert_eq!(
        report.device.stack[0].kind,
        volcrypt::model::StackKind::File
    );
    assert!(report.device.stack[0].size.is_some());
}

#[test]
fn opened_file_container_without_mounts_reports_a_file_stack() {
    let path = "/tmp/crypttest";
    let world = World {
        crypttab: format!("crypttest\t{path}\t-\tluks\n"),
        luks: HashMap::from([(path.into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        status: HashMap::from([("crypttest".into(), "/dev/loop0".into())]),
        losetup_backing: HashMap::from([("/dev/loop0".into(), path.into())]),
        open: vec!["crypttest".into()],
        mappers: vec!["crypttest".into()],
        regular: vec![path.into()],
        file_sizes: HashMap::from([(path.into(), 35 * 1024 * 1024)]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "crypttest").unwrap();

    assert_eq!(report.device.open, OpenState::Opened);
    assert!(report.device.mounts.is_empty());
    let kinds: Vec<volcrypt::model::StackKind> =
        report.device.stack.iter().map(|node| node.kind).collect();
    assert_eq!(
        kinds,
        [
            volcrypt::model::StackKind::File,
            volcrypt::model::StackKind::Crypt
        ]
    );
}

#[test]
fn opened_unmounted_volume_resolves_full_ancestor_chain_via_fallback() {
    let world = World {
        crypttab: "cryptroot\t/dev/sda2\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        status: HashMap::from([("cryptroot".into(), "/dev/sda2".into())]),
        open: vec!["cryptroot".into()],
        mappers: vec!["cryptroot".into()],
        block: vec!["/dev/sda".into(), "/dev/sda2".into()],
        // The mapper has no PKNAME in the graph; the -s fallback provides it.
        fallback_parents: HashMap::from([("dm-0".into(), "sda2".into())]),
        graph_parents: HashMap::from([("sda2".into(), "sda".into())]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();

    assert_eq!(report.device.open, OpenState::Opened);
    assert!(report.device.mounts.is_empty());
    let names: Vec<&str> = report
        .device
        .stack
        .iter()
        .map(|node| node.name.as_str())
        .collect();
    assert_eq!(names.first().copied(), Some("sda"));
    assert_eq!(names.last().copied(), Some("cryptroot"));
    assert!(names.contains(&"sda2"), "missing partition: {names:?}");
}

#[test]
fn btrfs_subvolumes_share_df() {
    let world = World {
        crypttab: "data\t/dev/sda1\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        open: vec!["data".into()],
        block: vec!["/dev/sda1".into()],
        mappers: vec!["data".into()],
        mounts: HashMap::from([("/dev/mapper/data".into(), vec!["/".into(), "/home".into()])]),
        mount_fields: HashMap::from([
            (
                ("/".to_string(), "SOURCE".to_string()),
                "/dev/mapper/data".to_string(),
            ),
            (("/".to_string(), "FSTYPE".to_string()), "btrfs".to_string()),
            (("/".to_string(), "OPTIONS".to_string()), "rw".to_string()),
            (
                ("/home".to_string(), "SOURCE".to_string()),
                "/dev/mapper/data".to_string(),
            ),
            (
                ("/home".to_string(), "FSTYPE".to_string()),
                "btrfs".to_string(),
            ),
            (
                ("/home".to_string(), "OPTIONS".to_string()),
                "rw,subvol=home".to_string(),
            ),
        ]),
        df: "Source Size Used Avail Use% Target\n/dev/mapper/data 100G 40G 60G 40% /\n".into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "data").unwrap();
    assert_eq!(report.device.mounts.len(), 2);
    assert_eq!(
        report.device.mounts[0].df.as_ref().unwrap().used,
        report.device.mounts[1].df.as_ref().unwrap().used
    );
    assert!(
        report
            .device
            .mounts
            .iter()
            .all(|m| m.df.as_ref().is_some_and(|df| df.estimated)),
        "btrfs without btrfs-progs must mark df as an estimate: {:?}",
        report.device.mounts
    );
}

#[test]
fn inspect_resolves_unique_uuid_prefix() {
    let world = World {
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        block: vec!["/dev/sda2".into()],
        uuid_listing: vec![("sda2".into(), "ROOT-UUID-7".into())],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);

    let report = inspect_target(&ctx, "ROOT-UUID").unwrap();
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda2"));
    assert!(matches!(report.device.header, HeaderProbe::Valid(_)));

    let report = inspect_target(&ctx, "UUID=ROOT-UUID").unwrap();
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda2"));
}

#[test]
fn inspect_rejects_ambiguous_uuid_prefix() {
    let world = World {
        uuid_listing: vec![
            ("sda2".into(), "ROOT-UUID-7".into()),
            ("sda3".into(), "ROOT-UUID-8".into()),
        ],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);

    let err = inspect_target(&ctx, "ROOT-UUID").unwrap_err();
    assert!(err.to_string().contains("ambiguous"), "{err}");
    let err = inspect_target(&ctx, "UUID=ROOT-UUID").unwrap_err();
    assert!(err.to_string().contains("ambiguous"), "{err}");
}

#[test]
fn detects_luks_on_lvm_and_lvm_on_luks() {
    let world = World {
        crypttab: "cryptroot\t/dev/sda2\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        open: vec!["cryptroot".into()],
        block: vec!["/dev/sda2".into()],
        mappers: vec!["cryptroot".into()],
        pvs: "/dev/mapper/cryptroot|vg0\n".into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();
    assert_eq!(
        report.device.lvm,
        LvmInfo::LuksOnLvm {
            vgs: vec!["vg0".into()]
        }
    );

    let world = World {
        crypttab: "cryptroot\t/dev/vg0/data\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/vg0/data".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        block: vec!["/dev/vg0/data".into()],
        lvs: "/dev/vg0/data|vg0|data|||||\n".into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();
    assert_eq!(
        report.device.lvm,
        LvmInfo::LvmOnLuks {
            lv_path: "/dev/vg0/data".into(),
            vg: Some("vg0".into()),
            lv: Some("data".into()),
        }
    );
}

#[test]
fn lvm_report_restricts_to_inspected_vg_and_warns_on_thin_pool() {
    let world = World {
        crypttab: "cryptroot\t/dev/sda2\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        open: vec!["cryptroot".into()],
        block: vec!["/dev/sda2".into()],
        mappers: vec!["cryptroot".into()],
        pvs: "/dev/mapper/cryptroot|vg0\n/dev/sdb|vg1\n".into(),
        lvs: "/dev/vg0/root|vg0|root|50g|-wi-ao----||- |-\n\
              /dev/vg0/pool|vg0|pool|900g|twiaotz---||92.00|40.00\n\
              /dev/vg0/thin1|vg0|thin1|10g|Vwi-ao----|pool|92.00|40.00\n\
              /dev/vg1/other|vg1|other|10g|-wi-ao----||- |-\n"
            .into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();
    let lvm = report.lvm.as_ref().expect("lvm report");
    assert_eq!(
        lvm.vgs
            .iter()
            .map(|vg| vg.name.as_str())
            .collect::<Vec<_>>(),
        vec!["vg0"]
    );
    assert!(lvs_paths(lvm), "vg1 leaked: {:?}", lvm.lvs);
    assert_eq!(lvm.pools.len(), 1);
    assert_eq!(lvm.pools[0].data_percent, Some(92));
    assert!(
        report.device.warnings.iter().any(|w| {
            w.code == "thin-pool-nearly-full" && w.severity == volcrypt::model::Severity::Warn
        }),
        "{:?}",
        report.device.warnings
    );

    // Container is an LV (closed): its VG is still reported, unrelated excluded.
    let world = World {
        crypttab: "data\t/dev/vg0/data\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/vg0/data".into(), "ROOT-UUID-7".into())]),
        dump: Some(LUKS2.into()),
        block: vec!["/dev/vg0/data".into()],
        lvs: "/dev/vg0/data|vg0|data|10g|-wi-ao----||- |-\n/dev/vg1/other|vg1|other|10g|-wi-ao----||- |-\n".into(),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "data").unwrap();
    let lvm = report.lvm.as_ref().expect("lvm report for LV container");
    assert_eq!(lvm.vgs.len(), 1);
    assert_eq!(lvm.vgs[0].name, "vg0");
    assert!(lvs_paths(lvm), "{:?}", lvm.lvs);
}

fn lvs_paths(lvm: &volcrypt::model::LvmReport) -> bool {
    lvm.lvs.iter().all(|lv| lv.vg == "vg0") && !lvm.lvs.is_empty()
}

#[test]
fn inspect_path_target_binds_by_device_not_basename() {
    let world = World {
        crypttab: "sda1\t/dev/sdb1\t-\tluks\ndata\t/dev/sda1\t/keys/data.key\tluks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab.clone());

    let report = inspect_target(&ctx, "/dev/sda1").unwrap();
    assert_eq!(report.device.key, "data");
    assert_eq!(report.device.source, DeviceSource::Crypttab("data".into()));
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda1"));
    assert_eq!(report.device.container.as_deref(), Some("/dev/sda1"));
    assert_eq!(
        report.keyfile.as_ref().map(|keyfile| keyfile.path.as_str()),
        Some("/keys/data.key")
    );
    assert_eq!(report.device.open, OpenState::Closed);
}

#[test]
fn inspect_standalone_path_target_keeps_path_as_row_key() {
    let world = World {
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);

    let report = inspect_target(&ctx, "/dev/sda1").unwrap();
    assert_eq!(report.device.source, DeviceSource::Standalone);
    assert_eq!(report.device.open, OpenState::Closed);
    assert_eq!(report.device.key, "/dev/sda1");
}

#[test]
fn inspect_unknown_mapping_reports_configured_crypttab_path() {
    let built = World::default().build();
    let crypttab_path = built.crypttab.to_string_lossy().into_owned();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);

    let err = inspect_target(&ctx, "ghost").unwrap_err().to_string();
    assert_eq!(
        err,
        format!("mapping 'ghost' is neither in {crypttab_path} nor currently open")
    );
}

#[test]
fn inspect_standalone_open_mapper_without_crypttab_entry() {
    let world = World {
        status: HashMap::from([("custom".into(), "/dev/sda2".into())]),
        open: vec!["custom".into()],
        block: vec!["/dev/sda2".into()],
        mappers: vec!["custom".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);

    let report = inspect_target(&ctx, "custom").unwrap();
    assert_eq!(report.device.key, "custom");
    assert_eq!(report.device.source, DeviceSource::Standalone);
    assert_eq!(report.device.open, OpenState::Opened);
    assert_eq!(report.device.container.as_deref(), Some("/dev/sda2"));
    assert_eq!(report.device.device_path.as_deref(), Some("/dev/sda2"));
    assert!(report.device.crypttab.is_none());
}

#[test]
fn inspect_classifies_plain_from_crypttab() {
    let world = World {
        crypttab: "swap\t/dev/sda1\t-\tplain,cipher=aes-cbc-essiv:sha256\n".into(),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "swap").unwrap();
    assert_eq!(report.device.header, HeaderProbe::Plain);
    assert_eq!(report.device.format, VolumeFormat::Plain);
}

#[test]
fn inspect_reads_bitlocker_metadata_without_a_key() {
    let dump = "\
INFO: bitlk header information
\tVersion:\t2
\tGUID:\t\tBITLK-GUID-1
\tDescription:\tBitLocker volume
\tEncryption type:\tAES-XTS-Plain64
\tKey size:\t256 bits
";
    let world = World {
        crypttab: "bd\t/dev/sda1\t-\tbitlk\n".into(),
        bitlk: HashMap::from([("/dev/sda1".into(), dump.into())]),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "bd").unwrap();
    let HeaderProbe::Bitlk(header) = &report.device.header else {
        panic!("expected BitLocker header, got {:?}", report.device.header);
    };
    assert_eq!(header.guid.as_deref(), Some("BITLK-GUID-1"));
    assert_eq!(report.device.format, VolumeFormat::Bitlk);
    assert_eq!(report.device.uid.as_deref(), Some("BITLK-GUID-1"));
}

#[test]
fn inspect_populates_fstab_refs_from_configured_fstab() {
    let world = World {
        crypttab: "data\t/dev/sda1\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let fstab = built._dir.path().join("fstab");
    std::fs::write(&fstab, "UUID=DATA-UUID /mnt/data ext4 defaults 0 2\n").unwrap();
    let ctx = Context::new(&built.runner, &built.fs)
        .with_crypttab(built.crypttab)
        .with_fstab(fstab);

    let report = inspect_target(&ctx, "data").unwrap();
    assert_eq!(report.fstab.len(), 1);
    assert_eq!(report.fstab[0].spec, "UUID=DATA-UUID");
    assert_eq!(report.fstab[0].target, "/mnt/data");
}

#[test]
fn inspect_open_loop_backed_container_resolves_file_mounts_and_size() {
    let src = "/tmp/inspect-container.img";
    let world = World {
        crypttab: String::new(),
        dump: Some("Version: 2\nUUID: LOOP-UUID\nCipher: aes-xts-plain64\n".into()),
        open: vec!["vaultmap".into()],
        mappers: vec!["vaultmap".into()],
        status: HashMap::from([("vaultmap".to_string(), "/dev/loop0".to_string())]),
        loop_backing: HashMap::from([("vaultmap".to_string(), src.to_string())]),
        losetup_backing: HashMap::from([("/dev/loop0".to_string(), src.to_string())]),
        regular: vec![src.into()],
        file_sizes: HashMap::from([(src.to_string(), 1024 * 1024 * 1024)]),
        block: vec!["/dev/loop0".into()],
        graph_parents: HashMap::from([("dm-0".to_string(), "loop0".to_string())]),
        mounts: HashMap::from([(
            "/dev/mapper/vaultmap".to_string(),
            vec!["/mnt/vault".to_string()],
        )]),
        ..Default::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let report = inspect_target(&ctx, "vaultmap").unwrap();
    assert_eq!(report.device.open, OpenState::Opened);
    assert_eq!(report.device.container.as_deref(), Some(src));
    assert_eq!(report.device.device_path.as_deref(), Some(src));
    assert!(
        matches!(report.device.header, HeaderProbe::Valid(_)),
        "{:?}",
        report.device.header
    );
    assert_eq!(
        report
            .device
            .backing
            .as_ref()
            .and_then(|b| b.size.as_deref()),
        Some("1G")
    );
    assert_eq!(report.device.mounts.len(), 1);
    assert_eq!(report.device.mounts[0].target, "/mnt/vault");
    assert_eq!(
        report.device.mounts[0].stack.first().map(String::as_str),
        Some("loop0"),
        "stack: {:?}",
        report.device.mounts[0].stack
    );
    assert_eq!(
        report
            .open_mode
            .and_then(|mode| mode.loop_backing)
            .as_deref(),
        Some(src)
    );

    // Inspecting by the file path resolves to the same open mapper.
    let by_path = inspect_target(&ctx, src).unwrap();
    assert_eq!(by_path.device.open, OpenState::Opened);
    assert_eq!(by_path.device.mapper.as_deref(), Some("vaultmap"));
    assert_eq!(by_path.device.container.as_deref(), Some(src));

    // Opposite-direction alias: status reports the backing file under an
    // alias path, inspect is called with the canonical path.
    let alias = "/tmp/inspect-alias.img";
    let alias_world = World {
        crypttab: String::new(),
        dump: Some("Version: 2\nUUID: LOOP-UUID\nCipher: aes-xts-plain64\n".into()),
        open: vec!["vaultmap".into()],
        mappers: vec!["vaultmap".into()],
        status: HashMap::from([("vaultmap".to_string(), "/dev/loop0".to_string())]),
        loop_backing: HashMap::from([("vaultmap".to_string(), alias.to_string())]),
        regular: vec![src.into(), alias.into()],
        file_sizes: HashMap::from([
            (src.to_string(), 1024 * 1024 * 1024),
            (alias.to_string(), 1024 * 1024 * 1024),
        ]),
        block: vec!["/dev/loop0".into()],
        links: HashMap::from([(alias.to_string(), src.to_string())]),
        mounts: HashMap::from([(
            "/dev/mapper/vaultmap".to_string(),
            vec!["/mnt/vault".to_string()],
        )]),
        ..Default::default()
    };
    let built = alias_world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let by_canonical = inspect_target(&ctx, src).unwrap();
    assert_eq!(by_canonical.device.open, OpenState::Opened);
    assert_eq!(by_canonical.device.mapper.as_deref(), Some("vaultmap"));
    assert_eq!(by_canonical.device.mounts.len(), 1);
    assert_eq!(by_canonical.device.mounts[0].target, "/mnt/vault");

    // And vice versa: status reports the canonical path, inspect is called
    // with the alias path.
    let canonical_world = World {
        crypttab: String::new(),
        dump: Some("Version: 2\nUUID: LOOP-UUID\nCipher: aes-xts-plain64\n".into()),
        open: vec!["vaultmap".into()],
        mappers: vec!["vaultmap".into()],
        status: HashMap::from([("vaultmap".to_string(), "/dev/loop0".to_string())]),
        loop_backing: HashMap::from([("vaultmap".to_string(), src.to_string())]),
        regular: vec![src.into(), alias.into()],
        file_sizes: HashMap::from([
            (src.to_string(), 1024 * 1024 * 1024),
            (alias.to_string(), 1024 * 1024 * 1024),
        ]),
        block: vec!["/dev/loop0".into()],
        links: HashMap::from([(alias.to_string(), src.to_string())]),
        mounts: HashMap::from([(
            "/dev/mapper/vaultmap".to_string(),
            vec!["/mnt/vault".to_string()],
        )]),
        ..Default::default()
    };
    let built = canonical_world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let by_alias = inspect_target(&ctx, alias).unwrap();
    assert_eq!(by_alias.device.open, OpenState::Opened);
    assert_eq!(by_alias.device.mapper.as_deref(), Some("vaultmap"));
    assert_eq!(by_alias.device.container.as_deref(), Some(src));
    assert_eq!(by_alias.device.mounts.len(), 1);
    assert_eq!(by_alias.device.mounts[0].target, "/mnt/vault");
}

#[test]
fn inspect_open_loop_container_via_losetup_without_loop_line() {
    let src = "/tmp/inspect-losetup.img";
    let world = World {
        crypttab: String::new(),
        dump: Some("Version: 2\nUUID: LOOP-UUID\nCipher: aes-xts-plain64\n".into()),
        open: vec!["vaultmap".into()],
        mappers: vec!["vaultmap".into()],
        status: HashMap::from([("vaultmap".to_string(), "/dev/loop0".to_string())]),
        // No `loop:` line in status: only losetup knows the backing file.
        losetup_backing: HashMap::from([("/dev/loop0".to_string(), src.to_string())]),
        regular: vec![src.into()],
        file_sizes: HashMap::from([(src.to_string(), 1024 * 1024 * 1024)]),
        block: vec!["/dev/loop0".into()],
        mounts: HashMap::from([(
            "/dev/mapper/vaultmap".to_string(),
            vec!["/mnt/vault".to_string()],
        )]),
        ..Default::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);

    let by_mapper = inspect_target(&ctx, "vaultmap").unwrap();
    assert_eq!(by_mapper.device.open, OpenState::Opened);
    assert_eq!(by_mapper.device.container.as_deref(), Some(src));
    assert_eq!(by_mapper.device.device_path.as_deref(), Some(src));
    assert_eq!(
        by_mapper
            .device
            .backing
            .as_ref()
            .and_then(|b| b.size.as_deref()),
        Some("1G")
    );
    assert_eq!(by_mapper.device.mounts.len(), 1);

    let by_path = inspect_target(&ctx, src).unwrap();
    assert_eq!(by_path.device.open, OpenState::Opened);
    assert_eq!(by_path.device.mapper.as_deref(), Some("vaultmap"));
    assert_eq!(by_path.device.container.as_deref(), Some(src));
    assert_eq!(by_path.device.mounts.len(), 1);
    assert_eq!(by_path.device.mounts[0].target, "/mnt/vault");
}

#[test]
fn inspect_fstab_matches_inner_filesystem_uuid_in_addition_to_luks_uuid() {
    let world = World {
        crypttab: "data /dev/sda1 - luks\n".into(),
        open: vec!["data".into()],
        mappers: vec!["data".into()],
        block: vec!["/dev/sda1".into()],
        luks: HashMap::from([("/dev/sda1".to_string(), "LUKS-UUID".to_string())]),
        ..Default::default()
    };
    let built = world.build();
    let runner = built.runner;
    let fs = built.fs;
    let fstab = built._dir.path().join("fstab");
    std::fs::write(&fstab, "UUID=FS-UUID-1234 /mnt/data ext4 defaults 0 2\n").unwrap();
    runner.on("lsblk", |args, _| {
        let field = args.get(1).map(String::as_str).unwrap_or("");
        match field {
            "FSTYPE" => CommandOutput::ok("ext4\n"),
            "UUID" => CommandOutput::ok("FS-UUID-1234\n"),
            "LABEL" => CommandOutput::ok(""),
            _ => CommandOutput::ok(""),
        }
    });
    let ctx = Context::new(&runner, &fs)
        .with_crypttab(&built.crypttab)
        .with_fstab(fstab);
    let report = inspect_target(&ctx, "data").unwrap();
    assert!(
        report
            .fstab
            .iter()
            .any(|entry| entry.spec == "UUID=FS-UUID-1234" && entry.target == "/mnt/data"),
        "{report:#?}"
    );
}

#[test]
fn open_file_container_reports_mapper_size_when_file_size_unavailable() {
    let world = World {
        crypttab: "vault\t/tmp/vault.img\t-\tluks\n".into(),
        luks: HashMap::from([("/tmp/vault.img".into(), "FILE-UUID".into())]),
        dump: Some(LUKS2.into()),
        status: HashMap::from([("vault".into(), "/dev/loop7".into())]),
        loop_backing: HashMap::from([("vault".into(), "/tmp/vault.img".into())]),
        open: vec!["vault".into()],
        regular: vec!["/tmp/vault.img".into()],
        mappers: vec!["vault".into()],
        block: vec!["/dev/loop7".into(), "/dev/mapper/vault".into()],
        fields: HashMap::from([(
            ("/dev/mapper/vault".to_string(), "SIZE".to_string()),
            "1G".to_string(),
        )]),
        ..Default::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let report = inspect_target(&ctx, "vault").unwrap();
    let backing = report.device.backing.expect("backing info");
    assert_eq!(backing.size.as_deref(), Some("1G"));
}

#[test]
fn container_file_records_mode_uid_and_size() {
    let src = "/tmp/inspect-identity.img";
    let world = World {
        crypttab: format!("vault\t{src}\t-\tluks\n"),
        regular: vec![src.into()],
        file_sizes: HashMap::from([(src.to_string(), 4096)]),
        metadata: HashMap::from([(
            src.to_string(),
            PathMetadata {
                is_symlink: false,
                is_dir: false,
                mode: 0o640,
                uid: 1000,
                has_posix_acl: false,
            },
        )]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let report = inspect_target(&ctx, "vault").unwrap();
    let file = report.container_file.expect("container file identity");
    assert_eq!(file.path, src);
    assert_eq!(file.resolved, None);
    assert_eq!(file.size.as_deref(), Some("4K"));
    assert_eq!(file.mode.as_deref(), Some("0640"));
    assert_eq!(file.uid, Some(1000));
    assert!(!file.has_acl);
    assert!(!file.is_symlink);
}

#[test]
fn container_file_resolves_symlinks() {
    let link = "/tmp/inspect-link.img";
    let src = "/tmp/inspect-real.img";
    let world = World {
        crypttab: format!("vault\t{link}\t-\tluks\n"),
        regular: vec![link.into(), src.into()],
        file_sizes: HashMap::from([(link.to_string(), 1024 * 1024)]),
        links: HashMap::from([(link.to_string(), src.to_string())]),
        metadata: HashMap::from([
            (
                link.to_string(),
                PathMetadata {
                    is_symlink: true,
                    is_dir: false,
                    mode: 0o777,
                    uid: 0,
                    has_posix_acl: false,
                },
            ),
            (
                src.to_string(),
                PathMetadata {
                    is_symlink: false,
                    is_dir: false,
                    mode: 0o600,
                    uid: 1000,
                    has_posix_acl: false,
                },
            ),
        ]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let report = inspect_target(&ctx, "vault").unwrap();
    let file = report.container_file.expect("container file identity");
    assert_eq!(file.path, link);
    assert_eq!(file.resolved.as_deref(), Some(src));
    assert_eq!(file.mode.as_deref(), Some("0600"));
    assert_eq!(file.uid, Some(1000));
    assert!(file.is_symlink);
}

#[test]
fn container_file_reports_acl() {
    let src = "/tmp/inspect-acl.img";
    let world = World {
        crypttab: format!("vault\t{src}\t-\tluks\n"),
        regular: vec![src.into()],
        metadata: HashMap::from([(
            src.to_string(),
            PathMetadata {
                is_symlink: false,
                is_dir: false,
                mode: 0o600,
                uid: 0,
                has_posix_acl: true,
            },
        )]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let report = inspect_target(&ctx, "vault").unwrap();
    let file = report.container_file.expect("container file identity");
    assert!(file.has_acl);
}

#[test]
fn one_mount_inventory_scan_per_inspect_pass() {
    let world = World {
        crypttab: "data\t/dev/sda1\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        open: vec!["data".into()],
        block: vec!["/dev/sda1".into()],
        mappers: vec!["data".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    inspect_target(&ctx, "data").unwrap();
    let scans = built
        .runner
        .calls_for("findmnt")
        .iter()
        .filter(|call| call.args.iter().any(|arg| arg.contains("MAJ:MIN")))
        .count();
    assert_eq!(scans, 1, "the mount inventory must be scanned once");
}

#[test]
fn closed_volume_without_lvm_scans_no_mount_inventory() {
    let world = World {
        crypttab: "data\t/dev/sda1\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    inspect_target(&ctx, "data").unwrap();
    let scans = built
        .runner
        .calls_for("findmnt")
        .iter()
        .filter(|call| call.args.iter().any(|arg| arg.contains("MAJ:MIN")))
        .count();
    assert_eq!(scans, 0, "nothing is open, so no inventory is needed");
}

#[test]
fn closed_volume_with_a_mounted_descendant_has_no_mounts() {
    let world = World {
        crypttab: "data\t/dev/sda1\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "DATA-UUID".into())]),
        dump: Some(LUKS2.replace("ROOT-UUID-7", "DATA-UUID")),
        block: vec!["/dev/sda1".into()],
        // Forces the fallback mount inventory scan even though nothing is open.
        pvs: "/dev/sda1|vg0\n".into(),
        ..World::default()
    };
    let built = world.build();
    // The container itself (or something under it) is mounted, but the
    // volume is closed: mounts must only be attributed to an open mapper.
    built.runner.on("findmnt", |args, _| {
        if args.iter().any(|arg| arg.contains("MAJ:MIN")) {
            return CommandOutput::ok(
                "TARGET=\"/mnt/raw\" SOURCE=\"/dev/sda1\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u\" LABEL=\"\" MAJ:MIN=\"8:1\"\n",
            );
        }
        CommandOutput::ok("")
    });
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(&built.crypttab);
    let report = inspect_target(&ctx, "data").unwrap();
    assert_eq!(report.device.open, OpenState::Closed);
    assert!(
        report.device.mounts.is_empty(),
        "closed volume got mounts: {:?}",
        report.device.mounts
    );
}

#[test]
fn btrfs_subvolumes_on_luks_lvm_discovered_with_real_findmnt_fields() {
    // LUKS -> LVM -> btrfs, with real-world findmnt fields: anonymous fs devno
    // (0:33) and a btrfs subvolume suffix in SOURCE.
    let world = World {
        crypttab: "cryptroot\t/dev/sda2\t-\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "ROOT-UUID".into())]),
        dump: Some(LUKS2.into()),
        open: vec!["cryptroot".into()],
        block: vec!["/dev/sda2".into()],
        mappers: vec!["cryptroot".into(), "vg0-data".into()],
        df: "Size Used Avail Use%\n100G 40G 60G 40%\n".into(),
        ..World::default()
    };
    let built = world.build();

    // Override lsblk to describe the LUKS -> LVM chain.
    built.runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a.contains("MAJ:MIN")) {
            return CommandOutput::ok(
                "NAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
NAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
NAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"100G\" MAJ:MIN=\"253:1\"\n",
            );
        }
        if args.iter().any(|a| a == "NAME,TYPE") {
            return CommandOutput::ok("");
        }
        CommandOutput::ok("")
    });
    // Override findmnt global scan with real-world btrfs fields.
    built.runner.on("findmnt", |args, _| {
        let is_global = args.iter().any(|a| a.contains("MAJ:MIN"));
        if is_global {
            return CommandOutput::ok(
                "TARGET=\"/data\" SOURCE=\"/dev/mapper/vg0-data[/@data]\" FSTYPE=\"btrfs\" OPTIONS=\"rw,subvol=/@data\" FSROOT=\"/@data\" UUID=\"u-btrfs\" LABEL=\"l-btrfs\" MAJ:MIN=\"0:33\"\n\
TARGET=\"/data/logs\" SOURCE=\"/dev/mapper/vg0-data[/@logs]\" FSTYPE=\"btrfs\" OPTIONS=\"rw,subvol=/@logs\" FSROOT=\"/@logs\" UUID=\"u-btrfs\" LABEL=\"l-btrfs\" MAJ:MIN=\"0:33\"\n",
            );
        }
        CommandOutput::ok("")
    });

    let mut fs = built.fs;
    fs = fs
        .with_link("/dev/mapper/cryptroot", "/dev/dm-0")
        .with_link("/dev/mapper/vg0-data", "/dev/dm-1");
    fs.dirs.insert(
        "/dev/mapper".into(),
        vec!["cryptroot".into(), "vg0-data".into()],
    );

    let ctx = Context::new(&built.runner, &fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();
    assert_eq!(report.device.mounts.len(), 2, "{:#?}", report.device.mounts);
    assert!(report.device.mounts.iter().any(|m| m.target == "/data"));
    assert!(report
        .device
        .mounts
        .iter()
        .any(|m| m.target == "/data/logs"));
    // Same btrfs filesystem => shared capacity key.
    assert_eq!(
        report.device.mounts[0].capacity_key,
        report.device.mounts[1].capacity_key
    );
    // No btrfs-progs in this world => df fallback is marked as an estimate.
    assert!(
        report
            .device
            .mounts
            .iter()
            .all(|m| m.df.as_ref().is_some_and(|df| df.estimated)),
        "{:#?}",
        report.device.mounts
    );
}

#[test]
fn inspect_enriches_tokens_from_one_json_dump() {
    let json = r#"{"tokens":{"0":{"type":"systemd-fido2","keyslots":["1"],"fido2-rp":"io.systemd.cryptsetup"}}}"#;
    let world = World {
        crypttab: "tokendata /dev/sda1 - luks,fido2-device=auto\n".into(),
        luks: HashMap::from([("/dev/sda1".into(), "TOKEN-UUID".into())]),
        dump: Some(LUKS2_TOKEN_NO_LINK.into()),
        json: HashMap::from([("/dev/sda1".into(), json.into())]),
        block: vec!["/dev/sda1".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "tokendata").unwrap();

    let header = report.device.header.header().expect("valid LUKS2 header");
    assert_eq!(header.tokens[0].keyslots, vec![1]);
    assert_eq!(
        header.tokens[0]
            .metadata
            .get("fido2-rp")
            .map(String::as_str),
        Some("io.systemd.cryptsetup")
    );
    assert!(
        !report
            .device
            .warnings
            .iter()
            .any(|warning| warning.code == "keyslot-pbkdf2"),
        "the JSON-enriched token link did not silence the pbkdf2 warning: {:?}",
        report.device.warnings
    );
    assert!(
        !report
            .device
            .warnings
            .iter()
            .any(|warning| warning.code == "token-not-enrolled"),
        "crypttab fido2 option did not match the structured token kind: {:?}",
        report.device.warnings
    );
    // One enrichment dump only, on the device that carries the header.
    assert_eq!(json_dump_targets(&built.runner), vec!["/dev/sda1"]);
}

#[test]
fn inspect_enriches_tokens_from_the_detached_header_not_the_data_device() {
    let header_path = "/etc/luks/header.img";
    let json = r#"{"tokens":{"0":{"type":"systemd-fido2","keyslots":["1"],"fido2-rp":"io.systemd.cryptsetup"}}}"#;
    let world = World {
        crypttab: format!("tokendata /dev/sda1 - luks,header={header_path}\n"),
        luks: HashMap::from([("/dev/sda1".into(), "TOKEN-UUID".into())]),
        dump: Some(LUKS2_TOKEN_NO_LINK.into()),
        json: HashMap::from([(header_path.into(), json.into())]),
        block: vec!["/dev/sda1".into()],
        regular: vec![header_path.into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "tokendata").unwrap();

    // The JSON dump is keyed by path in the mock: a probe of the data device
    // would neither enrich nor appear here.
    assert_eq!(json_dump_targets(&built.runner), vec![header_path]);
    let header = report.device.header.header().expect("valid LUKS2 header");
    assert_eq!(header.tokens[0].keyslots, vec![1]);
    assert_eq!(
        header.tokens[0]
            .metadata
            .get("fido2-rp")
            .map(String::as_str),
        Some("io.systemd.cryptsetup")
    );
}

#[test]
fn inspect_never_probes_the_data_device_for_an_invalid_header_option() {
    let world = World {
        crypttab: "data /dev/sda1 - luks,header=relative.img\n".into(),
        block: vec!["/dev/sda1".into()],
        luks: HashMap::from([("/dev/sda1".to_string(), "ON-DEVICE-UUID".to_string())]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab);
    let report = inspect_target(&ctx, "data").unwrap();
    assert_eq!(
        report.device.header,
        HeaderProbe::Na,
        "the data device header leaked into a detached-header report"
    );
    assert_eq!(report.device.uid, None);
    assert!(
        report
            .device
            .warnings
            .iter()
            .any(|warning| warning.code == "missing-header-file"),
        "{:?}",
        report.device.warnings
    );
}

#[test]
fn inspect_global_scans_are_bounded() {
    // opened LUKS2: 1 dmsetup, 1 losetup, 1 lsblk tree, 1 findmnt
    let world = World {
        crypttab: "cryptroot\tUUID=root-uuid\tnone\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "root-uuid".into())]),
        dump: Some(LUKS2.to_string()),
        status: HashMap::from([("cryptroot".into(), "/dev/sda2".into())]),
        open: vec!["cryptroot".into()],
        block: vec!["/dev/sda2".into()],
        mappers: vec!["cryptroot".into()],
        mounts: HashMap::from([("cryptroot".into(), vec!["/mnt".into()])]),
        mount_fields: HashMap::from([
            (
                ("/mnt".into(), "SOURCE".into()),
                "/dev/mapper/cryptroot".into(),
            ),
            (("/mnt".into(), "FSTYPE".into()), "ext4".into()),
            (("/mnt".into(), "UUID".into()), "fs-uuid".into()),
            (("/mnt".into(), "MAJ:MIN".into()), "253:0".into()),
        ]),
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab.clone());
    let _ = inspect_target(&ctx, "cryptroot").unwrap();

    let dmsetup = built.runner.calls_for("dmsetup");
    assert_eq!(dmsetup.len(), 1, "dmsetup calls: {dmsetup:?}");

    let losetup = built.runner.calls_for("losetup");
    assert_eq!(losetup.len(), 1, "losetup calls: {losetup:?}");

    let findmnt = built.runner.calls_for("findmnt");
    let findmnt_scans: Vec<_> = findmnt
        .iter()
        .filter(|c| {
            c.args
                .iter()
                .any(|a| a == "TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT,UUID,LABEL,MAJ:MIN")
        })
        .collect();
    assert_eq!(findmnt_scans.len(), 1, "findmnt scans: {findmnt:?}");

    let lsblk = built.runner.calls_for("lsblk");
    let tree_scans: Vec<_> = lsblk
        .iter()
        .filter(|c| {
            c.args.iter().any(|a| a.contains("MAJ:MIN")) && !c.args.iter().any(|a| a == "-s")
        })
        .collect();
    assert_eq!(tree_scans.len(), 1, "lsblk tree scans: {lsblk:?}");
    assert_eq!(lsblk.len(), 5, "total lsblk calls: {lsblk:?}");
}

#[test]
fn inspect_closed_non_lvm_skips_findmnt_scan() {
    let world = World {
        crypttab: "cryptroot\tUUID=root-uuid\tnone\tluks\n".into(),
        luks: HashMap::from([("/dev/sda2".into(), "root-uuid".into())]),
        dump: Some(LUKS2.to_string()),
        block: vec!["/dev/sda2".into()],
        ..World::default()
    };
    let built = world.build();
    let ctx = Context::new(&built.runner, &built.fs).with_crypttab(built.crypttab.clone());
    let _ = inspect_target(&ctx, "cryptroot").unwrap();

    let findmnt = built.runner.calls_for("findmnt");
    let findmnt_scans: Vec<_> = findmnt
        .iter()
        .filter(|c| {
            c.args
                .iter()
                .any(|a| a == "TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT,UUID,LABEL,MAJ:MIN")
        })
        .collect();
    assert_eq!(findmnt_scans.len(), 0, "findmnt scans: {findmnt:?}");
}

#[test]
fn inspect_skips_status_for_non_crypt_dm_devices() {
    // lsblk tree reports a crypt mapper and an LVM lv; only the crypt target should be
    // queried via cryptsetup status at most once.
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "cryptroot\tUUID=root-uuid\tnone\tluks\n").unwrap();

    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("cryptroot\nvg0-lv0\n"));
    runner.on("losetup", |_args, _| CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| match args.first().map(String::as_str) {
        Some("luksDump") => CommandOutput::ok(LUKS2.to_string()),
        Some("status") => {
            let mapper = args.get(1).map(String::as_str).unwrap_or("");
            if mapper == "cryptroot" {
                CommandOutput::ok("  type: LUKS2\n  cipher: aes-xts-plain64\n  keysize: 512 bits\n  device: /dev/sda2\n  mode: read/write\n")
            } else {
                CommandOutput::fail(1, "not open")
            }
        }
        Some("config") => CommandOutput::fail(1, ""),
        Some("luksUUID") => CommandOutput::ok("root-uuid\n"),
        _ => CommandOutput::fail(1, ""),
    });
    runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a.contains("MAJ:MIN")) && !args.iter().any(|a| a == "-s") {
            return CommandOutput::ok(
                "NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"1G\" MAJ:MIN=\"253:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n\
                 NAME=\"vg0-lv0\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:1\" FSTYPE=\"ext4\" UUID=\"lv-uuid\" LABEL=\"\"\n\
                 NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\" FSTYPE=\"crypto_LUKS\" UUID=\"root-uuid\" LABEL=\"\"\n\
                 NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n".to_string(),
            );
        }
        if args.iter().any(|a| a == "-s") {
            return CommandOutput::ok("");
        }
        if args.iter().any(|a| a == "FSTYPE,UUID,LABEL") {
            return CommandOutput::ok("FSTYPE=\"\" UUID=\"\" LABEL=\"\"");
        }
        if args.iter().any(|a| a.contains("MODEL")) {
            return CommandOutput::ok("MODEL=\"\" SIZE=\"50G\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\" PARTNAME=\"\" PARTLABEL=\"\" PKNAME=\"sda\" SERIAL=\"\" WWN=\"\"");
        }
        CommandOutput::ok("")
    });
    runner.on("findmnt", |_args, _| CommandOutput::ok(""));
    runner.on("lvs", |_, _| CommandOutput::fail(1, ""));
    runner.on("pvs", |_, _| CommandOutput::fail(1, ""));
    runner.on("vgs", |_, _| CommandOutput::fail(1, ""));

    let fs = FakeFs::new()
        .with_mapper("cryptroot")
        .with_block("/dev/sda2");
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let _ = inspect_target(&ctx, "cryptroot").unwrap();

    let status_calls: Vec<_> = runner
        .calls_for("cryptsetup")
        .into_iter()
        .filter(|c| c.args.first().map(String::as_str) == Some("status"))
        .collect();
    assert_eq!(status_calls.len(), 1, "status calls: {status_calls:?}");
    assert_eq!(
        status_calls[0].args.get(1).map(String::as_str),
        Some("cryptroot")
    );

    let losetup = runner.calls_for("losetup");
    assert_eq!(losetup.len(), 1, "losetup calls: {losetup:?}");
}

#[test]
fn inspect_luks_on_lvm_uses_lv_container_and_single_status() {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "cryptroot\t/dev/mapper/vg0-lv\tnone\tluks\n").unwrap();

    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("cryptroot\nvg0-lv\n"));
    runner.on("losetup", |_args, _| CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| match args.first().map(String::as_str) {
        Some("luksDump") => CommandOutput::ok(LUKS2.to_string()),
        Some("status") => {
            let mapper = args.get(1).map(String::as_str).unwrap_or("");
            if mapper == "cryptroot" {
                CommandOutput::ok("  type: LUKS2\n  cipher: aes-xts-plain64\n  keysize: 512 bits\n  device: /dev/dm-0\n  mode: read/write\n")
            } else {
                CommandOutput::fail(1, "not open")
            }
        }
        Some("config") => CommandOutput::fail(1, ""),
        Some("luksUUID") => CommandOutput::ok("root-uuid\n"),
        _ => CommandOutput::fail(1, ""),
    });
    runner.on("lsblk", |args, _| {
        if args.iter().any(|a| a.contains("MAJ:MIN")) && !args.iter().any(|a| a == "-s") {
            return CommandOutput::ok(
                "NAME=\"cryptroot\" KNAME=\"dm-5\" TYPE=\"crypt\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:5\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n\
                 NAME=\"vg0-lv\" KNAME=\"dm-0\" TYPE=\"lvm\" PKNAME=\"sda2\" SIZE=\"50G\" MAJ:MIN=\"253:0\" FSTYPE=\"crypto_LUKS\" UUID=\"root-uuid\" LABEL=\"\"\n\
                 NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\" FSTYPE=\"LVM2_member\" UUID=\"\" LABEL=\"\"\n\
                 NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"200G\" MAJ:MIN=\"8:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n".to_string(),
            );
        }
        if args.iter().any(|a| a == "-s") {
            return CommandOutput::ok("");
        }
        if args.iter().any(|a| a == "FSTYPE,UUID,LABEL") {
            return CommandOutput::ok("FSTYPE=\"\" UUID=\"\" LABEL=\"\"");
        }
        if args.iter().any(|a| a.contains("MODEL")) {
            return CommandOutput::ok("MODEL=\"Disk\" SIZE=\"100G\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\" PARTNAME=\"\" PARTLABEL=\"\" PKNAME=\"sda\" SERIAL=\"\" WWN=\"\"");
        }
        CommandOutput::ok("")
    });
    runner.on("findmnt", |_args, _| CommandOutput::ok(""));
    runner.on("lvm", |args, _| {
        if args.first().map(String::as_str) == Some("fullreport") {
            return CommandOutput::ok("{\"report\":[]}".to_string());
        }
        CommandOutput::fail(1, "")
    });
    runner.on("lvs", |_, _| CommandOutput::fail(1, ""));
    runner.on("pvs", |_, _| CommandOutput::fail(1, ""));
    runner.on("vgs", |_, _| CommandOutput::fail(1, ""));

    let fs = FakeFs::new()
        .with_mapper("cryptroot")
        .with_mapper("vg0-lv")
        .with_block("/dev/mapper/vg0-lv")
        .with_block("/dev/dm-0")
        .with_block("/dev/dm-5")
        .with_block("/dev/sda2");
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();

    // Container is the LV path (stable mapper spelling).
    assert_eq!(
        report.device.container.as_deref(),
        Some("/dev/mapper/vg0-lv")
    );
    // Header probe targeted the LV path.
    let luks_dump_calls: Vec<_> = runner
        .calls_for("cryptsetup")
        .into_iter()
        .filter(|c| c.args.first().map(String::as_str) == Some("luksDump"))
        .collect();
    assert!(
        luks_dump_calls
            .iter()
            .any(|c| c.args.iter().any(|a| a == "/dev/mapper/vg0-lv")),
        "luksDump calls: {luks_dump_calls:?}"
    );
    // Exactly one status call for the target.
    let status_calls: Vec<_> = runner
        .calls_for("cryptsetup")
        .into_iter()
        .filter(|c| c.args.first().map(String::as_str) == Some("status"))
        .collect();
    assert_eq!(status_calls.len(), 1, "status calls: {status_calls:?}");
    assert_eq!(
        status_calls[0].args.get(1).map(String::as_str),
        Some("cryptroot")
    );

    let stack_names: Vec<String> = report.device.stack.iter().map(|n| n.name.clone()).collect();
    assert!(
        stack_names
            .iter()
            .any(|n| n.contains("vg0-lv") || n == "dm-0"),
        "stack should show LV: {stack_names:?}"
    );
}

/// Bespoke inspect world with a full lsblk tree (NAME/KNAME/TYPE/PKNAME/
/// FSTYPE/... rows), unlike `World` whose tree rows carry no FSTYPE column.
struct BespokeInspect {
    _dir: TempDir,
    crypttab: PathBuf,
    runner: MockRunner,
    fs: FakeFs,
}

fn bespoke_inspect(
    tree_rows: &str,
    dm_names: &str,
    lvs_out: &str,
    fullreport: Option<&str>,
    fs_fields: HashMap<String, (String, String, String)>,
) -> BespokeInspect {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "cryptroot\t/dev/sda2\t-\tluks\n").unwrap();

    let runner = MockRunner::new();
    let dm = dm_names.to_string();
    runner.on("dmsetup", move |_, _| CommandOutput::ok(dm.clone()));
    runner.on("losetup", |_, _| CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| {
        if args.iter().any(|a| a == "--dump-json-metadata") {
            return CommandOutput::fail(1, "no json");
        }
        match args.first().map(String::as_str) {
            Some("luksDump") => CommandOutput::ok(LUKS2.to_string()),
            Some("status") => {
                let mapper = args.get(1).map(String::as_str).unwrap_or("");
                if mapper == "cryptroot" {
                    CommandOutput::ok("  type: LUKS2\n  cipher: aes-xts-plain64\n  keysize: 512 bits\n  device: /dev/sda2\n  mode: read/write\n")
                } else {
                    CommandOutput::fail(1, "not open")
                }
            }
            Some("luksUUID") => CommandOutput::ok("ROOT-UUID-7\n"),
            _ => CommandOutput::fail(1, ""),
        }
    });
    let tree = tree_rows.to_string();
    runner.on("lsblk", move |args, _| {
        if args.iter().any(|a| a == "-s") {
            return CommandOutput::ok("");
        }
        if args.iter().any(|a| a.contains("MAJ:MIN")) {
            return CommandOutput::ok(tree.clone());
        }
        if args.iter().any(|a| a == "FSTYPE,UUID,LABEL") {
            let dev = args.last().map(String::as_str).unwrap_or("");
            let (f, u, l) = fs_fields
                .get(dev)
                .cloned()
                .unwrap_or_else(|| (String::new(), String::new(), String::new()));
            return CommandOutput::ok(format!(
                "FSTYPE=\"{f}\" UUID=\"{u}\" LABEL=\"{l}\"\n"
            ));
        }
        if args.iter().any(|a| a.contains("MODEL,SIZE")) {
            return CommandOutput::ok("MODEL=\"TestDisk\" SIZE=\"500G\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\" PARTNAME=\"\" PARTLABEL=\"\" PKNAME=\"sda\" SERIAL=\"SER1\" WWN=\"\"\n");
        }
        CommandOutput::ok("")
    });
    runner.on("findmnt", |_, _| CommandOutput::ok(""));
    runner.on("df", |_, _| CommandOutput::ok(""));
    runner.on("blkid", |_, _| CommandOutput::ok(""));
    runner.on("stat", |_, _| CommandOutput::ok("600\n"));
    runner.on("findfs", |_, _| CommandOutput::fail(1, ""));
    let fr = fullreport.map(str::to_string);
    runner.on("lvm", move |_, _| match &fr {
        Some(json) => CommandOutput::ok(json.clone()),
        None => CommandOutput::fail(1, "no fullreport"),
    });
    runner.on("pvs", |_, _| {
        CommandOutput::ok("/dev/mapper/cryptroot|vg0\n")
    });
    runner.on("vgs", |_, _| CommandOutput::ok("vg0|100.00g|10.00g|8\n"));
    let lvs = lvs_out.to_string();
    runner.on("lvs", move |_, _| CommandOutput::ok(lvs.clone()));

    let mut fs = FakeFs::new()
        .with_block("/dev/sda2")
        .with_block("/dev/sda")
        .with_mapper("cryptroot");
    for i in 0..9 {
        fs = fs.with_block(format!("/dev/dm-{i}"));
    }
    for name in dm_names.lines() {
        if !name.is_empty() {
            fs = fs.with_mapper(name);
        }
    }
    BespokeInspect {
        _dir: dir,
        crypttab,
        runner,
        fs,
    }
}

#[allow(clippy::too_many_arguments)]
fn tree_row(
    name: &str,
    kname: &str,
    kind: &str,
    pkname: &str,
    devno: &str,
    fstype: &str,
    uuid: &str,
    label: &str,
    model: &str,
    serial: &str,
) -> String {
    format!(
        "NAME=\"{name}\" KNAME=\"{kname}\" TYPE=\"{kind}\" PKNAME=\"{pkname}\" SIZE=\"10G\" MAJ:MIN=\"{devno}\" FSTYPE=\"{fstype}\" UUID=\"{uuid}\" LABEL=\"{label}\" MODEL=\"{model}\" SERIAL=\"{serial}\" WWN=\"\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\" PARTNAME=\"\" PARTLABEL=\"\"\n"
    )
}

#[test]
fn inspect_k_lv_uses_snapshot_identity_without_per_lv_probes() {
    let mut tree = String::new();
    tree.push_str(&tree_row(
        "sda", "sda", "disk", "", "8:0", "", "", "", "TestDisk", "SER1",
    ));
    tree.push_str(&tree_row(
        "sda2",
        "sda2",
        "part",
        "sda",
        "8:2",
        "crypto_LUKS",
        "ROOT-UUID-7",
        "",
        "",
        "",
    ));
    tree.push_str(&tree_row(
        "cryptroot",
        "dm-0",
        "crypt",
        "sda2",
        "253:0",
        "LVM2_member",
        "",
        "",
        "",
        "",
    ));
    let lv_fstypes = [
        ("lv0", "ext4", "lv0-uuid", "rootfs"),
        ("lv1", "xfs", "lv1-uuid", "data"),
        ("lv2", "ext4", "lv2-uuid", ""),
        ("lv3", "btrfs", "lv3-uuid", ""),
        ("lv4", "swap", "swap-uuid", ""),
        ("lv5", "", "", ""),
        ("lv6", "", "", ""),
        ("lv7", "ext4", "lv7-uuid", ""),
    ];
    for (i, (lv, fstype, uuid, label)) in lv_fstypes.iter().enumerate() {
        tree.push_str(&tree_row(
            &format!("vg0-{lv}"),
            &format!("dm-{}", i + 1),
            "lvm",
            "dm-0",
            &format!("253:{}", i + 1),
            fstype,
            uuid,
            label,
            "",
            "",
        ));
    }
    let mut lvs_out = String::new();
    for i in 0..8 {
        let attr = if i == 6 { "twiaotz---" } else { "-wi-ao----" };
        let pct = if i == 6 { "|50.00|10.00" } else { "|- |-" };
        lvs_out.push_str(&format!("/dev/vg0/lv{i}|vg0|lv{i}|10g|{attr}|{pct}\n"));
    }
    let mut fs_fields: HashMap<String, (String, String, String)> = HashMap::new();
    for (lv, fstype, uuid, label) in lv_fstypes {
        fs_fields.insert(
            format!("/dev/vg0/{lv}"),
            (fstype.to_string(), uuid.to_string(), label.to_string()),
        );
    }
    fs_fields.insert(
        "/dev/mapper/cryptroot".into(),
        ("LVM2_member".into(), String::new(), String::new()),
    );

    let world = bespoke_inspect(
        &tree,
        "cryptroot\nvg0-lv0\nvg0-lv1\nvg0-lv2\nvg0-lv3\nvg0-lv4\nvg0-lv5\nvg0-lv6\nvg0-lv7\n",
        &lvs_out,
        None,
        fs_fields,
    );
    let ctx = Context::new(&world.runner, &world.fs).with_crypttab(world.crypttab.clone());
    let report = inspect_target(&ctx, "cryptroot").unwrap();

    // lv4 swap, lv5 empty-FSTYPE and lv6 thin pool are excluded; the mapper
    // itself is an LVM PV, not a mountable filesystem.
    let sources: Vec<&str> = report.available.iter().map(|a| a.source.as_str()).collect();
    assert_eq!(
        sources,
        vec![
            "/dev/vg0/lv0",
            "/dev/vg0/lv1",
            "/dev/vg0/lv2",
            "/dev/vg0/lv3",
            "/dev/vg0/lv7"
        ]
    );
    let lv0 = report
        .available
        .iter()
        .find(|a| a.source == "/dev/vg0/lv0")
        .unwrap();
    assert_eq!(lv0.fstype.as_deref(), Some("ext4"));
    assert_eq!(lv0.uuid.as_deref(), Some("lv0-uuid"));
    assert_eq!(lv0.label.as_deref(), Some("rootfs"));

    let lsblk_calls = world.runner.calls_for("lsblk");
    let per_lv = lsblk_calls
        .iter()
        .filter(|c| c.args.iter().any(|a| a == "FSTYPE,UUID,LABEL"))
        .count();
    assert_eq!(per_lv, 0, "per-LV lsblk probes: {lsblk_calls:?}");
    let backing_probes = lsblk_calls
        .iter()
        .filter(|c| c.args.iter().any(|a| a.contains("MODEL,SIZE")))
        .count();
    assert_eq!(backing_probes, 0, "backing probes: {lsblk_calls:?}");
    assert_eq!(world.runner.calls_for("blkid").len(), 0);
    let tree_scans = lsblk_calls
        .iter()
        .filter(|c| {
            c.args.iter().any(|a| a.contains("MAJ:MIN")) && !c.args.iter().any(|a| a == "-s")
        })
        .count();
    assert_eq!(tree_scans, 1, "tree scans: {lsblk_calls:?}");

    // Backing model/serial come from the tree ancestor walk, not a probe.
    let backing = report.device.backing.as_ref().expect("backing");
    assert_eq!(backing.model.as_deref(), Some("TestDisk"));
    assert_eq!(backing.serial.as_deref(), Some("SER1"));
}

const FULLREPORT_JSON: &str = r#"{"report":[{"pv":[{"pv_name":"/dev/mapper/cryptroot","vg_name":"vg0"}],"vg":[{"vg_name":"vg0","vg_size":"100.00g","vg_free":"10.00g","lv_count":"1"}],"lv":[{"lv_path":"/dev/vg0/lv0","vg_name":"vg0","lv_name":"lv0","lv_size":"10g","lv_attr":"-wi-ao----","pool_lv":"","data_percent":"","metadata_percent":""}]}]}"#;

const FULLREPORT_THIN_JSON: &str = r#"{"report":[{"pv":[{"pv_name":"/dev/mapper/cryptroot","vg_name":"vg0"}],"vg":[{"vg_name":"vg0","vg_size":"100.00g","vg_free":"10.00g","lv_count":"8"}],"lv":[{"lv_path":"/dev/vg0/root","vg_name":"vg0","lv_name":"root","lv_size":"50g","lv_attr":"-wi-ao----","pool_lv":"","data_percent":"","metadata_percent":""},{"lv_path":"/dev/vg0/pool","vg_name":"vg0","lv_name":"pool","lv_size":"900g","lv_attr":"twiaotz---","pool_lv":"","data_percent":"92.50","metadata_percent":"40.00"},{"lv_path":"/dev/vg0/thin1","vg_name":"vg0","lv_name":"thin1","lv_size":"10g","lv_attr":"Vwi-ao----","pool_lv":"pool","data_percent":"92.50","metadata_percent":"40.00"}]}]}"#;

#[test]
fn inspect_lvm_gate_call_counts() {
    fn rows(crypt_fstype: &str, with_lv: bool) -> String {
        let mut tree = String::new();
        tree.push_str(&tree_row(
            "sda", "sda", "disk", "", "8:0", "", "", "", "", "",
        ));
        tree.push_str(&tree_row(
            "sda2",
            "sda2",
            "part",
            "sda",
            "8:2",
            "crypto_LUKS",
            "ROOT-UUID-7",
            "",
            "",
            "",
        ));
        tree.push_str(&tree_row(
            "cryptroot",
            "dm-0",
            "crypt",
            "sda2",
            "253:0",
            crypt_fstype,
            "",
            "",
            "",
            "",
        ));
        if with_lv {
            tree.push_str(&tree_row(
                "vg0-lv0", "dm-1", "lvm", "dm-0", "253:1", "ext4", "lv0-uuid", "", "", "",
            ));
        }
        tree
    }
    fn counts(world: &BespokeInspect) -> (usize, usize, usize, usize) {
        (
            world.runner.calls_for("lvm").len(),
            world.runner.calls_for("pvs").len(),
            world.runner.calls_for("vgs").len(),
            world.runner.calls_for("lvs").len(),
        )
    }
    let lvs_out = "/dev/vg0/lv0|vg0|lv0|10g|-wi-ao----||- |-\n";
    let run = |tree: &str, dm: &str, fr: Option<&str>| {
        let world = bespoke_inspect(tree, dm, lvs_out, fr, HashMap::new());
        let ctx = Context::new(&world.runner, &world.fs).with_crypttab(world.crypttab.clone());
        let _ = inspect_target(&ctx, "cryptroot").unwrap();
        counts(&world)
    };

    // No LVM anywhere (but FSTYPE info present): no LVM command at all.
    assert_eq!(
        run(&rows("", false), "cryptroot\n", Some(FULLREPORT_JSON)),
        (0, 0, 0, 0),
        "no-LVM graph"
    );
    // One lvm node: single fullreport, no fallback commands.
    assert_eq!(
        run(
            &rows("", true),
            "cryptroot\nvg0-lv0\n",
            Some(FULLREPORT_JSON)
        ),
        (1, 0, 0, 0),
        "lvm node"
    );
    // LVM2_member only (crypt mapper is the PV): single fullreport.
    assert_eq!(
        run(
            &rows("LVM2_member", false),
            "cryptroot\n",
            Some(FULLREPORT_JSON)
        ),
        (1, 0, 0, 0),
        "LVM2_member only"
    );
    // Fullreport fails: fallback to pvs/vgs/lvs, one call each.
    assert_eq!(
        run(&rows("", true), "cryptroot\nvg0-lv0\n", None),
        (1, 1, 1, 1),
        "fullreport fallback"
    );
}

#[test]
fn inspect_fullreport_and_fallback_produce_equal_reports() {
    let mut tree = String::new();
    tree.push_str(&tree_row(
        "sda", "sda", "disk", "", "8:0", "", "", "", "TestDisk", "SER1",
    ));
    tree.push_str(&tree_row(
        "sda2",
        "sda2",
        "part",
        "sda",
        "8:2",
        "crypto_LUKS",
        "ROOT-UUID-7",
        "",
        "",
        "",
    ));
    tree.push_str(&tree_row(
        "cryptroot",
        "dm-0",
        "crypt",
        "sda2",
        "253:0",
        "LVM2_member",
        "",
        "",
        "",
        "",
    ));
    tree.push_str(&tree_row(
        "vg0-root",
        "dm-1",
        "lvm",
        "dm-0",
        "253:1",
        "ext4",
        "root-uuid",
        "rootfs",
        "",
        "",
    ));
    tree.push_str(&tree_row(
        "vg0-pool", "dm-2", "lvm", "dm-0", "253:2", "", "", "", "", "",
    ));
    tree.push_str(&tree_row(
        "vg0-thin1",
        "dm-3",
        "lvm",
        "dm-0",
        "253:3",
        "xfs",
        "thin1-uuid",
        "",
        "",
        "",
    ));
    let lvs_out = "/dev/vg0/root|vg0|root|50g|-wi-ao----||- |-\n\
                   /dev/vg0/pool|vg0|pool|900g|twiaotz---||92.50|40.00\n\
                   /dev/vg0/thin1|vg0|thin1|10g|Vwi-ao----|pool|92.50|40.00\n";
    let mut fs_fields: HashMap<String, (String, String, String)> = HashMap::new();
    fs_fields.insert(
        "/dev/mapper/cryptroot".into(),
        ("LVM2_member".into(), String::new(), String::new()),
    );
    fs_fields.insert(
        "/dev/vg0/root".into(),
        ("ext4".into(), "root-uuid".into(), "rootfs".into()),
    );
    fs_fields.insert(
        "/dev/vg0/thin1".into(),
        ("xfs".into(), "thin1-uuid".into(), String::new()),
    );

    let full = bespoke_inspect(
        &tree,
        "cryptroot\nvg0-root\nvg0-pool\nvg0-thin1\n",
        lvs_out,
        Some(FULLREPORT_THIN_JSON),
        fs_fields.clone(),
    );
    let fallback = bespoke_inspect(
        &tree,
        "cryptroot\nvg0-root\nvg0-pool\nvg0-thin1\n",
        lvs_out,
        None,
        fs_fields,
    );

    let full_report = inspect_target(
        &Context::new(&full.runner, &full.fs).with_crypttab(full.crypttab.clone()),
        "cryptroot",
    )
    .unwrap();
    let fallback_report = inspect_target(
        &Context::new(&fallback.runner, &fallback.fs).with_crypttab(fallback.crypttab.clone()),
        "cryptroot",
    )
    .unwrap();

    // Pin that each world actually took its intended path: otherwise the
    // equality assertions below could pass on two fallback runs.
    assert_eq!(
        full.runner.calls_for("lvm").len(),
        1,
        "fullreport world must query lvm once"
    );
    for command in ["pvs", "vgs", "lvs"] {
        assert!(
            full.runner.calls_for(command).is_empty(),
            "{command} must not run when fullreport succeeds"
        );
    }
    assert_eq!(
        fallback.runner.calls_for("lvm").len(),
        1,
        "fallback world tries fullreport once"
    );
    assert_eq!(fallback.runner.calls_for("lvs").len(), 1);

    assert_eq!(full_report.lvm, fallback_report.lvm);
    assert_eq!(full_report.available, fallback_report.available);
    let full_thin: Vec<_> = full_report
        .device
        .warnings
        .iter()
        .filter(|w| w.code.starts_with("thin-pool-"))
        .map(|w| (w.code.clone(), w.message.clone()))
        .collect();
    let fallback_thin: Vec<_> = fallback_report
        .device
        .warnings
        .iter()
        .filter(|w| w.code.starts_with("thin-pool-"))
        .map(|w| (w.code.clone(), w.message.clone()))
        .collect();
    assert_eq!(full_thin, fallback_thin);
    assert!(
        !full_thin.is_empty(),
        "test must exercise thin-pool warnings: {full_thin:?}"
    );
}

#[test]
fn inspect_short_column_tree_keeps_gate_and_identity() {
    let dir = TempDir::new().unwrap();
    let crypttab = dir.path().join("crypttab");
    std::fs::write(&crypttab, "cryptroot\tUUID=root-uuid\tnone\tluks\n").unwrap();

    let runner = MockRunner::new();
    runner.on("dmsetup", |_, _| CommandOutput::ok("cryptroot\n"));
    runner.on("losetup", |_, _| CommandOutput::ok(""));
    runner.on("cryptsetup", |args, _| match args.first().map(String::as_str) {
        Some("luksDump") => CommandOutput::ok(LUKS2.to_string()),
        Some("status") => {
            let mapper = args.get(1).map(String::as_str).unwrap_or("");
            if mapper == "cryptroot" {
                CommandOutput::ok("  type: LUKS2\n  cipher: aes-xts-plain64\n  keysize: 512 bits\n  device: /dev/sda2\n  mode: read/write\n")
            } else {
                CommandOutput::fail(1, "not open")
            }
        }
        Some("luksUUID") => CommandOutput::ok("root-uuid\n"),
        Some("config") => CommandOutput::fail(1, ""),
        _ => CommandOutput::fail(1, ""),
    });
    runner.on("lsblk", |args, _| {
        let cols = args
            .windows(2)
            .find(|w| w[0] == "-o")
            .map(|w| w[1].as_str())
            .unwrap_or("");
        let is_tree = args.iter().any(|a| a == "-P")
            && !args.iter().any(|a| a == "-s")
            && !args.iter().any(|a| a == "-d");
        if is_tree {
            if cols.contains("PARTNAME") || cols.contains("PARTLABEL") {
                return CommandOutput::fail(1, "lsblk: unknown column: PARTNAME");
            }
            if cols.contains("FSTYPE") && cols.contains("MAJ:MIN") {
                // Fallback set 1: no PARTNAME/PARTLABEL, but FSTYPE and backing cols present.
                return CommandOutput::ok(
                    "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"100G\" MAJ:MIN=\"8:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MODEL=\"TestDisk\" SERIAL=\"SER1\" WWN=\"\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\"\n\
                     NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\" FSTYPE=\"crypto_LUKS\" UUID=\"root-uuid\" LABEL=\"\" MODEL=\"\" SERIAL=\"\" WWN=\"\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\"\n\
                     NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"50G\" MAJ:MIN=\"253:0\" FSTYPE=\"ext4\" UUID=\"fs-uuid\" LABEL=\"rootfs\" MODEL=\"\" SERIAL=\"\" WWN=\"\" LOG-SEC=\"512\" PHY-SEC=\"512\" RO=\"0\"\n".to_string(),
                );
            }
            return CommandOutput::fail(1, "unsupported");
        }
        if args.iter().any(|a| a == "-s") {
            return CommandOutput::ok("");
        }
        if args.iter().any(|a| a == "-d") {
            // Targeted missing-column fill from backing_info_for.
            return CommandOutput::ok("PARTNAME=\"\" PARTLABEL=\"\"\n");
        }
        CommandOutput::ok("")
    });
    runner.on("findmnt", |_, _| CommandOutput::ok(""));
    runner.on("lvm", |_, _| CommandOutput::fail(1, "unexpected lvm"));
    runner.on("pvs", |_, _| CommandOutput::fail(1, "unexpected pvs"));
    runner.on("vgs", |_, _| CommandOutput::fail(1, "unexpected vgs"));
    runner.on("lvs", |_, _| CommandOutput::fail(1, "unexpected lvs"));

    let fs = FakeFs::new()
        .with_mapper("cryptroot")
        .with_block("/dev/sda2")
        .with_block("/dev/sda");
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab);
    let report = inspect_target(&ctx, "cryptroot").unwrap();

    if let Some(lvm) = report.lvm.as_ref() {
        assert!(lvm.vgs.is_empty());
        assert!(lvm.lvs.is_empty());
        assert!(lvm.pools.is_empty());
    }
    assert!(
        runner.calls_for("lvm").is_empty(),
        "lvm calls: {:?}",
        runner.calls_for("lvm")
    );
    assert!(runner.calls_for("pvs").is_empty());
    assert!(runner.calls_for("vgs").is_empty());
    assert!(runner.calls_for("lvs").is_empty());

    let backing = report.device.backing.as_ref().expect("backing");
    assert_eq!(backing.model.as_deref(), Some("TestDisk"));
    assert_eq!(backing.serial.as_deref(), Some("SER1"));
    assert_eq!(backing.logical_sector, Some(512));

    let lsblk_calls = runner.calls_for("lsblk");
    let tree_scans: Vec<_> = lsblk_calls
        .iter()
        .filter(|c| {
            c.args.iter().any(|a| a == "-P")
                && !c.args.iter().any(|a| a == "-s")
                && !c.args.iter().any(|a| a == "-d")
        })
        .collect();
    assert_eq!(tree_scans.len(), 2, "tree scans: {tree_scans:?}");
    assert_eq!(lsblk_calls.len(), 5, "total lsblk calls: {lsblk_calls:?}");
}
