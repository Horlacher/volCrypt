//! Build the device model from crypttab + disk scan and run the detailed
//! per-volume probe.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::backend::{cryptsetup, dmsetup, findmnt_df, lsblk, lvm, CommandRunner, FsProbe};
use crate::crypttab::{self, resolve_device_spec};
use crate::model::{
    compute_warnings_with_keyfile, CrypttabEntry, Device, DeviceSource, FsInfo, HeaderProbe,
    InspectReport, KeyfileInfo, LsblkInfo, LuksHeader, LvmInfo, MountPoint, OpenMode, OpenState,
};

/// Shared access to the outside world plus the configured crypttab path.
pub struct Context<'a> {
    pub runner: &'a dyn CommandRunner,
    pub fs: &'a dyn FsProbe,
    pub crypttab_path: PathBuf,
    pub fstab_path: PathBuf,
    /// Bounded probe parallelism (cryptsetup is rate-limited on some hosts).
    pub workers: usize,
    /// Human-readable (`df -h`) or byte (`df -B1`) usage.
    pub df_human: bool,
}

impl<'a> Context<'a> {
    pub fn new(runner: &'a dyn CommandRunner, fs: &'a dyn FsProbe) -> Self {
        Self {
            runner,
            fs,
            crypttab_path: default_crypttab_path(),
            fstab_path: PathBuf::from("/etc/fstab"),
            workers: 4,
            df_human: true,
        }
    }

    pub fn with_crypttab(mut self, path: impl Into<PathBuf>) -> Self {
        self.crypttab_path = path.into();
        self
    }

    pub fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers.max(1);
        self
    }

    pub fn entries(&self) -> Result<Vec<CrypttabEntry>> {
        crypttab::load_entries(&self.crypttab_path)
            .map_err(|err| anyhow::anyhow!("reading {}: {err}", self.crypttab_path.display()))
    }
}

pub fn default_crypttab_path() -> PathBuf {
    // When running as root, ignore an inherited $CRYPTTAB to avoid redirecting a
    // privileged session at an attacker-chosen file. Use --crypttab instead.
    if unsafe { libc::geteuid() == 0 } {
        return PathBuf::from("/etc/crypttab");
    }
    std::env::var_os("CRYPTTAB")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/crypttab"))
}

/// Container <-> open mapper index (`build_device_index`).
#[derive(Debug, Default, Clone)]
pub struct DeviceIndex {
    pub dev_to_mapper: HashMap<String, String>,
    pub mapper_to_dev: HashMap<String, String>,
}

pub fn build_device_index(runner: &dyn CommandRunner, open_names: &[String]) -> DeviceIndex {
    let mut index = DeviceIndex::default();
    for name in open_names {
        if let Some(device) = cryptsetup::status_device(runner, name) {
            index.mapper_to_dev.insert(name.clone(), device.clone());
            index.dev_to_mapper.insert(device, name.clone());
        }
    }

    let out = runner.run("lsblk", &["-r", "-n", "-o", "NAME,TYPE,FSTYPE,UUID,PKNAME"]);
    if !out.success {
        return index;
    }
    for line in out.stdout.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let kind = fields.next().unwrap_or("");
        let _fstype = fields.next().unwrap_or("");
        let _uuid = fields.next().unwrap_or("");
        let pkname = fields.next().unwrap_or("");
        if kind == "crypt" {
            if index.mapper_to_dev.contains_key(name) || pkname.is_empty() || pkname == name {
                continue;
            }
            let device = format!("/dev/{pkname}");
            index.mapper_to_dev.insert(name.to_string(), device.clone());
            index.dev_to_mapper.insert(device, name.to_string());
        }
    }
    index
}

/// Bounded parallel map: `workers` threads pull indices from a shared counter
/// and write results back by index, keeping output order deterministic.
fn parallel_map<T, R>(items: &[T], workers: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R>
where
    T: Sync,
    R: Send,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    let workers = workers.max(1).min(items.len().max(1));
    if workers == 1 || items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= items.len() {
                    break;
                }
                let value = f(&items[index]);
                results.lock().expect("parallel results lock")[index] = Some(value);
            });
        }
    });
    results
        .into_inner()
        .expect("parallel results lock")
        .into_iter()
        .map(|value| value.expect("every index filled"))
        .collect()
}

/// Probe a path (block device gate, dump success -> VALID, block but no dump
/// -> INVALID, else N/A).
fn inspect_luks(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    device: &str,
) -> (HeaderProbe, Option<String>) {
    if !fs.is_block_device(device) {
        return (HeaderProbe::Na, None);
    }
    let dump = cryptsetup::luks_dump(runner, device);
    if !dump.success {
        return (HeaderProbe::Invalid, None);
    }
    let mut header = cryptsetup::parse_luks_dump(&dump.stdout).unwrap_or(LuksHeader {
        version: 0,
        uuid: String::new(),
        label: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
    });
    let uuid = if !header.uuid.is_empty() {
        Some(header.uuid.clone())
    } else {
        cryptsetup::luks_uuid(runner, device)
    };
    if let Some(uuid) = &uuid {
        if header.uuid.is_empty() {
            header.uuid = uuid.clone();
        }
    }
    (HeaderProbe::Valid(header), uuid)
}

/// Merge crypttab entries and the disk scan into one deduplicated device list.
pub fn gather_devices(ctx: &Context<'_>) -> Result<Vec<Device>> {
    gather_devices_workers(ctx, ctx.workers)
}

/// Like [`gather_devices`], with an explicit probe worker count.
pub fn gather_devices_workers(ctx: &Context<'_>, workers: usize) -> Result<Vec<Device>> {
    let entries = ctx.entries()?;
    let open_names = dmsetup::open_mappings(ctx.runner);

    let mut bdev_to_mapper: HashMap<String, String> = HashMap::new();
    for name in &open_names {
        if let Some(device) = cryptsetup::status_device(ctx.runner, name) {
            bdev_to_mapper.insert(device, name.clone());
        }
    }

    let mut crypttab_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut device_paths: BTreeMap<String, String> = BTreeMap::new();
    for entry in &entries {
        crypttab_entries.insert(entry.name.clone(), entry.device.clone());
        device_paths.insert(entry.name.clone(), entry.device.clone());
    }

    let partition_scan = lsblk::list_partitions_with_sizes(ctx.runner, ctx.fs);
    let parts = partition_scan.partitions;
    let partition_sizes = partition_scan.sizes;
    let probed = parallel_map(&parts, workers, |part| {
        let (header, uuid) = inspect_luks(ctx.runner, ctx.fs, part);
        match header {
            HeaderProbe::Valid(_) => Some((part.clone(), header, uuid)),
            _ => None,
        }
    });
    let mut scanned: HashMap<String, (HeaderProbe, Option<String>)> = HashMap::new();
    let mut scanned_order: Vec<(String, Option<String>)> = Vec::new();
    for item in probed.into_iter().flatten() {
        let (part, header, uuid) = item;
        scanned_order.push((part.clone(), uuid.clone()));
        scanned.insert(part, (header, uuid));
    }

    let crypttab_uuids: Vec<String> = crypttab_entries
        .values()
        .filter_map(|mapped_device| {
            if let Some(uuid) = mapped_device.strip_prefix("UUID=") {
                return Some(uuid.to_string());
            }
            if let Some((_, Some(uuid))) = scanned.get(mapped_device.as_str()) {
                return Some(uuid.clone());
            }
            ctx.fs
                .is_block_device(mapped_device)
                .then(|| cryptsetup::luks_uuid(ctx.runner, mapped_device))
                .flatten()
        })
        .collect();

    for (part, uuid) in &scanned_order {
        let uuid_value = uuid.clone().unwrap_or_else(|| "unknown".into());
        if crypttab_uuids.contains(&uuid_value) {
            continue;
        }

        let mut mapper_name = bdev_to_mapper.get(part).cloned().unwrap_or_default();
        if mapper_name.is_empty() {
            mapper_name = open_names
                .iter()
                .find(|name| name.contains(&uuid_value))
                .cloned()
                .unwrap_or_default();
        }
        let key = if mapper_name.is_empty() {
            part.clone()
        } else {
            mapper_name
        };
        if crypttab_entries.contains_key(&key) {
            continue;
        }
        crypttab_entries.insert(key.clone(), "-".to_string());
        device_paths.insert(key, part.clone());
    }

    let mut devices = Vec::new();
    for (mapping, device) in crypttab_entries {
        let mut device_path = device_paths
            .get(&mapping)
            .cloned()
            .unwrap_or_else(|| "-".to_string());
        let mut open = if open_names.contains(&mapping) {
            OpenState::Opened
        } else {
            OpenState::Closed
        };
        let in_crypttab = device != "-" && !device.is_empty();
        let display_name;
        let inspect;

        if !in_crypttab {
            display_name = if open == OpenState::Opened {
                mapping.clone()
            } else {
                "-".to_string()
            };
            inspect = device_path.clone();
        } else {
            display_name = mapping.clone();
            if let Some(uuid) = device.strip_prefix("UUID=") {
                inspect = format!("/dev/disk/by-uuid/{uuid}");
                if ctx.fs.path_exists(&inspect) {
                    device_path = ctx.fs.resolve_link(&inspect).unwrap_or(inspect.clone());
                } else {
                    device_path = "-".to_string();
                    if open != OpenState::Opened {
                        open = OpenState::Offline;
                    }
                }
            } else {
                inspect = device.clone();
                if !ctx.fs.path_exists(&device) && open != OpenState::Opened {
                    open = OpenState::Offline;
                }
            }
        }

        let (header, mut uid) = scanned
            .get(&inspect)
            .cloned()
            .or_else(|| scanned.get(&device_path).cloned())
            .unwrap_or_else(|| inspect_luks(ctx.runner, ctx.fs, &inspect));
        if uid.is_none() {
            if let Some(uuid) = inspect.strip_prefix("/dev/disk/by-uuid/") {
                uid = Some(uuid.to_string());
            }
        }
        if let HeaderProbe::Valid(ref header) = header {
            if uid.is_none() && !header.uuid.is_empty() {
                uid = Some(header.uuid.clone());
            }
        }

        let crypttab = if in_crypttab {
            entries.iter().find(|entry| entry.name == mapping).cloned()
        } else {
            None
        };
        let container = (!inspect.is_empty() && inspect != "-").then(|| inspect.clone());
        let mounts = if open == OpenState::Opened {
            findmnt_df::mount_targets(ctx.runner, &format!("/dev/mapper/{mapping}"))
                .into_iter()
                .map(|target| MountPoint {
                    target,
                    source: format!("/dev/mapper/{mapping}"),
                    fstype: None,
                    options: None,
                    label: None,
                    df: None,
                })
                .collect()
        } else {
            Vec::new()
        };
        let keyfile_missing = crypttab.as_ref().and_then(|entry| {
            entry
                .has_keyfile()
                .then(|| !ctx.fs.path_exists(&entry.keyfile))
        });
        let device_path = (device_path != "-").then_some(device_path);
        let backing_size = device_path.as_deref().and_then(|device| {
            let resolved = ctx
                .fs
                .resolve_link(device)
                .unwrap_or_else(|| device.to_string());
            partition_sizes
                .get(device)
                .or_else(|| partition_sizes.get(&resolved))
                .cloned()
                .or_else(|| lsblk::device_size(ctx.runner, ctx.fs, &resolved))
                .or_else(|| lsblk::device_size(ctx.runner, ctx.fs, device))
        });
        let backing = backing_size.map(|size| LsblkInfo {
            size: Some(size),
            ..Default::default()
        });
        let mut row = Device {
            key: mapping.clone(),
            name: display_name,
            source: if in_crypttab {
                DeviceSource::Crypttab(mapping.clone())
            } else {
                DeviceSource::Standalone
            },
            container,
            device_path,
            crypttab,
            mapper: (open == OpenState::Opened).then_some(mapping),
            open,
            header,
            uid,
            backing,
            fs: None,
            mounts,
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        };
        row.warnings = compute_warnings_with_keyfile(&row, keyfile_missing);
        devices.push(row);
    }
    Ok(devices)
}

fn keyfile_info(runner: &dyn CommandRunner, fs: &dyn FsProbe, path: &str) -> KeyfileInfo {
    let exists = fs.path_exists(path);
    let mode = runner
        .run("stat", &["-c", "%a", path])
        .stdout
        .trim()
        .to_string();
    let perms = runner
        .run("stat", &["-c", "%A", path])
        .stdout
        .trim()
        .to_string();
    let mode = (!mode.is_empty()).then_some(mode);
    let perms = (!perms.is_empty()).then_some(perms);
    let insecure = mode
        .as_deref()
        .and_then(|mode| u32::from_str_radix(mode, 8).ok())
        .map(|mode| mode & 0o077 != 0)
        .unwrap_or(false);
    KeyfileInfo {
        path: path.to_string(),
        exists,
        mode,
        perms,
        insecure,
    }
}

/// Detailed probe for one target (mapping name, device path, mapper path).
pub fn inspect_target(ctx: &Context<'_>, target: &str) -> Result<InspectReport> {
    let entries = ctx.entries()?;
    let open_names = dmsetup::open_mappings(ctx.runner);
    let index = build_device_index(ctx.runner, &open_names);

    let is_spec = target.starts_with("UUID=")
        || target.starts_with("LABEL=")
        || target.starts_with("PARTUUID=")
        || target.starts_with("PARTLABEL=");
    let bare_prefix = !is_spec
        && !target.contains('/')
        && !ctx.fs.is_block_device(target)
        && crypttab::find_by_name(&entries, target).is_none()
        && !ctx.fs.is_mapper_present(target);
    let prefix_target = if bare_prefix {
        match crypttab::resolve_uuid_prefix(ctx.runner, target) {
            crypttab::UuidLookup::Unique(path) => Some(path),
            crypttab::UuidLookup::Ambiguous(paths) => {
                bail!("UUID prefix '{target}' is ambiguous: {}", paths.join(", "))
            }
            crypttab::UuidLookup::NotFound => None,
        }
    } else {
        None
    };
    let target_is_path = target.contains('/')
        || is_spec
        || ctx.fs.is_block_device(target)
        || prefix_target.is_some();
    let resolved_target = if let Some(path) = prefix_target {
        path
    } else if let Some(prefix) = target.strip_prefix("UUID=") {
        if let crypttab::UuidLookup::Ambiguous(paths) =
            crypttab::resolve_uuid_prefix(ctx.runner, prefix)
        {
            bail!("UUID prefix '{prefix}' is ambiguous: {}", paths.join(", "));
        }
        resolve_device_spec(ctx.runner, ctx.fs, target)
    } else if is_spec {
        resolve_device_spec(ctx.runner, ctx.fs, target)
    } else {
        target.to_string()
    };
    let mut mapping = if target_is_path {
        resolved_target
            .rsplit('/')
            .next()
            .unwrap_or(&resolved_target)
            .to_string()
    } else {
        target.to_string()
    };
    let device_hint = target_is_path.then(|| resolved_target.clone());

    if !target_is_path
        && crypttab::find_by_name(&entries, &mapping).is_none()
        && !ctx.fs.is_mapper_present(&mapping)
    {
        bail!(
            "mapping '{mapping}' is neither in {} nor currently open",
            ctx.crypttab_path.display()
        );
    }

    let mut device: Option<String> = None;
    let mut in_crypttab = false;
    let mut keyfile: Option<String> = None;

    // Name-based binding is only valid when the user passed a mapping name.
    // Path/spec targets must bind by device identity to avoid basename collisions.
    if !target_is_path {
        if let Some(entry) = crypttab::find_by_name(&entries, &mapping) {
            device = Some(resolve_device_spec(ctx.runner, ctx.fs, &entry.device));
            keyfile = Some(entry.keyfile.clone());
            in_crypttab = true;
        }
    }

    if !in_crypttab {
        if let Some(hint) = &device_hint {
            let hint_real = ctx.fs.resolve_link(hint).unwrap_or_else(|| hint.clone());
            for entry in &entries {
                if entry.device.starts_with("/dev/mapper/") {
                    continue;
                }
                let resolved = resolve_device_spec(ctx.runner, ctx.fs, &entry.device);
                if resolved == hint_real || entry.device == *hint {
                    mapping = entry.name.clone();
                    device = Some(resolved);
                    keyfile = Some(entry.keyfile.clone());
                    in_crypttab = true;
                    break;
                }
            }
        }
    }

    let mut container: Option<String> = None;
    let mut open = OpenState::Closed;

    if !in_crypttab {
        if let Some(hint) = &device_hint {
            device = Some(hint.clone());
            if hint.starts_with("/dev/mapper/") {
                mapping = hint.rsplit('/').next().unwrap_or(hint).to_string();
                container = index.mapper_to_dev.get(&mapping).cloned();
            } else {
                container = Some(hint.clone());
                let cpath = ctx.fs.resolve_link(hint).unwrap_or_else(|| hint.clone());
                if let Some(mapper) = index.dev_to_mapper.get(&cpath) {
                    mapping = mapper.clone();
                    open = OpenState::Opened;
                }
            }
        }
    }

    if open != OpenState::Opened && ctx.fs.is_mapper_present(&mapping) {
        open = OpenState::Opened;
    }

    if open == OpenState::Opened && container.is_none() {
        container = index.mapper_to_dev.get(&mapping).cloned();
    }
    if in_crypttab && container.is_none() {
        if let Some(device) = &device {
            if !device.starts_with("/dev/mapper/") {
                container = Some(device.clone());
            }
        }
    }

    if open != OpenState::Opened {
        match &device {
            Some(device) if ctx.fs.path_exists(device) => open = OpenState::Closed,
            _ => open = OpenState::Offline,
        }
    }

    if !in_crypttab
        && open == OpenState::Opened
        && device
            .as_deref()
            .is_none_or(|d| d.starts_with("/dev/mapper/"))
    {
        device = Some(
            container
                .clone()
                .unwrap_or_else(|| format!("/dev/mapper/{mapping}")),
        );
    }

    let probe_dev = container.clone();
    let header = match &probe_dev {
        Some(device) if ctx.fs.path_exists(device) => {
            cryptsetup::probe_header(ctx.runner, ctx.fs, device)
        }
        _ => HeaderProbe::Na,
    };

    let backing_device = match &device {
        Some(device) if ctx.fs.is_block_device(device) => Some(device.clone()),
        _ if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) => {
            Some(format!("/dev/mapper/{mapping}"))
        }
        _ => None,
    };
    let backing = backing_device
        .as_deref()
        .map(|device| lsblk::backing_info(ctx.runner, ctx.fs, device))
        .filter(|info| !info.is_empty());

    let fs: Option<FsInfo> = if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) {
        lsblk::fs_identity(ctx.runner, &format!("/dev/mapper/{mapping}"))
    } else if let Some(probe_dev) = &probe_dev {
        if ctx.fs.path_exists(probe_dev) {
            lsblk::fs_identity(ctx.runner, probe_dev)
        } else {
            None
        }
    } else {
        None
    };

    let mounts: Vec<MountPoint> = if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping)
    {
        findmnt_df::mounts_for(ctx.runner, &format!("/dev/mapper/{mapping}"), ctx.df_human)
    } else {
        Vec::new()
    };

    let open_mode: Option<OpenMode> = if open == OpenState::Opened {
        let status = cryptsetup::status(ctx.runner, &mapping);
        let mode = status.open_mode();
        (mode.cipher.is_some()
            || mode.key_size.is_some()
            || mode.device.is_some()
            || mode.r#type.is_some())
        .then_some(mode)
    } else {
        None
    };

    let lvm = lvm::detect(
        ctx.runner,
        (open == OpenState::Opened).then_some(mapping.as_str()),
        probe_dev.as_deref(),
    );

    let keyfile = keyfile
        .filter(|path| !path.is_empty() && path != "-" && path != "none")
        .map(|path| keyfile_info(ctx.runner, ctx.fs, &path));
    let keyfile_missing = keyfile.as_ref().map(|keyfile| !keyfile.exists);

    let device_model = Device {
        key: mapping.clone(),
        name: if device_hint.is_some() {
            device.clone().unwrap_or_else(|| mapping.clone())
        } else {
            mapping.clone()
        },
        source: if in_crypttab {
            DeviceSource::Crypttab(mapping.clone())
        } else {
            DeviceSource::Standalone
        },
        container: probe_dev,
        device_path: device.clone(),
        crypttab: entries.iter().find(|entry| entry.name == mapping).cloned(),
        mapper: (open == OpenState::Opened).then_some(mapping.clone()),
        open,
        header,
        uid: None,
        backing,
        fs,
        mounts,
        lvm,
        warnings: Vec::new(),
    };

    let mut report = InspectReport {
        device: device_model,
        keyfile,
        open_mode,
        fstab: Vec::new(),
    };
    report.device.uid = report
        .device
        .header
        .header()
        .map(|header| header.uuid.clone())
        .filter(|uuid| !uuid.is_empty());
    report.device.warnings = compute_warnings_with_keyfile(&report.device, keyfile_missing);
    let fstab_entries = findmnt_df::read_fstab(&ctx.fstab_path.to_string_lossy());
    report.fstab = findmnt_df::related_fstab(
        &fstab_entries,
        device.as_deref(),
        report.device.uid.as_deref(),
        Some(mapping.as_str()),
    )
    .into_iter()
    .map(|entry| crate::model::FstabRef {
        spec: entry.spec.clone(),
        target: entry.target.clone(),
        fstype: entry.fstype.clone(),
        options: entry.options.clone(),
    })
    .collect();
    Ok(report)
}

/// Read the LUKS header of a container without the inspect resolution.
pub fn probe_container(ctx: &Context<'_>, device: &str) -> HeaderProbe {
    cryptsetup::probe_header(ctx.runner, ctx.fs, device)
}

/// Path helper used by callers that want an absolute crypttab path.
pub fn absolute(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::parallel_map;

    #[test]
    fn parallel_map_preserves_order_under_contention() {
        let items: Vec<usize> = (0..128).collect();
        let out = parallel_map(&items, 8, |n| {
            if n % 9 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            n * 10
        });
        let expected: Vec<usize> = items.iter().map(|n| n * 10).collect();
        assert_eq!(out, expected);
    }
}
