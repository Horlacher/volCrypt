//! Build the device model from crypttab + disk scan and run the detailed
//! per-volume probe.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::backend::{cryptsetup, dmsetup, findmnt_df, lsblk, lvm, CommandRunner, FsProbe};
use crate::crypttab::{self, resolve_device_spec};
use crate::model::{
    compute_warnings_with_keyfile_status, CrypttabEntry, Device, DeviceSource, FsInfo, HeaderProbe,
    InspectReport, KeyfileInfo, LsblkInfo, LvmInfo, MountPoint, OpenMode, OpenState, VolumeFormat,
};

/// Shared access to the outside world plus the configured crypttab path.
#[derive(Clone)]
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

    pub fn with_fstab(mut self, path: impl Into<PathBuf>) -> Self {
        self.fstab_path = path.into();
        self
    }

    pub fn with_df_human(mut self, df_human: bool) -> Self {
        self.df_human = df_human;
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

    let out = runner.run(
        "lsblk",
        &["-r", "-n", "-P", "-o", "NAME,TYPE,FSTYPE,UUID,PKNAME"],
    );
    if !out.success {
        return index;
    }
    for line in out.stdout.lines() {
        let name = lsblk_pair_value(line, "NAME");
        let kind = lsblk_pair_value(line, "TYPE");
        let pkname = lsblk_pair_value(line, "PKNAME");
        if name.is_empty() {
            continue;
        }
        if kind == "crypt" {
            if index.mapper_to_dev.contains_key(&name) || pkname.is_empty() || pkname == name {
                continue;
            }
            let device = format!("/dev/{pkname}");
            index.mapper_to_dev.insert(name.clone(), device.clone());
            index.dev_to_mapper.insert(device, name);
        }
    }
    index
}

fn lsblk_pair_value(line: &str, key: &str) -> String {
    let needle = format!("{key}=\"");
    let Some(start) = line.find(&needle) else {
        return String::new();
    };
    let value = &line[start + needle.len()..];
    let Some(end) = value.find('"') else {
        return String::new();
    };
    value[..end].to_string()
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

/// Probe a path for a volume header and a stable identifier.
///
/// `hint` comes from crypttab or an active mapping; it lets plain/TrueCrypt
/// (which have no readable header before opening) be classified without
/// guessing.
fn probe_volume(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    device: &str,
    hint: Option<VolumeFormat>,
) -> (HeaderProbe, Option<String>) {
    if !fs.is_block_device(device) {
        return (HeaderProbe::Na, None);
    }
    let header = cryptsetup::detect_format(runner, fs, device, hint);
    let uuid = match &header {
        HeaderProbe::Valid(header) => {
            if !header.uuid.is_empty() {
                Some(header.uuid.clone())
            } else {
                cryptsetup::luks_uuid(runner, device)
            }
        }
        HeaderProbe::Bitlk(header) => header.guid.clone().filter(|guid| !guid.is_empty()),
        _ => None,
    };
    (header, uuid)
}

/// Format declared by a crypttab entry, if any.
fn crypttab_format_hint(entry: Option<&CrypttabEntry>) -> Option<VolumeFormat> {
    entry.map(|entry| crypttab::parse_crypttab_mode(&entry.options).format_hint())
}

/// Combine a crypttab/status hint with the parsed header.
fn device_format(hint: Option<VolumeFormat>, header: &HeaderProbe) -> VolumeFormat {
    if header.is_luks() {
        return header.format();
    }
    match hint {
        Some(format) if !format.is_luks() && format != VolumeFormat::Unknown => format,
        _ => header.format(),
    }
}

/// Merge crypttab entries and the disk scan into one deduplicated device list.
pub fn gather_devices(ctx: &Context<'_>) -> Result<Vec<Device>> {
    gather_devices_workers(ctx, ctx.workers)
}

/// Partition scan output plus per-partition probe results.
struct PartitionProbeScan {
    partition_sizes: HashMap<String, String>,
    scanned: HashMap<String, (HeaderProbe, Option<String>)>,
    scanned_order: Vec<(String, Option<String>)>,
}

/// Probe partitions for LUKS/BitLocker headers, preserving scan order.
fn scan_probe_partitions(ctx: &Context<'_>, workers: usize) -> PartitionProbeScan {
    let partition_scan = lsblk::list_partitions_with_sizes(ctx.runner, ctx.fs);
    let parts = partition_scan.partitions;
    let partition_sizes = partition_scan.sizes;
    let probed = parallel_map(&parts, workers, |part| {
        let (header, uuid) = probe_volume(ctx.runner, ctx.fs, part, None);
        match header {
            HeaderProbe::Valid(_) | HeaderProbe::Bitlk(_) => Some((part.clone(), header, uuid)),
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

    PartitionProbeScan {
        partition_sizes,
        scanned,
        scanned_order,
    }
}

/// Merge scanned volumes into the crypttab/standalone device maps.
fn merge_scanned(
    ctx: &Context<'_>,
    scanned: &HashMap<String, (HeaderProbe, Option<String>)>,
    scanned_order: &[(String, Option<String>)],
    bdev_to_mapper: &HashMap<String, String>,
    open_names: &[String],
    crypttab_entries: &mut BTreeMap<String, String>,
    device_paths: &mut BTreeMap<String, String>,
) {
    let crypttab_devices: Vec<String> = crypttab_entries
        .values()
        .filter(|mapped_device| !mapped_device.is_empty() && *mapped_device != "-")
        .map(|mapped_device| resolve_device_spec(ctx.runner, ctx.fs, mapped_device))
        .collect();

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

    for (part, uuid) in scanned_order {
        let uuid_value = uuid.clone().unwrap_or_else(|| "unknown".into());
        if crypttab_uuids.contains(&uuid_value)
            || crypttab_devices.iter().any(|resolved| resolved == part)
        {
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

    let PartitionProbeScan {
        partition_sizes,
        scanned,
        scanned_order,
    } = scan_probe_partitions(ctx, workers);
    merge_scanned(
        ctx,
        &scanned,
        &scanned_order,
        &bdev_to_mapper,
        &open_names,
        &mut crypttab_entries,
        &mut device_paths,
    );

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
        let mut inspect;
        let mut probe_alternates: Vec<String> = Vec::new();

        if !in_crypttab {
            display_name = if open == OpenState::Opened {
                mapping.clone()
            } else {
                "-".to_string()
            };
            inspect = device_path.clone();
        } else {
            display_name = mapping.clone();
            let supported_spec = device.starts_with("UUID=")
                || device.starts_with("LABEL=")
                || device.starts_with("PARTUUID=")
                || device.starts_with("PARTLABEL=");
            if supported_spec {
                inspect = if let Some(uuid) = device.strip_prefix("UUID=") {
                    format!("/dev/disk/by-uuid/{uuid}")
                } else {
                    device.clone()
                };
                let original_inspect = inspect.clone();
                let resolved = resolve_device_spec(ctx.runner, ctx.fs, &device);
                let source_present =
                    ctx.fs.path_exists(&original_inspect) || ctx.fs.path_exists(&resolved);
                if resolved != device && source_present {
                    probe_alternates.push(original_inspect.clone());
                    device_path = resolved.clone();
                    inspect = resolved;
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

        let mut mapper_name = open_names.contains(&mapping).then(|| mapping.clone());
        if mapper_name.is_none() && in_crypttab {
            let mut candidate_keys = vec![device.clone(), device_path.clone(), inspect.clone()];
            candidate_keys.dedup();
            for key in candidate_keys {
                if let Some(actual_mapper) = bdev_to_mapper.get(&key).cloned() {
                    mapper_name = Some(actual_mapper);
                    break;
                }
            }
        }
        if mapper_name.is_some() {
            open = OpenState::Opened;
        }

        let entry_hint = entries
            .iter()
            .find(|entry| entry.name == mapping)
            .and_then(|entry| crypttab_format_hint(Some(entry)));
        let scanned_match = scanned
            .get(&inspect)
            .cloned()
            .or_else(|| {
                probe_alternates
                    .iter()
                    .find_map(|alternate| scanned.get(alternate).cloned())
            })
            .or_else(|| scanned.get(&device_path).cloned());
        let (header, mut uid) = if let Some((header, uid)) = scanned_match {
            (header, uid)
        } else {
            let mut result = probe_volume(ctx.runner, ctx.fs, &inspect, entry_hint);
            if result.0 == HeaderProbe::Na {
                for alternate in &probe_alternates {
                    let alternate_result = probe_volume(ctx.runner, ctx.fs, alternate, entry_hint);
                    if alternate_result.0 != HeaderProbe::Na {
                        result = alternate_result;
                        break;
                    }
                }
            }
            result
        };
        let format = device_format(entry_hint, &header);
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
        let mount_mapper = mapper_name.clone().unwrap_or_else(|| mapping.clone());
        let mounts = if open == OpenState::Opened {
            findmnt_df::mount_targets(ctx.runner, &format!("/dev/mapper/{mount_mapper}"))
                .into_iter()
                .map(|target| MountPoint {
                    target,
                    source: format!("/dev/mapper/{mount_mapper}"),
                    fstype: None,
                    options: None,
                    label: None,
                    df: None,
                })
                .collect()
        } else {
            Vec::new()
        };
        let keyfile_checked = crypttab.as_ref().and_then(|entry| {
            entry
                .has_keyfile()
                .then(|| keyfile_info(ctx.runner, ctx.fs, &entry.keyfile))
        });
        let keyfile_missing = keyfile_checked.as_ref().map(|keyfile| !keyfile.exists);
        let keyfile_insecure = keyfile_checked.as_ref().map(|keyfile| keyfile.insecure);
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
            mapper: (open == OpenState::Opened).then_some(mount_mapper),
            open,
            header,
            format,
            uid,
            backing,
            fs: None,
            mounts,
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        };
        row.warnings =
            compute_warnings_with_keyfile_status(&row, keyfile_missing, keyfile_insecure);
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

/// Facts about an inspect target obtained from the outside world.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetFacts {
    pub has_slash: bool,
    pub is_block_device: bool,
    pub is_mapper: bool,
    pub in_crypttab: bool,
}

/// How an inspect target is interpreted before binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Spec,
    UuidPrefix,
    Path,
    Name,
}

/// The mapping name and backing hint derived from an inspect target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub kind: TargetKind,
    pub is_path: bool,
    pub mapping: String,
    pub device_hint: Option<String>,
    pub uuid_prefix_check: Option<String>,
}

/// Binding of a resolved mapping to a crypttab entry (or a standalone device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryBinding {
    pub mapping: String,
    pub device: Option<String>,
    pub keyfile: Option<String>,
    pub in_crypttab: bool,
}

/// One crypttab entry with its device specifier resolved, for identity binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntry<'a> {
    pub name: &'a str,
    pub keyfile: &'a str,
    pub spec: &'a str,
    pub resolved_device: String,
}

impl ResolvedEntry<'_> {
    /// Mapper-backed specs cannot claim a device by their specifier.
    pub fn matches(&self, hint: &str, hint_real: &str) -> bool {
        !self.spec.starts_with("/dev/mapper/")
            && (self.resolved_device == hint_real || self.spec == hint)
    }

    pub fn binding(&self) -> EntryBinding {
        EntryBinding {
            mapping: self.name.to_string(),
            device: Some(self.resolved_device.clone()),
            keyfile: Some(self.keyfile.to_string()),
            in_crypttab: true,
        }
    }
}

/// Fully resolved target: mapping, backing device, container and open state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedState {
    pub mapping: String,
    pub device: Option<String>,
    pub container: Option<String>,
    pub keyfile: Option<String>,
    pub in_crypttab: bool,
    pub open: OpenState,
    pub device_hint: Option<String>,
}

/// Classify a target from previously probed facts.
pub fn classify_target(target: &str, facts: TargetFacts) -> TargetKind {
    if ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="]
        .iter()
        .any(|prefix| target.starts_with(prefix))
    {
        return TargetKind::Spec;
    }
    if facts.has_slash || facts.is_block_device {
        return TargetKind::Path;
    }
    if !facts.in_crypttab && !facts.is_mapper {
        return TargetKind::UuidPrefix;
    }
    TargetKind::Name
}

/// Choose the mapping name and backing hint for a classified target.
pub fn resolve_target(
    target: &str,
    kind: TargetKind,
    resolved_path: Option<String>,
) -> ResolvedTarget {
    let (is_path, resolved_target) = match kind {
        TargetKind::Spec | TargetKind::Path => {
            (true, resolved_path.unwrap_or_else(|| target.to_string()))
        }
        TargetKind::UuidPrefix => match resolved_path {
            Some(path) => (true, path),
            None => (false, target.to_string()),
        },
        TargetKind::Name => (false, target.to_string()),
    };
    let mapping = if is_path {
        resolved_target
            .rsplit('/')
            .next()
            .unwrap_or(&resolved_target)
            .to_string()
    } else {
        target.to_string()
    };
    ResolvedTarget {
        kind,
        is_path,
        device_hint: is_path.then(|| resolved_target.clone()),
        mapping,
        uuid_prefix_check: if kind == TargetKind::Spec {
            target.strip_prefix("UUID=").map(str::to_string)
        } else {
            None
        },
    }
}

/// A bare mapping name must exist in crypttab or be currently open.
pub fn validate_named_target(
    mapping: &str,
    in_crypttab: bool,
    mapper_present: bool,
    crypttab_path: &Path,
) -> Result<()> {
    if !in_crypttab && !mapper_present {
        bail!(
            "mapping '{mapping}' is neither in {} nor currently open",
            crypttab_path.display()
        );
    }
    Ok(())
}

/// Bind an exact crypttab mapping name.
pub fn bind_by_name(entry: &CrypttabEntry, mapping: &str, device: String) -> EntryBinding {
    EntryBinding {
        mapping: mapping.to_string(),
        device: Some(device),
        keyfile: Some(entry.keyfile.clone()),
        in_crypttab: true,
    }
}

/// Bind a device path to the first matching crypttab entry by device identity.
pub fn bind_by_device<'a>(
    entries: impl IntoIterator<Item = &'a CrypttabEntry>,
    hint: &str,
    hint_real: &str,
    resolve: impl Fn(&str) -> String,
) -> Option<EntryBinding> {
    entries
        .into_iter()
        .map(|entry| ResolvedEntry {
            name: &entry.name,
            keyfile: &entry.keyfile,
            spec: &entry.device,
            resolved_device: resolve(&entry.device),
        })
        .find(|candidate| candidate.matches(hint, hint_real))
        .map(|candidate| candidate.binding())
}

/// Apply container and open-state precedence to a binding.
pub fn resolve_state<F, E>(
    binding: EntryBinding,
    hint: Option<&str>,
    hint_real: Option<&str>,
    index: &DeviceIndex,
    mapper_present: F,
    device_exists: E,
) -> ResolvedState
where
    F: Fn(&str) -> bool,
    E: Fn(Option<&str>) -> bool,
{
    let EntryBinding {
        mut mapping,
        mut device,
        keyfile,
        in_crypttab,
    } = binding;
    let mut container = None;
    let mut open = OpenState::Closed;

    if !in_crypttab {
        if let Some(hint) = hint {
            device = Some(hint.to_string());
            if hint.starts_with("/dev/mapper/") {
                mapping = hint.rsplit('/').next().unwrap_or(hint).to_string();
                container = index.mapper_to_dev.get(&mapping).cloned();
            } else {
                container = Some(hint.to_string());
                if let Some(mapper) =
                    hint_real.and_then(|hint_real| index.dev_to_mapper.get(hint_real))
                {
                    mapping = mapper.clone();
                    open = OpenState::Opened;
                }
            }
        }
    }

    if open != OpenState::Opened && mapper_present(&mapping) {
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
        open = if device_exists(device.as_deref()) {
            OpenState::Closed
        } else {
            OpenState::Offline
        };
    }
    if !in_crypttab
        && open == OpenState::Opened
        && device
            .as_deref()
            .map_or(true, |device| device.starts_with("/dev/mapper/"))
    {
        device = Some(
            container
                .clone()
                .unwrap_or_else(|| format!("/dev/mapper/{mapping}")),
        );
    }

    ResolvedState {
        mapping,
        device,
        container,
        keyfile,
        in_crypttab,
        open,
        device_hint: hint.map(str::to_string),
    }
}

/// I/O stage of inspect resolution: probe facts, then apply the pure stages.
pub struct InspectResolver<'a> {
    ctx: &'a Context<'a>,
    entries: &'a [CrypttabEntry],
    index: &'a DeviceIndex,
}

impl<'a> InspectResolver<'a> {
    pub fn new(ctx: &'a Context<'a>, entries: &'a [CrypttabEntry], index: &'a DeviceIndex) -> Self {
        Self {
            ctx,
            entries,
            index,
        }
    }

    fn facts(&self, target: &str) -> TargetFacts {
        let mut facts = TargetFacts::default();
        if target.contains('/') {
            facts.has_slash = true;
            return facts;
        }
        facts.is_block_device = self.ctx.fs.is_block_device(target);
        if facts.is_block_device {
            return facts;
        }
        facts.in_crypttab = crypttab::find_by_name(self.entries, target).is_some();
        if facts.in_crypttab {
            return facts;
        }
        facts.is_mapper = self.ctx.fs.is_mapper_present(target);
        facts
    }

    fn prefix_path(&self, prefix: &str) -> Result<Option<String>> {
        match crypttab::resolve_uuid_prefix(self.ctx.runner, prefix) {
            crypttab::UuidLookup::Unique(path) => Ok(Some(path)),
            crypttab::UuidLookup::Ambiguous(paths) => {
                bail!("UUID prefix '{prefix}' is ambiguous: {}", paths.join(", "))
            }
            crypttab::UuidLookup::NotFound => Ok(None),
        }
    }

    fn check_uuid_prefix(&self, prefix: &str) -> Result<()> {
        if let crypttab::UuidLookup::Ambiguous(paths) =
            crypttab::resolve_uuid_prefix(self.ctx.runner, prefix)
        {
            bail!("UUID prefix '{prefix}' is ambiguous: {}", paths.join(", "));
        }
        Ok(())
    }

    pub fn resolve(&self, target: &str) -> Result<ResolvedState> {
        let facts = self.facts(target);
        let kind = classify_target(target, facts);
        let resolved_path = match kind {
            TargetKind::UuidPrefix => self.prefix_path(target)?,
            TargetKind::Spec => {
                if let Some(prefix) = target.strip_prefix("UUID=") {
                    self.check_uuid_prefix(prefix)?;
                }
                Some(resolve_device_spec(self.ctx.runner, self.ctx.fs, target))
            }
            TargetKind::Path | TargetKind::Name => None,
        };
        let resolved = resolve_target(target, kind, resolved_path);
        if !resolved.is_path {
            validate_named_target(
                &resolved.mapping,
                facts.in_crypttab,
                facts.is_mapper,
                &self.ctx.crypttab_path,
            )?;
        }

        let binding = if !resolved.is_path {
            crypttab::find_by_name(self.entries, &resolved.mapping).map(|entry| {
                let device = resolve_device_spec(self.ctx.runner, self.ctx.fs, &entry.device);
                bind_by_name(entry, &resolved.mapping, device)
            })
        } else {
            None
        };
        let hint_real = resolved.device_hint.as_deref().map(|hint| {
            self.ctx
                .fs
                .resolve_link(hint)
                .unwrap_or_else(|| hint.to_string())
        });
        let binding = binding.or_else(|| match (&resolved.device_hint, &hint_real) {
            (Some(hint), Some(hint_real)) => {
                bind_by_device(self.entries, hint, hint_real, |spec| {
                    resolve_device_spec(self.ctx.runner, self.ctx.fs, spec)
                })
            }
            _ => None,
        });
        let binding = binding.unwrap_or(EntryBinding {
            mapping: resolved.mapping,
            device: None,
            keyfile: None,
            in_crypttab: false,
        });

        Ok(resolve_state(
            binding,
            resolved.device_hint.as_deref(),
            hint_real.as_deref(),
            self.index,
            |mapping| self.ctx.fs.is_mapper_present(mapping),
            |device| device.is_some_and(|device| self.ctx.fs.path_exists(device)),
        ))
    }
}

/// Detailed probe for one target (mapping name, device path, mapper path).
pub fn inspect_target(ctx: &Context<'_>, target: &str) -> Result<InspectReport> {
    let entries = ctx.entries()?;
    let open_names = dmsetup::open_mappings(ctx.runner);
    let index = build_device_index(ctx.runner, &open_names);
    let state = InspectResolver::new(ctx, &entries, &index).resolve(target)?;
    Ok(build_inspect_report(ctx, &entries, state))
}

fn build_inspect_report(
    ctx: &Context<'_>,
    entries: &[CrypttabEntry],
    state: ResolvedState,
) -> InspectReport {
    let ResolvedState {
        mapping,
        device,
        container,
        keyfile,
        in_crypttab,
        open,
        device_hint,
    } = state;
    let probe_dev = container;
    let status = if open == OpenState::Opened {
        cryptsetup::status(ctx.runner, &mapping)
    } else {
        cryptsetup::CryptsetupStatus::default()
    };
    let entry = entries.iter().find(|entry| entry.name == mapping);
    let mut hint = crypttab_format_hint(entry);
    if let Some(type_) = &status.r#type {
        let active = VolumeFormat::from_status_type(type_);
        if active != VolumeFormat::Unknown {
            hint = Some(active);
        }
    }
    let header = match &probe_dev {
        Some(device) if ctx.fs.path_exists(device) => {
            cryptsetup::detect_format(ctx.runner, ctx.fs, device, hint)
        }
        _ => HeaderProbe::Na,
    };
    let format = device_format(hint, &header);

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
        .filter(|path| !crate::model::is_disabled_keyfile(path))
        .map(|path| keyfile_info(ctx.runner, ctx.fs, &path));
    let keyfile_missing = keyfile.as_ref().map(|keyfile| !keyfile.exists);
    let keyfile_insecure = keyfile.as_ref().map(|keyfile| keyfile.insecure);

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
        crypttab: entry.cloned(),
        mapper: (open == OpenState::Opened).then_some(mapping.clone()),
        open,
        header,
        format,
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
    report.device.uid = match &report.device.header {
        HeaderProbe::Valid(header) => Some(header.uuid.clone()),
        HeaderProbe::Bitlk(header) => header.guid.clone(),
        _ => None,
    }
    .filter(|uuid| !uuid.is_empty());
    report.device.warnings =
        compute_warnings_with_keyfile_status(&report.device, keyfile_missing, keyfile_insecure);
    let fstab_entries = findmnt_df::read_fstab(&ctx.fstab_path.to_string_lossy());
    let mut related_fstab = findmnt_df::related_fstab(
        &fstab_entries,
        device.as_deref(),
        report.device.uid.as_deref(),
        Some(mapping.as_str()),
    );
    if let Some(fs_uuid) = report
        .device
        .fs
        .as_ref()
        .and_then(|fs| fs.uuid.as_deref())
        .filter(|uuid| !uuid.is_empty())
    {
        let filesystem_matches =
            findmnt_df::related_fstab(&fstab_entries, None, Some(fs_uuid), None);
        for entry in filesystem_matches {
            if !related_fstab.contains(&entry) {
                related_fstab.push(entry);
            }
        }
    }
    report.fstab = related_fstab
        .into_iter()
        .map(|entry| crate::model::FstabRef {
            spec: entry.spec.clone(),
            target: entry.target.clone(),
            fstype: entry.fstype.clone(),
            options: entry.options.clone(),
        })
        .collect();
    report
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
    use std::path::Path;

    use super::{
        bind_by_device, bind_by_name, classify_target, parallel_map, resolve_state, resolve_target,
        validate_named_target, DeviceIndex, EntryBinding, TargetFacts, TargetKind,
    };
    use crate::model::{CrypttabEntry, OpenState};

    fn entry(name: &str, device: &str, keyfile: &str) -> CrypttabEntry {
        CrypttabEntry {
            name: name.into(),
            device: device.into(),
            keyfile: keyfile.into(),
            options: vec!["luks".into()],
        }
    }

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

    #[test]
    fn classify_target_distinguishes_specs_paths_and_names() {
        for spec in ["UUID=abc", "LABEL=data", "PARTUUID=abc", "PARTLABEL=data"] {
            assert_eq!(
                classify_target(spec, TargetFacts::default()),
                TargetKind::Spec
            );
        }
        assert_eq!(
            classify_target(
                "/dev/sda1",
                TargetFacts {
                    has_slash: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Path
        );
        assert_eq!(
            classify_target(
                "sda1",
                TargetFacts {
                    is_block_device: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Path
        );
        assert_eq!(
            classify_target(
                "cryptroot",
                TargetFacts {
                    in_crypttab: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Name
        );
        assert_eq!(
            classify_target(
                "cryptroot",
                TargetFacts {
                    is_mapper: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Name
        );
        assert_eq!(
            classify_target("ABC-123", TargetFacts::default()),
            TargetKind::UuidPrefix
        );
    }

    #[test]
    fn resolve_target_uses_prefix_path_and_basename() {
        let prefix = resolve_target("ABC", TargetKind::UuidPrefix, Some("/dev/sda1".into()));
        assert!(prefix.is_path);
        assert_eq!(prefix.mapping, "sda1");
        assert_eq!(prefix.device_hint.as_deref(), Some("/dev/sda1"));
        assert_eq!(prefix.uuid_prefix_check, None);

        let spec = resolve_target("UUID=root", TargetKind::Spec, Some("/dev/sda2".into()));
        assert_eq!(spec.mapping, "sda2");
        assert_eq!(spec.device_hint.as_deref(), Some("/dev/sda2"));
        assert_eq!(spec.uuid_prefix_check.as_deref(), Some("root"));

        let passthrough = resolve_target("PARTUUID=abc", TargetKind::Spec, None);
        assert_eq!(passthrough.mapping, "PARTUUID=abc");
        assert_eq!(passthrough.device_hint.as_deref(), Some("PARTUUID=abc"));

        let name = resolve_target("cryptroot", TargetKind::Name, None);
        assert!(!name.is_path);
        assert_eq!(name.mapping, "cryptroot");
        assert!(name.device_hint.is_none());
    }

    #[test]
    fn validate_named_target_reports_configured_crypttab_path() {
        let err = validate_named_target("ghost", false, false, Path::new("/tmp/crypttab"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "mapping 'ghost' is neither in /tmp/crypttab nor currently open"
        );
        assert!(validate_named_target("data", true, false, Path::new("/etc/crypttab")).is_ok());
        assert!(validate_named_target("data", false, true, Path::new("/etc/crypttab")).is_ok());
    }

    #[test]
    fn name_binding_takes_crypttab_device_and_keyfile() {
        let binding = bind_by_name(
            &entry("data", "UUID=abc", "/keys/data.key"),
            "data",
            "/dev/sda1".into(),
        );
        assert_eq!(binding.mapping, "data");
        assert_eq!(binding.device.as_deref(), Some("/dev/sda1"));
        assert_eq!(binding.keyfile.as_deref(), Some("/keys/data.key"));
        assert!(binding.in_crypttab);
    }

    #[test]
    fn device_binding_ignores_basename_collisions_and_mapper_specs() {
        let entries = vec![
            entry("sda1", "/dev/sdb1", "-"),
            entry("data", "/dev/sda1", "/keys/data.key"),
        ];
        let resolve = |spec: &str| spec.to_string();

        assert_eq!(
            bind_by_device(&entries, "sda1", "sda1", resolve).map(|binding| binding.mapping),
            None
        );
        let binding = bind_by_device(&entries, "/dev/sda1", "/dev/sda1", resolve).unwrap();
        assert_eq!(binding.mapping, "data");
        assert_eq!(binding.device.as_deref(), Some("/dev/sda1"));
        assert_eq!(binding.keyfile.as_deref(), Some("/keys/data.key"));

        let mapper_only = vec![entry("m", "/dev/mapper/data", "-")];
        assert!(bind_by_device(
            &mapper_only,
            "/dev/mapper/data",
            "/dev/mapper/data",
            resolve
        )
        .is_none());
    }

    #[test]
    fn device_binding_uses_resolved_identity_and_first_match() {
        let entries = vec![
            entry("first", "UUID=abc", "-"),
            entry("second", "/dev/disk/by-uuid/abc", "key"),
        ];
        let binding = bind_by_device(&entries, "/dev/disk/by-uuid/abc", "/dev/sda1", |spec| {
            if spec == "UUID=abc" {
                "/dev/sda1".into()
            } else {
                spec.to_string()
            }
        })
        .unwrap();
        assert_eq!(binding.mapping, "first");
        assert_eq!(binding.device.as_deref(), Some("/dev/sda1"));
    }

    #[test]
    fn standalone_mapper_hint_resolves_container_and_open_state() {
        let mut index = DeviceIndex::default();
        index
            .mapper_to_dev
            .insert("cryptroot".into(), "/dev/sda2".into());
        let binding = EntryBinding {
            mapping: "sda2".into(),
            device: None,
            keyfile: None,
            in_crypttab: false,
        };
        let state = resolve_state(
            binding,
            Some("/dev/mapper/cryptroot"),
            Some("/dev/mapper/cryptroot"),
            &index,
            |mapping| mapping == "cryptroot",
            |_| true,
        );
        assert_eq!(state.mapping, "cryptroot");
        assert_eq!(state.container.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.device.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.open, OpenState::Opened);
        assert!(!state.in_crypttab);
    }

    #[test]
    fn standalone_device_hint_follows_dev_to_mapper_index() {
        let mut index = DeviceIndex::default();
        index
            .dev_to_mapper
            .insert("/dev/sda2".into(), "custom".into());
        let binding = EntryBinding {
            mapping: "sda2".into(),
            device: None,
            keyfile: None,
            in_crypttab: false,
        };
        let state = resolve_state(
            binding,
            Some("/dev/sda2"),
            Some("/dev/sda2"),
            &index,
            |_| false,
            |_| true,
        );
        assert_eq!(state.mapping, "custom");
        assert_eq!(state.container.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.device.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.open, OpenState::Opened);
    }

    #[test]
    fn offline_and_closed_states_depend_on_device_presence() {
        let binding = EntryBinding {
            mapping: "missing".into(),
            device: Some("/dev/never".into()),
            keyfile: None,
            in_crypttab: true,
        };
        let offline = resolve_state(
            binding.clone(),
            None,
            None,
            &DeviceIndex::default(),
            |_| false,
            |_| false,
        );
        assert_eq!(offline.open, OpenState::Offline);
        assert_eq!(offline.container.as_deref(), Some("/dev/never"));

        let closed = resolve_state(
            binding,
            None,
            None,
            &DeviceIndex::default(),
            |_| false,
            |_| true,
        );
        assert_eq!(closed.open, OpenState::Closed);
    }

    #[test]
    fn open_mapping_gets_container_from_index() {
        let mut index = DeviceIndex::default();
        index
            .mapper_to_dev
            .insert("data".into(), "/dev/sda1".into());
        let binding = EntryBinding {
            mapping: "data".into(),
            device: Some("/dev/sda1".into()),
            keyfile: None,
            in_crypttab: true,
        };
        let state = resolve_state(binding, None, None, &index, |name| name == "data", |_| true);
        assert_eq!(state.open, OpenState::Opened);
        assert_eq!(state.container.as_deref(), Some("/dev/sda1"));
        assert_eq!(state.device.as_deref(), Some("/dev/sda1"));
    }
}
