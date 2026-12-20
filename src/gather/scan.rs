//! Device/partition scan + probe + merge helpers.

use super::util::*;
use super::*;

/// Container <-> open mapper index (`build_device_index`).
#[derive(Debug, Default, Clone)]
pub struct DeviceIndex {
    pub dev_to_mapper: HashMap<String, String>,
    pub mapper_to_dev: HashMap<String, String>,
    /// Open mapper -> backing file, for loop-backed (file) containers.
    pub mapper_to_file: HashMap<String, String>,
    /// Cached `cryptsetup status` results collected during index build.
    pub statuses: HashMap<String, cryptsetup::CryptsetupStatus>,
}

/// Human-readable size in the style of `lsblk SIZE` (`512M`, `1G`, ...).
pub(super) fn human_size_string(bytes: u64) -> String {
    crate::actions::format_container_size(bytes)
}

/// Canonical identity of a path for dedup comparisons.
pub(super) fn canonical_or_self(fs: &dyn FsProbe, path: &str) -> String {
    fs.resolve_link(path).unwrap_or_else(|| path.to_string())
}

/// Partition scan output plus per-partition probe results.
struct PartitionProbeScan {
    partition_sizes: HashMap<String, String>,
    scanned: HashMap<String, (HeaderProbe, Option<String>)>,
    scanned_order: Vec<(String, Option<String>)>,
}

pub fn build_device_index(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    open_names: &[String],
) -> DeviceIndex {
    let mut index = DeviceIndex::default();
    let loop_files = lsblk::loop_backing_files(runner);
    for name in open_names {
        let status = cryptsetup::status(runner, name);
        if let Some(device) = &status.device {
            index.mapper_to_dev.insert(name.clone(), device.clone());
            index.dev_to_mapper.insert(device.clone(), name.clone());
        }
        let backing_file = status.loop_backing.clone().or_else(|| {
            status
                .device
                .as_deref()
                .and_then(|device| loop_files.get(device).cloned())
        });
        if let Some(file) = backing_file {
            if let Some(resolved) = fs.resolve_link(&file) {
                index.dev_to_mapper.insert(resolved, name.clone());
            }
            index.dev_to_mapper.insert(file.clone(), name.clone());
            index.mapper_to_file.insert(name.clone(), file);
        }
        index.statuses.insert(name.clone(), status);
    }

    let out = runner.run("lsblk", &["-n", "-P", "-o", "NAME,TYPE,FSTYPE,UUID,PKNAME"]);
    if !out.success {
        return index;
    }
    for line in out.stdout.lines() {
        let name = crate::backend::lsblk::lsblk_pair_value(line, "NAME");
        let kind = crate::backend::lsblk::lsblk_pair_value(line, "TYPE");
        let pkname = crate::backend::lsblk::lsblk_pair_value(line, "PKNAME");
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

/// Like [`build_device_index`], but reuses precomputed loop files and an
/// optional lsblk tree (rows from the snapshot) to avoid redundant scans.
pub fn build_device_index_with(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    open_names: &[String],
    loop_files: &HashMap<String, String>,
    lsblk_rows: Option<&[HashMap<String, String>]>,
) -> DeviceIndex {
    let mut index = DeviceIndex::default();

    // Build a lookup from the lsblk tree when available.
    let mut row_by_name: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut kname_to_name: HashMap<String, String> = HashMap::new();
    if let Some(rows) = lsblk_rows {
        for row in rows {
            let name = row.get("NAME").cloned().unwrap_or_default();
            let kname = row.get("KNAME").cloned().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            if !kname.is_empty() {
                kname_to_name.insert(kname.clone(), name.clone());
            }
            row_by_name.insert(name.clone(), row.clone());
        }
    }

    let lsblk_available = lsblk_rows.is_some();

    for name in open_names {
        let row = row_by_name.get(name);
        let kind = row
            .and_then(|r| r.get("TYPE"))
            .map(String::as_str)
            .unwrap_or("");
        let pkname = row
            .and_then(|r| r.get("PKNAME"))
            .cloned()
            .unwrap_or_default();

        if lsblk_available && row.is_some() && kind != "crypt" {
            // Non-crypt dm device (LVM LV, thin pool, etc.): never probe with cryptsetup.
            continue;
        }

        if kind == "crypt" && !pkname.is_empty() && pkname != *name {
            // Resolve crypt mapper from the tree (no cryptsetup status needed).
            let parent_display = kname_to_name
                .get(&pkname)
                .cloned()
                .unwrap_or_else(|| pkname.clone());
            let is_dm_parent = pkname.starts_with("dm-");
            // Canonical mapper device: /dev/mapper/<display> for dm parents
            // (stable; /dev/<display> is not a valid path), /dev/<pkname> otherwise.
            let canonical_device = if is_dm_parent && parent_display != pkname {
                format!("/dev/mapper/{parent_display}")
            } else {
                format!("/dev/{pkname}")
            };
            index
                .mapper_to_dev
                .insert(name.clone(), canonical_device.clone());
            // Register kernel and (for dm parents) mapper spellings; first-wins so a
            // status-derived entry is never overwritten.
            let mut register = |path: String| {
                index
                    .dev_to_mapper
                    .entry(path.clone())
                    .or_insert_with(|| name.clone());
                if let Some(resolved) = fs.resolve_link(&path) {
                    index
                        .dev_to_mapper
                        .entry(resolved)
                        .or_insert_with(|| name.clone());
                }
            };
            register(format!("/dev/{pkname}"));
            if is_dm_parent && parent_display != pkname {
                register(format!("/dev/mapper/{parent_display}"));
            }
            let backing_file = loop_files
                .get(&pkname)
                .cloned()
                .or_else(|| loop_files.get(&canonical_device).cloned());
            if let Some(file) = backing_file {
                register(file.clone());
                index.mapper_to_file.insert(name.clone(), file);
            }
            continue;
        }

        // Fallback: lsblk unavailable, row missing, or crypt row has empty PKNAME.
        // Preserve old behavior (status per open name) only when we can't resolve from tree.
        if !lsblk_available || kind == "crypt" || row.is_none() {
            let status = cryptsetup::status(runner, name);
            if let Some(device) = &status.device {
                index.mapper_to_dev.insert(name.clone(), device.clone());
                index.dev_to_mapper.insert(device.clone(), name.clone());
            }
            let backing_file = status.loop_backing.clone().or_else(|| {
                status
                    .device
                    .as_deref()
                    .and_then(|device| loop_files.get(device).cloned())
            });
            if let Some(file) = backing_file {
                if let Some(resolved) = fs.resolve_link(&file) {
                    index.dev_to_mapper.insert(resolved, name.clone());
                }
                index.dev_to_mapper.insert(file.clone(), name.clone());
                index.mapper_to_file.insert(name.clone(), file);
            }
            index.statuses.insert(name.clone(), status);
        }
    }

    index
}

/// Probe a path for a volume header and a stable identifier.
///
/// `hint` comes from crypttab or an active mapping; it lets plain/TrueCrypt
/// (which have no readable header before opening) be classified without
/// guessing.
pub(super) fn probe_volume(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    device: &str,
    hint: Option<VolumeFormat>,
) -> (HeaderProbe, Option<String>) {
    if !fs.is_block_device(device) && !fs.is_regular_file(device) {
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
pub(super) fn crypttab_format_hint(entry: Option<&CrypttabEntry>) -> Option<VolumeFormat> {
    entry.map(|entry| crypttab::parse_crypttab_mode(&entry.options).format_hint())
}

/// Combine a crypttab/status hint with the parsed header.
pub(super) fn device_format(hint: Option<VolumeFormat>, header: &HeaderProbe) -> VolumeFormat {
    if header.is_luks() {
        return header.format();
    }
    match hint {
        Some(format) if !format.is_luks() && format != VolumeFormat::Unknown => format,
        _ => header.format(),
    }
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
            (ctx.fs.is_block_device(mapped_device) || ctx.fs.is_regular_file(mapped_device))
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

/// Merge crypttab entries and the disk scan into one deduplicated device list.
pub fn gather_devices(ctx: &Context<'_>) -> Result<Vec<Device>> {
    gather_devices_workers(ctx, ctx.workers)
}

/// Like [`gather_devices`], with an explicit probe worker count.
pub fn gather_devices_workers(ctx: &Context<'_>, workers: usize) -> Result<Vec<Device>> {
    let entries = ctx.entries()?;
    let open_names = dmsetup::open_mappings(ctx.runner);

    let mut bdev_to_mapper: HashMap<String, String> = HashMap::new();
    let mut loop_file_by_mapper: HashMap<String, String> = HashMap::new();
    let loop_files = lsblk::loop_backing_files(ctx.runner);
    for name in &open_names {
        let status = cryptsetup::status(ctx.runner, name);
        if let Some(device) = &status.device {
            bdev_to_mapper.insert(device.clone(), name.clone());
        }
        let backing_file = status.loop_backing.clone().or_else(|| {
            status
                .device
                .as_deref()
                .and_then(|device| loop_files.get(device).cloned())
        });
        if let Some(file) = backing_file {
            if let Some(resolved) = ctx.fs.resolve_link(&file) {
                bdev_to_mapper.insert(resolved, name.clone());
            }
            bdev_to_mapper.insert(file.clone(), name.clone());
            loop_file_by_mapper.insert(name.clone(), file);
        }
    }

    let mount_inventory = if open_names.is_empty() {
        None
    } else {
        Some(crate::backend::findmnt_df::MountInventory::scan(
            ctx.runner, ctx.fs,
        ))
    };

    let mut crypttab_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut device_paths: BTreeMap<String, String> = BTreeMap::new();
    for entry in &entries {
        crypttab_entries
            .entry(entry.name.clone())
            .or_insert_with(|| entry.device.clone());
        device_paths
            .entry(entry.name.clone())
            .or_insert_with(|| entry.device.clone());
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

    // Open loop-backed mappers that are neither in crypttab nor found by the
    // partition scan: list them by their backing file while they are open.
    for name in &open_names {
        let Some(file) = loop_file_by_mapper.get(name) else {
            continue;
        };
        if crypttab_entries.contains_key(name) {
            continue;
        }
        let file_key = canonical_or_self(ctx.fs, file);
        let already_listed = device_paths
            .values()
            .any(|path| canonical_or_self(ctx.fs, path) == file_key);
        if already_listed {
            continue;
        }
        crypttab_entries.insert(name.clone(), "-".to_string());
        device_paths.insert(name.clone(), file.clone());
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
            let resolved_keys: Vec<String> = candidate_keys
                .iter()
                .filter_map(|key| ctx.fs.resolve_link(key))
                .collect();
            candidate_keys.extend(resolved_keys);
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
        // Loop-backed containers are identified by their backing file, not
        // by the transient `/dev/loopN` device cryptsetup reports.
        if let Some(file) = mapper_name
            .as_deref()
            .and_then(|mapper| loop_file_by_mapper.get(mapper))
        {
            inspect = file.clone();
            device_path = file.clone();
        }

        let crypttab_entry = entries.iter().find(|entry| entry.name == mapping);
        let entry_hint = crypttab_entry.and_then(|entry| crypttab_format_hint(Some(entry)));
        let detached_header = crypttab_entry
            .and_then(|entry| entry.header_path())
            .map(str::to_string);
        let has_invalid_header_option = crypttab_entry
            .is_some_and(|entry| entry.header_option().is_some() && entry.header_path().is_none());
        let scanned_match = scanned
            .get(&inspect)
            .cloned()
            .or_else(|| {
                probe_alternates
                    .iter()
                    .find_map(|alternate| scanned.get(alternate).cloned())
            })
            .or_else(|| scanned.get(&device_path).cloned());
        let (header, mut uid) = match (&detached_header, has_invalid_header_option) {
            (Some(path), _) if ctx.fs.path_exists(path) => {
                probe_volume(ctx.runner, ctx.fs, path, entry_hint)
            }
            // A configured but missing/invalid header must never fall back to
            // the data device: that would show (and act on) the wrong header.
            (Some(_), _) | (_, true) => (HeaderProbe::Na, None),
            _ => {
                if let Some((header, uid)) = scanned_match {
                    (header, uid)
                } else {
                    let mut result = probe_volume(ctx.runner, ctx.fs, &inspect, entry_hint);
                    if result.0 == HeaderProbe::Na {
                        for alternate in &probe_alternates {
                            let alternate_result =
                                probe_volume(ctx.runner, ctx.fs, alternate, entry_hint);
                            if alternate_result.0 != HeaderProbe::Na {
                                result = alternate_result;
                                break;
                            }
                        }
                    }
                    result
                }
            }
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
            if let Some(inv) = &mount_inventory {
                if let Some(devno) =
                    crate::backend::findmnt_df::mapper_devno(&inv.graph, ctx.fs, &mount_mapper)
                {
                    let mut mounts = inv.under(
                        ctx.runner,
                        std::slice::from_ref(&devno),
                        crate::backend::findmnt_df::DfRequest::None,
                    );
                    let container_hint = container
                        .as_deref()
                        .or_else(|| (device_path != "-").then_some(device_path.as_str()));
                    let container_devno = resolve_container_devno_with_loops(
                        ctx.fs,
                        &inv.graph,
                        container_hint,
                        &loop_files,
                    );
                    prefix_mount_stacks(
                        &inv.graph,
                        Some(&devno),
                        container_devno.as_deref(),
                        &mut mounts,
                    );
                    mounts
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let fs = if open == OpenState::Opened && ctx.fs.is_mapper_present(&mount_mapper) {
            lsblk::fs_identity(ctx.runner, &format!("/dev/mapper/{mount_mapper}"))
        } else {
            None
        };
        let keyfile_checked = crypttab.as_ref().and_then(|entry| {
            entry.has_keyfile().then(|| {
                super::inspect::keyfile_info(ctx.runner, ctx.fs, &entry.keyfile, &entry.options)
            })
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
                .or_else(|| ctx.fs.file_size(device).map(human_size_string))
                .or_else(|| ctx.fs.file_size(&resolved).map(human_size_string))
                .or_else(|| lsblk::device_size(ctx.runner, ctx.fs, &resolved))
                .or_else(|| lsblk::device_size(ctx.runner, ctx.fs, device))
        });
        let backing = backing_size.map(|size| LsblkInfo {
            size: Some(size),
            ..Default::default()
        });
        let mut row = Device {
            stack: Vec::new(),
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
            fs,
            mounts,
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        };
        row.warnings =
            crate::model::compute_warnings_with_keyfile_source(&row, keyfile_checked.as_ref());
        if let Some(entry) = crypttab_entry {
            row.warnings
                .extend(crate::gather::detached_header_warnings(entry, ctx.fs));
        }
        devices.push(row);
    }
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn build_device_index_with_falls_back_on_empty_pkname() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("status") {
                let name = args.get(1).map(String::as_str).unwrap_or("");
                if name == "cryptroot" {
                    return CommandOutput::ok(
                        "  type: LUKS2\n  device: /dev/sda2\n  mode: read/write\n",
                    );
                }
            }
            CommandOutput::fail(1, "not open")
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let rows = vec![HashMap::from([
            ("NAME".into(), "cryptroot".into()),
            ("KNAME".into(), "dm-0".into()),
            ("TYPE".into(), "crypt".into()),
            ("PKNAME".into(), "".into()),
        ])];
        let index = build_device_index_with(
            &runner,
            &fs,
            &["cryptroot".to_string()],
            &HashMap::new(),
            Some(&rows),
        );
        assert_eq!(
            index.mapper_to_dev.get("cryptroot").map(String::as_str),
            Some("/dev/sda2")
        );
        assert_eq!(
            index.dev_to_mapper.get("/dev/sda2").map(String::as_str),
            Some("cryptroot")
        );
        let status_calls: Vec<_> = runner
            .calls_for("cryptsetup")
            .into_iter()
            .filter(|c| c.args.first().map(String::as_str) == Some("status"))
            .collect();
        assert_eq!(status_calls.len(), 1, "status calls: {status_calls:?}");
    }

    #[test]
    fn build_device_index_with_lsblk_unavailable_matches_status_index() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("status") {
                let name = args.get(1).map(String::as_str).unwrap_or("");
                return match name {
                    "cryptroot" => CommandOutput::ok(
                        "  type: LUKS2\n  device: /dev/sda2\n  mode: read/write\n",
                    ),
                    "data" => CommandOutput::ok(
                        "  type: LUKS2\n  device: /dev/loop0\n  loop: /home/u/data.img\n  mode: read/write\n",
                    ),
                    _ => CommandOutput::fail(1, "not open"),
                };
            }
            CommandOutput::fail(1, "")
        });
        let fs = FakeFs::new()
            .with_block("/dev/sda2")
            .with_block("/dev/loop0")
            .with_link("/home/u/data.img", "/home/u/data.img");
        let open = vec!["cryptroot".to_string(), "data".to_string()];
        let index = build_device_index_with(&runner, &fs, &open, &HashMap::new(), None);

        assert_eq!(
            index.mapper_to_dev.get("cryptroot").map(String::as_str),
            Some("/dev/sda2")
        );
        assert_eq!(
            index.dev_to_mapper.get("/dev/sda2").map(String::as_str),
            Some("cryptroot")
        );
        assert_eq!(
            index.mapper_to_dev.get("data").map(String::as_str),
            Some("/dev/loop0")
        );
        assert_eq!(
            index.mapper_to_file.get("data").map(String::as_str),
            Some("/home/u/data.img")
        );
        assert_eq!(
            index
                .dev_to_mapper
                .get("/home/u/data.img")
                .map(String::as_str),
            Some("data")
        );
        let status_calls: Vec<_> = runner
            .calls_for("cryptsetup")
            .into_iter()
            .filter(|c| c.args.first().map(String::as_str) == Some("status"))
            .collect();
        assert_eq!(status_calls.len(), 2, "status calls: {status_calls:?}");
    }

    #[test]
    fn build_device_index_with_skips_status_for_non_crypt_dm_names() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("status") {
                let name = args.get(1).map(String::as_str).unwrap_or("");
                if name == "crypta" || name == "cryptb" {
                    return CommandOutput::ok(format!(
                        "  type: LUKS2\n  device: /dev/{name}_dev\n  mode: read/write\n"
                    ));
                }
            }
            CommandOutput::fail(1, "not open")
        });
        let fs = FakeFs::new();
        let mut rows = vec![
            HashMap::from([
                ("NAME".into(), "crypta".into()),
                ("KNAME".into(), "dm-0".into()),
                ("TYPE".into(), "crypt".into()),
                ("PKNAME".into(), "sda".into()),
            ]),
            HashMap::from([
                ("NAME".into(), "cryptb".into()),
                ("KNAME".into(), "dm-1".into()),
                ("TYPE".into(), "crypt".into()),
                ("PKNAME".into(), "sdb".into()),
            ]),
        ];
        let mut open = vec!["crypta".to_string(), "cryptb".to_string()];
        for i in 0..8 {
            let name = format!("vg0-lv{i}");
            rows.push(HashMap::from([
                ("NAME".into(), name.clone()),
                ("KNAME".into(), format!("dm-{}", i + 2)),
                ("TYPE".into(), "lvm".into()),
                ("PKNAME".into(), "dm-0".into()),
            ]));
            open.push(name);
        }
        let index = build_device_index_with(&runner, &fs, &open, &HashMap::new(), Some(&rows));
        let status_calls: Vec<_> = runner
            .calls_for("cryptsetup")
            .into_iter()
            .filter(|c| c.args.first().map(String::as_str) == Some("status"))
            .collect();
        assert!(
            status_calls.is_empty(),
            "crypt rows resolved from tree; status calls: {status_calls:?}"
        );
        assert_eq!(
            index.mapper_to_dev.get("crypta").map(String::as_str),
            Some("/dev/sda")
        );
        assert_eq!(
            index.mapper_to_dev.get("cryptb").map(String::as_str),
            Some("/dev/sdb")
        );
        for i in 0..8 {
            assert!(
                !index.mapper_to_dev.contains_key(&format!("vg0-lv{i}")),
                "non-crypt dm must not be indexed as crypt mapping"
            );
        }
    }

    #[test]
    fn build_device_index_uses_lsblk_pairs_without_raw_flag() {
        let runner = MockRunner::new();
        let fs = FakeFs::new();
        runner.on("cryptsetup", |_, _| CommandOutput::ok(""));
        runner.on("lsblk", |args, _| {
            assert!(!args.iter().any(|a| a == "-r"));
            assert!(args.windows(2).any(|w| w == ["-n", "-P"]));
            CommandOutput::ok("")
        });
        let _ = build_device_index(&runner, &fs, &[]);
        let calls = runner.calls_for("lsblk");
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn build_device_index_with_maps_luks_on_lvm_parent() {
        // crypt mapper on top of an LVM LV (dm parent)
        let runner = MockRunner::new();
        let fs = FakeFs::new()
            .with_block("/dev/dm-0")
            .with_block("/dev/dm-5")
            .with_block("/dev/mapper/vg0-lv");
        let rows = vec![
            HashMap::from([
                ("NAME".into(), "cryptroot".into()),
                ("KNAME".into(), "dm-5".into()),
                ("TYPE".into(), "crypt".into()),
                ("PKNAME".into(), "dm-0".into()),
            ]),
            HashMap::from([
                ("NAME".into(), "vg0-lv".into()),
                ("KNAME".into(), "dm-0".into()),
                ("TYPE".into(), "lvm".into()),
                ("PKNAME".into(), "".into()),
            ]),
        ];
        let index = build_device_index_with(
            &runner,
            &fs,
            &["cryptroot".to_string()],
            &HashMap::new(),
            Some(&rows),
        );
        assert_eq!(
            index.mapper_to_dev.get("cryptroot").map(String::as_str),
            Some("/dev/mapper/vg0-lv")
        );
        assert_eq!(
            index.dev_to_mapper.get("/dev/dm-0").map(String::as_str),
            Some("cryptroot")
        );
        assert_eq!(
            index
                .dev_to_mapper
                .get("/dev/mapper/vg0-lv")
                .map(String::as_str),
            Some("cryptroot")
        );
        // Must never produce the invalid /dev/<dm-display> path.
        assert!(!index.dev_to_mapper.contains_key("/dev/vg0-lv"));
    }

    #[test]
    fn build_device_index_with_luks_on_lvm_no_dm_node() {
        // Same as above but /dev/dm-0 is absent (restricted /dev) - must not fall back to /dev/vg0-lv.
        let runner = MockRunner::new();
        let fs = FakeFs::new()
            .with_block("/dev/dm-5")
            .with_block("/dev/mapper/vg0-lv");
        let rows = vec![
            HashMap::from([
                ("NAME".into(), "cryptroot".into()),
                ("KNAME".into(), "dm-5".into()),
                ("TYPE".into(), "crypt".into()),
                ("PKNAME".into(), "dm-0".into()),
            ]),
            HashMap::from([
                ("NAME".into(), "vg0-lv".into()),
                ("KNAME".into(), "dm-0".into()),
                ("TYPE".into(), "lvm".into()),
                ("PKNAME".into(), "".into()),
            ]),
        ];
        let index = build_device_index_with(
            &runner,
            &fs,
            &["cryptroot".to_string()],
            &HashMap::new(),
            Some(&rows),
        );
        assert_eq!(
            index.mapper_to_dev.get("cryptroot").map(String::as_str),
            Some("/dev/mapper/vg0-lv")
        );
        assert!(!index.dev_to_mapper.contains_key("/dev/vg0-lv"));
        assert_eq!(
            index.dev_to_mapper.get("/dev/dm-0").map(String::as_str),
            Some("cryptroot")
        );
    }

    #[test]
    fn build_device_index_with_loop_backed_crypt_via_tree() {
        let runner = MockRunner::new();
        let fs = FakeFs::new()
            .with_block("/dev/loop0")
            .with_block("/dev/dm-5")
            .with_link("/data.img", "/data.img");
        let rows = vec![
            HashMap::from([
                ("NAME".into(), "cryptroot".into()),
                ("KNAME".into(), "dm-5".into()),
                ("TYPE".into(), "crypt".into()),
                ("PKNAME".into(), "loop0".into()),
            ]),
            HashMap::from([
                ("NAME".into(), "loop0".into()),
                ("KNAME".into(), "loop0".into()),
                ("TYPE".into(), "loop".into()),
                ("PKNAME".into(), "".into()),
            ]),
        ];
        let mut loop_files = HashMap::new();
        loop_files.insert("/dev/loop0".to_string(), "/data.img".to_string());
        let index = build_device_index_with(
            &runner,
            &fs,
            &["cryptroot".to_string()],
            &loop_files,
            Some(&rows),
        );
        assert_eq!(
            index.mapper_to_file.get("cryptroot").map(String::as_str),
            Some("/data.img")
        );
        assert_eq!(
            index.mapper_to_dev.get("cryptroot").map(String::as_str),
            Some("/dev/loop0")
        );
    }

    #[test]
    fn resolve_state_resolves_backing_device_kernel_and_mapper_spellings() {
        let runner = MockRunner::new();
        let fs = FakeFs::new()
            .with_block("/dev/dm-0")
            .with_block("/dev/dm-5")
            .with_block("/dev/mapper/vg0-lv")
            .with_mapper("cryptroot");
        let rows = vec![
            HashMap::from([
                ("NAME".into(), "cryptroot".into()),
                ("KNAME".into(), "dm-5".into()),
                ("TYPE".into(), "crypt".into()),
                ("PKNAME".into(), "dm-0".into()),
            ]),
            HashMap::from([
                ("NAME".into(), "vg0-lv".into()),
                ("KNAME".into(), "dm-0".into()),
                ("TYPE".into(), "lvm".into()),
                ("PKNAME".into(), "".into()),
            ]),
        ];
        let index = build_device_index_with(
            &runner,
            &fs,
            &["cryptroot".to_string()],
            &HashMap::new(),
            Some(&rows),
        );

        // Backing device kernel name (/dev/dm-0).
        let by_kname = crate::gather::resolve_state(
            crate::gather::EntryBinding {
                mapping: "dm-0".into(),
                device: None,
                keyfile: None,
                in_crypttab: false,
            },
            Some("/dev/dm-0"),
            Some("/dev/dm-0"),
            &index,
            |m| m == "cryptroot",
            |_| true,
        );
        // Backing device mapper path (/dev/mapper/vg0-lv).
        let by_mapper = crate::gather::resolve_state(
            crate::gather::EntryBinding {
                mapping: "vg0-lv".into(),
                device: None,
                keyfile: None,
                in_crypttab: false,
            },
            Some("/dev/mapper/vg0-lv"),
            Some("/dev/mapper/vg0-lv"),
            &index,
            |m| m == "cryptroot",
            |_| true,
        );
        // Mapper-name hint (/dev/mapper/cryptroot) - the mapper itself.
        let by_mapper_name = crate::gather::resolve_state(
            crate::gather::EntryBinding {
                mapping: "cryptroot".into(),
                device: None,
                keyfile: None,
                in_crypttab: false,
            },
            Some("/dev/mapper/cryptroot"),
            Some("/dev/mapper/cryptroot"),
            &index,
            |m| m == "cryptroot",
            |_| true,
        );
        assert_eq!(by_kname.mapping, "cryptroot");
        assert_eq!(by_mapper.mapping, "cryptroot");
        assert_eq!(by_mapper_name.mapping, "cryptroot");
        assert_eq!(by_kname.container, by_mapper.container);
        assert_eq!(by_kname.container, by_mapper_name.container);
        assert_eq!(by_kname.open, by_mapper.open);
        assert_eq!(by_kname.open, by_mapper_name.open);
        assert_eq!(by_kname.open, crate::model::OpenState::Opened);
        assert_eq!(by_kname.container.as_deref(), Some("/dev/mapper/vg0-lv"));
    }
}
