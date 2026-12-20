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
            let device = format!("/dev/{parent_display}");
            // But the backing device is the actual block device path; prefer kernel name path.
            let device =
                if fs.is_block_device(&format!("/dev/{pkname}")) || !fs.is_block_device(&device) {
                    format!("/dev/{pkname}")
                } else {
                    device
                };
            index.mapper_to_dev.insert(name.clone(), device.clone());
            index.dev_to_mapper.insert(device.clone(), name.clone());
            let backing_file = loop_files
                .get(&pkname)
                .cloned()
                .or_else(|| loop_files.get(&device).cloned());
            if let Some(file) = backing_file {
                if let Some(resolved) = fs.resolve_link(&file) {
                    index.dev_to_mapper.insert(resolved, name.clone());
                }
                index.dev_to_mapper.insert(file.clone(), name.clone());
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

    // Fallback pass for crypt rows not in open_names? No - open_names comes from dmsetup.
    // Also fill any crypt rows from lsblk that weren't resolved (keeps old behavior for
    // cases where index was built without dm name list oddities) - not needed.

    // Preserve the original extra pass: for crypt rows with PKNAME when not already
    // mapped (e.g. when called without precomputed rows and lsblk was re-read). This
    // is now covered above.
    let _ = kname_to_name;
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
}
