//! Detailed inspect report construction.

use super::scan::*;
use super::util::{device_stack_nodes, prefix_mount_stacks, resolve_container_devno_with_loops};
use super::*;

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
    let snapshot = super::snapshot::SystemSnapshot::new(ctx);
    let open_names = snapshot.dm_names().to_vec();
    let index = build_device_index_with(
        ctx.runner,
        ctx.fs,
        &open_names,
        snapshot.loop_files(),
        snapshot.lsblk_rows(),
    );
    let state = InspectResolver::new(ctx, &entries, &index).resolve(target)?;
    Ok(build_inspect_report(
        ctx,
        &entries,
        state,
        Some(&snapshot),
        Some(&index),
    ))
}

/// Fill token metadata/keyslot links from an already-fetched LUKS2 JSON dump.
pub(crate) fn enrich_tokens_from_json_value(
    header: &mut crate::model::LuksHeader,
    json: &serde_json::Value,
) {
    if header.version != 2 || header.tokens.is_empty() {
        return;
    }
    let detailed = cryptsetup::tokens_from_json(json);
    if !detailed.is_empty() {
        header.tokens = detailed;
    }
}

/// Fill token metadata/keyslot links from the LUKS2 JSON dump.
/// The text dump lacks handler fields; JSON is authoritative when available.
/// Returns the fetched JSON (when any) so callers can reuse it.
pub(crate) fn enrich_tokens_from_json(
    runner: &dyn crate::backend::CommandRunner,
    probe_device: &str,
    header: &mut crate::model::LuksHeader,
) -> Option<serde_json::Value> {
    if header.version != 2 || header.tokens.is_empty() {
        return None;
    }
    let json = cryptsetup::luks_dump_json(runner, probe_device)?;
    enrich_tokens_from_json_value(header, &json);
    Some(json)
}

fn build_inspect_report(
    ctx: &Context<'_>,
    entries: &[CrypttabEntry],
    state: ResolvedState,
    snapshot: Option<&super::snapshot::SystemSnapshot<'_>>,
    index: Option<&DeviceIndex>,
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
    // Row key contract: mapper name or partition path. A closed standalone
    // volume is identified by its device path, not by the basename mapping
    // derived from it (that basename is not a resolvable target later).
    let row_key = if in_crypttab || open == OpenState::Opened {
        mapping.clone()
    } else {
        device.clone().unwrap_or_else(|| mapping.clone())
    };
    let probe_dev = container;
    let status = if open == OpenState::Opened {
        index
            .and_then(|idx| idx.statuses.get(&mapping).cloned())
            .unwrap_or_else(|| cryptsetup::status(ctx.runner, &mapping))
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
    // A configured header path is authoritative. Never fall back to the data
    // device when `header=` is present but malformed: that would show (and
    // enable actions on) the wrong header.
    let header_probe_dev = match entry {
        Some(entry) if entry.header_option().is_some() => entry.header_path().map(str::to_string),
        _ => probe_dev.clone(),
    };
    let mut header = match &header_probe_dev {
        Some(device) if ctx.fs.path_exists(device) => {
            cryptsetup::detect_format(ctx.runner, ctx.fs, device, hint)
        }
        _ => HeaderProbe::Na,
    };
    // Enrich token metadata/keyslot links from JSON (text dump lacks handler fields).
    // Lazily fetched once and shared with backup verification below.
    let mut live_json: Option<serde_json::Value> = None;
    if let HeaderProbe::Valid(h) = &mut header {
        if h.version == 2 && !h.tokens.is_empty() {
            if let Some(device) = header_probe_dev.as_deref() {
                live_json = cryptsetup::luks_dump_json(ctx.runner, device);
                if let Some(json) = &live_json {
                    enrich_tokens_from_json_value(h, json);
                }
            }
        }
    }
    let format = device_format(hint, &header);

    let backing_info = match &device {
        Some(device) if ctx.fs.is_block_device(device) => snapshot
            .and_then(|s| s.backing_info_for(device))
            .unwrap_or_else(|| lsblk::backing_info(ctx.runner, ctx.fs, device)),
        Some(device) if ctx.fs.is_regular_file(device) => {
            let size = ctx.fs.file_size(device).map(human_size_string);
            if size.is_some() {
                LsblkInfo {
                    size,
                    ..Default::default()
                }
            } else if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) {
                let mapper = format!("/dev/mapper/{mapping}");
                snapshot
                    .and_then(|s| s.backing_info_for(&mapper))
                    .unwrap_or_else(|| lsblk::backing_info(ctx.runner, ctx.fs, &mapper))
            } else {
                LsblkInfo::default()
            }
        }
        _ if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) => {
            let mapper = format!("/dev/mapper/{mapping}");
            snapshot
                .and_then(|s| s.backing_info_for(&mapper))
                .unwrap_or_else(|| lsblk::backing_info(ctx.runner, ctx.fs, &mapper))
        }
        _ => LsblkInfo::default(),
    };
    let backing = (!backing_info.is_empty()).then_some(backing_info);

    let fs: Option<FsInfo> = if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) {
        let path = format!("/dev/mapper/{mapping}");
        match snapshot.and_then(|s| s.fs_info_for_path(&path)) {
            Some(info) if info.fstype.is_empty() => None,
            Some(info) => Some(info),
            None => lsblk::fs_identity(ctx.runner, &path),
        }
    } else if let Some(probe_dev) = &probe_dev {
        if ctx.fs.path_exists(probe_dev) {
            match snapshot.and_then(|s| s.fs_info_for_path(probe_dev)) {
                Some(info) if info.fstype.is_empty() => None,
                Some(info) => Some(info),
                None => lsblk::fs_identity(ctx.runner, probe_dev),
            }
        } else {
            None
        }
    } else {
        None
    };

    let lvm_needed = match snapshot.and_then(|s| s.graph()) {
        Some(graph) => {
            let has_lvm = graph
                .nodes()
                .any(|n| n.kind == "lvm" || n.fstype.as_deref() == Some("LVM2_member"));
            let has_fstype_info = graph.nodes().any(|n| n.fstype.is_some());
            // If the graph carries no FSTYPE info (minimal/degraded tree), keep old behavior.
            has_lvm || !has_fstype_info
        }
        None => true,
    };
    let lvm_inventory = if lvm_needed {
        lvm::LvmInventory::scan(ctx.runner)
    } else {
        lvm::LvmInventory::default()
    };
    let mut mount_inventory: Option<findmnt_df::MountInventory> = None;
    let mut container_devno: Option<String> = None;
    let mut container_stack: Vec<crate::model::StackNode> = Vec::new();
    let loop_files = snapshot
        .map(|s| s.loop_files().clone())
        .unwrap_or_else(|| lsblk::loop_backing_files(ctx.runner));

    let mounts: Vec<MountPoint> = if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping)
    {
        let mut inv = snapshot
            .and_then(|s| s.mounts().cloned())
            .unwrap_or_else(|| findmnt_df::MountInventory::scan(ctx.runner, ctx.fs));
        let mapper_devno = findmnt_df::mapper_devno(&inv.graph, ctx.fs, &mapping);
        container_devno = resolve_container_devno_with_loops(
            ctx.fs,
            &inv.graph,
            probe_dev.as_deref(),
            &loop_files,
        );
        let mut mounts = match mapper_devno.as_deref() {
            Some(devno) => inv.under(
                ctx.runner,
                &[devno.to_string()],
                findmnt_df::DfRequest::Human,
            ),
            None => Vec::new(),
        };
        prefix_mount_stacks(
            &inv.graph,
            mapper_devno.as_deref(),
            container_devno.as_deref(),
            &mut mounts,
        );
        // An opened volume with nothing mounted still has a container chain.
        if mounts.is_empty() {
            if let Some(devno) = mapper_devno.as_deref() {
                inv.graph
                    .connect_unparented_ancestors_fallback(ctx.runner, devno);
                container_stack = device_stack_nodes(&inv.graph, devno);
            }
        }
        mount_inventory = Some(inv);
        mounts
    } else {
        Vec::new()
    };
    if mount_inventory.is_none() && (!lvm_inventory.pvs.is_empty() || !lvm_inventory.lvs.is_empty())
    {
        mount_inventory = Some(
            snapshot
                .and_then(|s| s.mounts().cloned())
                .unwrap_or_else(|| findmnt_df::MountInventory::scan(ctx.runner, ctx.fs)),
        );
    }
    if container_devno.is_none() {
        if let Some(inv) = mount_inventory.as_ref() {
            container_devno = resolve_container_devno_with_loops(
                ctx.fs,
                &inv.graph,
                probe_dev.as_deref(),
                &loop_files,
            );
        }
    }

    // A closed volume has no mounts to describe its stack: walk the block
    // graph down to the container instead. The container is the last layer,
    // so the closed encrypted payload is never entered.
    if open == OpenState::Closed {
        if let Some(container) = probe_dev
            .as_deref()
            .filter(|container| ctx.fs.path_exists(container))
        {
            let mut graph = match mount_inventory.as_ref() {
                Some(inv) => inv.graph.clone(),
                None => snapshot
                    .and_then(|s| s.graph().cloned())
                    .unwrap_or_else(|| lsblk::BlockGraph::scan(ctx.runner, ctx.fs)),
            };
            if let Some(devno) =
                resolve_container_devno_with_loops(ctx.fs, &graph, Some(container), &loop_files)
            {
                graph.connect_unparented_ancestors_fallback(ctx.runner, &devno);
                container_stack = device_stack_nodes(&graph, &devno);
            }
        }
    }
    // A file container is a layer of its own, even when no loop device is
    // attached yet.
    if mounts.is_empty() && (open == OpenState::Closed || !container_stack.is_empty()) {
        if let Some(container) = probe_dev
            .as_deref()
            .filter(|path| ctx.fs.is_regular_file(path))
        {
            container_stack.insert(
                0,
                crate::model::StackNode {
                    name: container.to_string(),
                    kind: crate::model::StackKind::File,
                    size: ctx.fs.file_size(container).map(human_size_string),
                },
            );
        }
    }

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

    let lvm = detect_from_inventory(
        &lvm_inventory,
        (open == OpenState::Opened).then_some(mapping.as_str()),
        probe_dev.as_deref(),
    );
    let lvm_report = build_lvm_report(
        ctx.fs,
        &lvm_inventory,
        mount_inventory.as_ref(),
        &mapping,
        open,
        container_devno.as_deref(),
        &mounts,
        &lvm,
    );

    let mapper_size = mount_inventory.as_ref().and_then(|inv| {
        findmnt_df::mapper_devno(&inv.graph, ctx.fs, &mapping)
            .and_then(|devno| inv.graph.node_by_devno(&devno))
            .and_then(|node| node.size.clone())
    });
    let available = build_available(
        ctx.runner,
        &mapping,
        open,
        fs.as_ref(),
        &mounts,
        lvm_report.as_ref(),
        probe_dev.as_deref(),
        mapper_size,
        snapshot,
    );

    let keyfile = keyfile
        .filter(|path| !crate::model::is_disabled_keyfile(path))
        .map(|path| {
            let options = entry
                .map(|e| e.options.as_slice())
                .unwrap_or(&[] as &[String]);
            keyfile_info(ctx.runner, ctx.fs, &path, options)
        });

    let container_file = device.as_deref().and_then(|path| {
        if !ctx.fs.is_regular_file(path) {
            return None;
        }
        let meta = ctx.fs.path_metadata(path)?;
        let (resolved_path, resolved_meta) = if meta.is_symlink {
            let resolved = ctx
                .fs
                .resolve_link(path)
                .unwrap_or_else(|| path.to_string());
            let rmeta = ctx.fs.path_metadata(&resolved).unwrap_or(meta);
            (resolved, rmeta)
        } else {
            (path.to_string(), meta)
        };
        let size = backing
            .as_ref()
            .and_then(|b| b.size.clone())
            .or_else(|| ctx.fs.file_size(path).map(human_size_string));
        Some(crate::model::FileIdentity {
            path: path.to_string(),
            resolved: (resolved_path != path).then_some(resolved_path),
            size,
            mode: Some(format!("{:04o}", resolved_meta.mode & 0o777)),
            uid: Some(resolved_meta.uid),
            has_acl: resolved_meta.has_posix_acl,
            is_symlink: meta.is_symlink,
        })
    });

    let device_model = Device {
        key: row_key,
        name: if device_hint.is_some() {
            device.clone().unwrap_or_else(|| mapping.clone())
        } else {
            mapping.clone()
        },
        display: None,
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
        stack: container_stack,
        lvm,
        warnings: Vec::new(),
    };

    let mut report = InspectReport {
        device: device_model,
        keyfile,
        open_mode,
        fstab: Vec::new(),
        lvm: lvm_report,
        available,
        header_backup: None,
        container_file,
    };
    report.device.uid = match &report.device.header {
        HeaderProbe::Valid(header) => Some(header.uuid.clone()),
        HeaderProbe::Bitlk(header) => header.guid.clone(),
        _ => None,
    }
    .filter(|uuid| !uuid.is_empty());
    report.device.warnings =
        crate::model::compute_warnings_with_keyfile_source(&report.device, report.keyfile.as_ref());
    if matches!(report.device.header, crate::model::HeaderProbe::Invalid)
        && report.device.luks_capable()
        && !report
            .device
            .warnings
            .iter()
            .any(|warning| warning.code == "invalid-header")
    {
        report.device.warnings.push(crate::model::Warning {
            code: "invalid-header".into(),
            severity: crate::model::Severity::Error,
            message: "no supported encryption header was found; restore a header backup or repair the header metadata (volcrypt repair-header)".into(),
        });
    }
    if let Some(lvm_report) = &report.lvm {
        report
            .device
            .warnings
            .extend(thin_pool_warnings(lvm_report));
    }
    if let Some(entry) = entry {
        report
            .device
            .warnings
            .extend(crate::gather::detached_header_warnings(entry, ctx.fs));
        let token_opts = crate::crypttab::parse_token_options(&entry.options);
        let (header_tokens, header_version) = match &report.device.header {
            crate::model::HeaderProbe::Valid(h) => (h.tokens.clone(), Some(h.version)),
            _ => (Vec::new(), None),
        };
        let header_is_luks1 = header_version == Some(1);
        let header_is_luks2 = header_version == Some(2);
        if token_opts.has_any() && header_is_luks1 {
            report.device.warnings.push(crate::model::Warning {
                code: "token-luks1".into(),
                severity: crate::model::Severity::Warn,
                message: "crypttab requests a systemd token but the volume is LUKS1 (tokens require LUKS2)".into(),
            });
        }
        if header_is_luks2 {
            for requested in token_opts.requested_types() {
                let present = header_tokens
                    .iter()
                    .any(|t| t.kind.to_ascii_lowercase().contains(requested));
                if !present {
                    report.device.warnings.push(crate::model::Warning {
                        code: "token-not-enrolled".into(),
                        severity: crate::model::Severity::Warn,
                        message: format!(
                            "crypttab requests {requested} token but no {requested} token is enrolled in the LUKS2 header"
                        ),
                    });
                }
            }
            if !header_tokens.is_empty() && !token_opts.has_any() {
                report.device.warnings.push(crate::model::Warning {
                    code: "token-not-referenced".into(),
                    severity: crate::model::Severity::Warn,
                    message:
                        "LUKS2 header has enrolled token(s) but crypttab references no token option"
                            .into(),
                });
            }
        }
    }
    // A3: verify default header backup when present (read-only; extra luksDump calls).
    if report.device.luks_capable() {
        if let Some(probe_dev_path) = header_probe_dev
            .as_deref()
            .or(report.device.container.as_deref())
            .or(report.device.device_path.as_deref())
        {
            let backup_path =
                crate::paths::header_backup_path(&ctx.backup_dir, &report.device.name);
            if backup_path.exists() {
                let live_header = report.device.header.header().cloned();
                // Fetch live JSON once (lazily) if token enrichment didn't need it.
                if live_json.is_none() && live_header.as_ref().is_some_and(|h| h.version == 2) {
                    if let Some(dev) = header_probe_dev.as_deref().filter(|d| *d == probe_dev_path)
                    {
                        live_json = cryptsetup::luks_dump_json(ctx.runner, dev);
                    }
                }
                let live_json_for_check = header_probe_dev
                    .as_deref()
                    .filter(|d| *d == probe_dev_path)
                    .and(live_json.as_ref());
                let check = crate::actions::verify_header_backup_with_live(
                    ctx.runner,
                    probe_dev_path,
                    &backup_path,
                    live_header.as_ref(),
                    live_json_for_check,
                );
                if check.verdict != crate::model::HeaderBackupVerdict::Match {
                    report.device.warnings.push(crate::model::Warning {
                        code: "header-backup".into(),
                        severity: if check.verdict == crate::model::HeaderBackupVerdict::Stale {
                            crate::model::Severity::Warn
                        } else {
                            crate::model::Severity::Error
                        },
                        message: format!(
                            "header backup: {}",
                            crate::actions::header::summarize_backup_check(&check)
                        ),
                    });
                }
                report.header_backup = Some(check);
            }
        }
    }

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

pub(super) fn classify_keyfile(
    fs: &dyn FsProbe,
    path: &str,
    options: &[String],
) -> (crate::model::KeyfileKind, Option<String>) {
    use crate::model::KeyfileKind;

    if let Some(script) = options
        .iter()
        .find_map(|opt| opt.strip_prefix("keyscript="))
    {
        let name = std::path::Path::new(script)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(script)
            .to_string();
        return (KeyfileKind::Keyscript, Some(name));
    }
    if let Some(rest) = path.strip_prefix("/run/secrets/") {
        return (KeyfileKind::Sops, Some(rest.to_string()));
    }
    if let Some(rest) = path.strip_prefix("/run/agenix/") {
        return (KeyfileKind::Agenix, Some(rest.to_string()));
    }
    if let Some(rest) = path.strip_prefix("/run/credentials/") {
        return (KeyfileKind::SystemdCredential, Some(rest.to_string()));
    }
    if matches!(path, "/dev/urandom" | "/dev/random" | "/dev/hwrng") {
        return (KeyfileKind::Random, None);
    }
    let is_block = fs.is_block_device(path)
        || fs
            .resolve_link(path)
            .is_some_and(|target| fs.is_block_device(&target));
    if is_block {
        return (KeyfileKind::BlockDevice, None);
    }
    if path == "/crypto_keyfile.bin" {
        return (KeyfileKind::Initrd, None);
    }
    (KeyfileKind::File, None)
}

pub(super) fn keyfile_info(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    path: &str,
    options: &[String],
) -> KeyfileInfo {
    let (kind, secret_name) = classify_keyfile(fs, path, options);
    let exists = fs.path_exists(path);
    let mode = runner
        .run("stat", &["-c", "%a", "--", path])
        .stdout
        .trim()
        .to_string();
    let perms = runner
        .run("stat", &["-c", "%A", "--", path])
        .stdout
        .trim()
        .to_string();
    let mode = (!mode.is_empty()).then_some(mode);
    let perms = (!perms.is_empty()).then_some(perms);
    let mode_sensitive = matches!(
        kind,
        crate::model::KeyfileKind::File
            | crate::model::KeyfileKind::Sops
            | crate::model::KeyfileKind::Agenix
            | crate::model::KeyfileKind::SystemdCredential
            | crate::model::KeyfileKind::Initrd
    );
    let insecure = mode_sensitive
        && mode
            .as_deref()
            .and_then(|mode| u32::from_str_radix(mode, 8).ok())
            .map(|mode| mode & 0o077 != 0)
            .unwrap_or(exists);
    KeyfileInfo {
        path: path.to_string(),
        exists,
        mode,
        perms,
        insecure,
        kind,
        secret_name,
    }
}

fn detect_from_inventory(
    inv: &lvm::LvmInventory,
    mapper: Option<&str>,
    container: Option<&str>,
) -> LvmInfo {
    if let Some(mapper) = mapper {
        let mut names: Vec<String> = inv
            .pvs
            .iter()
            .filter(|row| row.pv_name == mapper || row.pv_name == format!("/dev/mapper/{mapper}"))
            .map(|row| row.vg_name.clone())
            .filter(|vg| !vg.is_empty())
            .collect();
        names.sort();
        names.dedup();
        if !names.is_empty() {
            return LvmInfo::LuksOnLvm { vgs: names };
        }
    }
    if let Some(container) = container {
        for lv in &inv.lvs {
            if lv.lv_path == container || container == format!("/dev/{}/{}", lv.vg_name, lv.lv_name)
            {
                return LvmInfo::LvmOnLuks {
                    lv_path: lv.lv_path.clone(),
                    vg: (!lv.vg_name.is_empty()).then(|| lv.vg_name.clone()),
                    lv: (!lv.lv_name.is_empty()).then(|| lv.lv_name.clone()),
                };
            }
        }
    }
    LvmInfo::None
}

fn devno_of(graph: &lsblk::BlockGraph, fs: &dyn FsProbe, name: &str) -> Option<String> {
    graph
        .devno_by_name(name)
        .or_else(|| findmnt_df::device_devno(graph, fs, name))
}

fn lv_devno(graph: &lsblk::BlockGraph, fs: &dyn FsProbe, lv: &lvm::LvRow) -> Option<String> {
    devno_of(graph, fs, &lv.lv_path)
        .or_else(|| {
            devno_of(
                graph,
                fs,
                &format!("/dev/mapper/{}", lvm::dm_name(&lv.vg_name, &lv.lv_name)),
            )
        })
        .or_else(|| devno_of(graph, fs, &format!("/dev/{}/{}", lv.vg_name, lv.lv_name)))
}

/// Restrict the LVM inventory to VGs intersecting the inspected stack.
#[allow(clippy::too_many_arguments)]
fn build_lvm_report(
    fs: &dyn FsProbe,
    inv: &lvm::LvmInventory,
    inventory: Option<&findmnt_df::MountInventory>,
    mapping: &str,
    open: OpenState,
    container_devno: Option<&str>,
    mounts: &[MountPoint],
    info: &LvmInfo,
) -> Option<LvmReport> {
    if inv.pvs.is_empty() && inv.vgs.is_empty() && inv.lvs.is_empty() {
        return None;
    }
    let mut relevant: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    match info {
        LvmInfo::LuksOnLvm { vgs } => relevant.extend(vgs.iter().cloned()),
        LvmInfo::LvmOnLuks { vg: Some(vg), .. } => {
            relevant.insert(vg.clone());
        }
        _ => {}
    }
    if let Some(inventory) = inventory {
        let graph = &inventory.graph;
        let mut known: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if open == OpenState::Opened {
            if let Some(devno) = findmnt_df::mapper_devno(graph, fs, mapping) {
                known.insert(devno);
            }
        }
        if let Some(container_devno) = container_devno {
            known.insert(container_devno.to_string());
        }
        for mount in mounts {
            let source = findmnt_df::strip_btrfs_subvol_suffix(&mount.source);
            if let Some(devno) = devno_of(graph, fs, &source) {
                known.extend(graph.ancestors_inclusive(&devno));
            }
        }
        let seed_known: Vec<String> = known.iter().cloned().collect();
        for devno in &seed_known {
            known.extend(graph.ancestors_inclusive(devno));
        }
        loop {
            let mut changed = false;
            for pv in &inv.pvs {
                if pv.vg_name.is_empty() {
                    continue;
                }
                if devno_of(graph, fs, &pv.pv_name).is_some_and(|d| known.contains(&d))
                    && relevant.insert(pv.vg_name.clone())
                {
                    changed = true;
                }
            }
            for lv in &inv.lvs {
                if lv_devno(graph, fs, lv).is_some_and(|d| known.contains(&d))
                    && relevant.insert(lv.vg_name.clone())
                {
                    changed = true;
                }
            }
            for lv in &inv.lvs {
                if relevant.contains(&lv.vg_name) {
                    if let Some(devno) = lv_devno(graph, fs, lv) {
                        // Ancestors link the LV to its PV; descendants link
                        // onward to a nested LUKS mapper sitting on the LV.
                        for related in graph
                            .ancestors_inclusive(&devno)
                            .union(&graph.descendants_inclusive(&devno))
                            .cloned()
                            .collect::<Vec<_>>()
                        {
                            if known.insert(related) {
                                changed = true;
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
    relevant.retain(|vg| !vg.is_empty());
    if relevant.is_empty() {
        return None;
    }
    let mut vgs: Vec<VgInfo> = inv
        .vgs
        .iter()
        .filter(|vg| relevant.contains(&vg.vg_name))
        .map(|vg| VgInfo {
            name: vg.vg_name.clone(),
            size: vg.size.clone(),
            free: vg.free.clone(),
            lv_count: vg.lv_count,
        })
        .collect();
    for name in &relevant {
        if !vgs.iter().any(|vg| &vg.name == name) {
            vgs.push(VgInfo {
                name: name.clone(),
                size: String::new(),
                free: String::new(),
                lv_count: inv.lvs.iter().filter(|lv| &lv.vg_name == name).count(),
            });
        }
    }
    vgs.sort_by(|a, b| a.name.cmp(&b.name));
    let mut lvs: Vec<LvInfo> = inv
        .lvs
        .iter()
        .filter(|lv| relevant.contains(&lv.vg_name))
        .map(|lv| LvInfo {
            path: lv.lv_path.clone(),
            vg: lv.vg_name.clone(),
            name: lv.lv_name.clone(),
            size: lv.size.clone(),
            pool: lv.pool_lv.clone(),
            attr: lv.attr.clone(),
        })
        .collect();
    lvs.sort_by(|a, b| a.path.cmp(&b.path));
    let mut pools: Vec<ThinPoolInfo> = inv
        .pools
        .iter()
        .filter(|pool| relevant.contains(&pool.vg_name))
        .map(|pool| ThinPoolInfo {
            vg: pool.vg_name.clone(),
            name: pool.lv_name.clone(),
            size: pool.size.clone(),
            data_percent: pool.data_percent,
            metadata_percent: pool.metadata_percent,
        })
        .collect();
    pools.sort_by(|a, b| (a.vg.as_str(), a.name.as_str()).cmp(&(b.vg.as_str(), b.name.as_str())));
    if vgs.is_empty() && lvs.is_empty() && pools.is_empty() {
        return None;
    }
    Some(LvmReport { vgs, lvs, pools })
}

/// Filesystem types volCrypt may offer to mount directly.
/// Unknown types are excluded (fail closed).
fn mountable_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "vfat"
            | "msdos"
            | "exfat"
            | "ntfs"
            | "ntfs3"
            | "f2fs"
            | "jfs"
            | "reiserfs"
            | "iso9660"
            | "udf"
            | "squashfs"
            | "hfsplus"
    )
}

/// Unmounted filesystems on this volume's stack that Filesystem can offer
/// for mounting: the opened mapper's own filesystem (when it is a real
/// filesystem, not an LVM PV) and relevant LVs with a mountable
/// filesystem. Thin pools themselves, the LUKS-container LV, mounted
/// LVs and LVs without a filesystem are excluded.
#[allow(clippy::too_many_arguments)]
fn build_available(
    runner: &dyn CommandRunner,
    mapping: &str,
    open: OpenState,
    fs: Option<&FsInfo>,
    mounts: &[MountPoint],
    lvm_report: Option<&LvmReport>,
    container: Option<&str>,
    mapper_size: Option<String>,
    snapshot: Option<&super::snapshot::SystemSnapshot<'_>>,
) -> Vec<AvailableMount> {
    let mut available: Vec<AvailableMount> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // Mounted devices across the whole system, independent of this volume's
    // open state: a closed volume can still have mounted sibling LVs. The
    // scan is only worth starting when there is something to filter.
    let needs_mount_table = open == OpenState::Opened || lvm_report.is_some();
    let graph = snapshot.and_then(|snapshot| snapshot.graph());
    let system_mounts: &[findmnt_df::RawMount] = if needs_mount_table {
        snapshot
            .and_then(|snapshot| snapshot.mounts())
            .map(|inventory| inventory.mounts.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };
    let mounted_devnos: std::collections::BTreeSet<String> = {
        let mut mounted: std::collections::BTreeSet<String> = system_mounts
            .iter()
            .map(|mount| mount.block_devno.clone())
            .collect();
        if let Some(snapshot) = snapshot {
            mounted.extend(mounts.iter().filter_map(|mount| {
                snapshot.source_devno(&findmnt_df::strip_btrfs_subvol_suffix(&mount.source))
            }));
        }
        mounted
    };
    // A multi-device filesystem (btrfs RAID1, ...) is one filesystem spread
    // over several devices: a mounted device marks its filesystem UUID as
    // mounted, so its siblings are not offered separately.
    let mounted_fs: std::collections::BTreeSet<String> = match (snapshot, graph) {
        (Some(snapshot), Some(graph)) => mounted_devnos
            .iter()
            .filter_map(|devno| graph.node_by_devno(devno))
            .filter_map(|node| snapshot.fs_info_for_path(&node.device_path()))
            .filter_map(|fs| fs.uuid)
            .filter(|uuid| !uuid.is_empty())
            .collect(),
        _ => std::collections::BTreeSet::new(),
    };
    let mut seen_fs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if open == OpenState::Opened {
        if let Some(fs) = fs.filter(|fs| mountable_fstype(&fs.fstype)) {
            let source = format!("/dev/mapper/{mapping}");
            let mounted = mounts
                .iter()
                .any(|mount| findmnt_df::strip_btrfs_subvol_suffix(&mount.source) == source)
                || graph.is_some_and(|graph| {
                    graph
                        .mapper_devno_by_name(mapping)
                        .is_some_and(|devno| mounted_devnos.contains(&devno))
                });
            let uuid = fs.uuid.as_deref().filter(|uuid| !uuid.is_empty());
            let fs_mounted = uuid.is_some_and(|uuid| mounted_fs.contains(uuid));
            if !mounted && !fs_mounted && seen.insert(source.clone()) {
                if let Some(uuid) = uuid {
                    seen_fs.insert(uuid.to_string());
                }
                available.push(AvailableMount {
                    source,
                    fstype: Some(fs.fstype.clone()),
                    uuid: fs.uuid.clone(),
                    label: fs.label.clone(),
                    size: mapper_size,
                });
            }
        }
    }
    if let Some(lvm) = lvm_report {
        for lv in &lvm.lvs {
            // Thin pools are containers, not filesystems.
            if lv.attr.starts_with('t') {
                continue;
            }
            let mounted = mounts
                .iter()
                .any(|mount| crate::inspect_view::lv_matches_source(lv, &mount.source))
                || graph.is_some_and(|graph| {
                    lv_graph_devno(graph, lv).is_some_and(|devno| mounted_devnos.contains(&devno))
                });
            if mounted {
                continue;
            }
            if let Some(container) = container {
                if crate::inspect_view::lv_matches_source(lv, container) {
                    continue;
                }
            }
            let fs = snapshot
                .and_then(|s| s.fs_info_for_path(&lv.path))
                .or_else(|| lsblk::fs_identity(runner, &lv.path));
            let Some(fs) = fs else {
                continue;
            };
            if !mountable_fstype(&fs.fstype) {
                continue;
            }
            if fs
                .uuid
                .as_deref()
                .filter(|uuid| !uuid.is_empty())
                .is_some_and(|uuid| mounted_fs.contains(uuid))
            {
                continue;
            }
            if !seen.insert(lv.path.clone()) {
                continue;
            }
            available.push(AvailableMount {
                source: lv.path.clone(),
                fstype: Some(fs.fstype),
                uuid: fs.uuid,
                label: fs.label,
                size: (!lv.size.is_empty()).then(|| lv.size.clone()),
            });
        }
    }
    // Partitions and nested block devices inside the opened payload: walk the
    // block graph below the mapper instead of only looking at LVs, so a
    // filesystem on a partition of the opened volume is offered too (a btrfs
    // partition, for example, has no LV to be discovered through).
    if open == OpenState::Opened {
        if let Some(graph) = snapshot.and_then(|snapshot| snapshot.graph()) {
            if let Some(root) = graph
                .mapper_devno_by_name(mapping)
                .or_else(|| graph.devno_by_name(mapping))
            {
                let is_mounted = |devno: &str, path: &str| {
                    mounted_devnos.contains(devno)
                        || mounts.iter().any(|mount| {
                            findmnt_df::strip_btrfs_subvol_suffix(&mount.source) == path
                        })
                };
                for devno in graph.descendants_inclusive(&root) {
                    if devno == root {
                        continue;
                    }
                    let Some(node) = graph.node_by_devno(&devno) else {
                        continue;
                    };
                    let path = node.device_path();
                    if is_mounted(&devno, &path) {
                        continue;
                    }
                    // LVs are offered above under their canonical
                    // /dev/<vg>/<lv> path; skip the graph alias.
                    if lvm_report.is_some_and(|lvm| {
                        lvm.lvs
                            .iter()
                            .any(|lv| crate::inspect_view::lv_matches_source(lv, &path))
                    }) {
                        continue;
                    }
                    // The tree already knows the signature: skip container
                    // layers (LUKS, LVM PV, RAID member, swap) before probing.
                    if node
                        .fstype
                        .as_deref()
                        .is_some_and(|fstype| !mountable_fstype(fstype))
                    {
                        continue;
                    }
                    let fs = snapshot
                        .and_then(|snapshot| snapshot.fs_info_for_path(&path))
                        .or_else(|| lsblk::fs_identity(runner, &path));
                    let Some(fs) = fs else {
                        continue;
                    };
                    if !mountable_fstype(&fs.fstype) {
                        continue;
                    }
                    if let Some(uuid) = fs.uuid.as_deref().filter(|uuid| !uuid.is_empty()) {
                        if mounted_fs.contains(uuid) || !seen_fs.insert(uuid.to_string()) {
                            continue;
                        }
                    }
                    if !seen.insert(path.clone()) {
                        continue;
                    }
                    available.push(AvailableMount {
                        source: path,
                        fstype: Some(fs.fstype),
                        uuid: fs.uuid,
                        label: fs.label,
                        size: node.size.clone(),
                    });
                }
            }
        }
    }
    available.sort_by(|a, b| a.source.cmp(&b.source));
    available
}

/// Graph devno of an LVM logical volume, by dm alias or device path.
fn lv_graph_devno(graph: &lsblk::BlockGraph, lv: &crate::model::LvInfo) -> Option<String> {
    let dm_name = crate::backend::lvm::dm_name(&lv.vg, &lv.name);
    graph
        .mapper_devno_by_name(&dm_name)
        .or_else(|| graph.devno_by_name(&lv.path))
        .or_else(|| graph.devno_by_name(&dm_name))
}

/// Thin-pool findings owned by the LVM report (appended after main warnings).
fn thin_pool_warnings(report: &LvmReport) -> Vec<Warning> {
    let mut warnings = Vec::new();
    for pool in &report.pools {
        let worst = [pool.data_percent, pool.metadata_percent]
            .into_iter()
            .flatten()
            .max();
        let Some(worst) = worst else { continue };
        let label = format!("thin pool {}/{}", pool.vg, pool.name);
        if worst >= 98 {
            warnings.push(Warning {
                code: "thin-pool-full".into(),
                severity: Severity::Error,
                message: format!("{label} is {worst}% full"),
            });
        } else if worst >= 90 {
            warnings.push(Warning {
                code: "thin-pool-nearly-full".into(),
                severity: Severity::Warn,
                message: format!("{label} is {worst}% full"),
            });
        }
    }
    warnings
}

/// Read the LUKS header of a container without the inspect resolution.
pub fn probe_container(ctx: &Context<'_>, device: &str) -> HeaderProbe {
    cryptsetup::probe_header(ctx.runner, ctx.fs, device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    fn lv(path: &str, vg: &str, name: &str) -> lvm::LvRow {
        lvm::LvRow {
            lv_path: path.into(),
            vg_name: vg.into(),
            lv_name: name.into(),
            size: "10g".into(),
            attr: "-wi-ao----".into(),
            pool_lv: None,
            data_percent: None,
            metadata_percent: None,
        }
    }

    #[test]
    fn nested_luks_lvm_closure_includes_both_vgs_once() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"100G\" MAJ:MIN=\"8:2\"\n\
                     NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\"\n\
                     NAME=\"vg0-inner\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"50G\" MAJ:MIN=\"253:1\"\n\
                     NAME=\"cryptdata\" KNAME=\"dm-2\" TYPE=\"crypt\" PKNAME=\"dm-1\" SIZE=\"50G\" MAJ:MIN=\"253:2\"\n\
                     NAME=\"vg1-data\" KNAME=\"dm-3\" TYPE=\"lvm\" PKNAME=\"dm-2\" SIZE=\"50G\" MAJ:MIN=\"253:3\"\n\
                     NAME=\"vg9-other\" KNAME=\"dm-4\" TYPE=\"lvm\" PKNAME=\"sdb1\" SIZE=\"50G\" MAJ:MIN=\"253:4\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        let fs = FakeFs::new();
        let graph = lsblk::BlockGraph::scan(&runner, &fs);
        let inventory = findmnt_df::MountInventory {
            graph,
            mounts: Vec::new(),
            mount_scan_ok: true,
        };
        let inv = lvm::LvmInventory {
            pvs: vec![
                lvm::PvRow {
                    pv_name: "/dev/mapper/cryptroot".into(),
                    vg_name: "vg0".into(),
                },
                lvm::PvRow {
                    pv_name: "/dev/mapper/cryptdata".into(),
                    vg_name: "vg1".into(),
                },
            ],
            vgs: vec![
                lvm::VgRow {
                    vg_name: "vg0".into(),
                    size: "100g".into(),
                    free: "10g".into(),
                    lv_count: 1,
                },
                lvm::VgRow {
                    vg_name: "vg1".into(),
                    size: "100g".into(),
                    free: "10g".into(),
                    lv_count: 1,
                },
                lvm::VgRow {
                    vg_name: "vg9".into(),
                    size: "100g".into(),
                    free: "10g".into(),
                    lv_count: 1,
                },
            ],
            lvs: vec![
                lv("/dev/vg0/inner", "vg0", "inner"),
                lv("/dev/vg1/data", "vg1", "data"),
                lv("/dev/vg9/other", "vg9", "other"),
            ],
            pools: Vec::new(),
        };
        let report = build_lvm_report(
            &fs,
            &inv,
            Some(&inventory),
            "cryptroot",
            OpenState::Opened,
            Some("/dev/sda2"),
            &[],
            &LvmInfo::LuksOnLvm {
                vgs: vec!["vg0".into()],
            },
        )
        .expect("nested report");
        let vg_names: Vec<&str> = report.vgs.iter().map(|vg| vg.name.as_str()).collect();
        assert_eq!(vg_names, vec!["vg0", "vg1"]);
        let lv_paths: Vec<&str> = report.lvs.iter().map(|lv| lv.path.as_str()).collect();
        assert_eq!(lv_paths, vec!["/dev/vg0/inner", "/dev/vg1/data"]);
    }

    #[test]
    fn available_lists_unmounted_mountable_lvs_only() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            let dev = args.last().map(String::as_str).unwrap_or("");
            let line = match dev {
                "/dev/vg0/home" => "FSTYPE=\"ext4\" UUID=\"fs-home\" LABEL=\"home\"",
                "/dev/vg0/swap" => "FSTYPE=\"swap\" UUID=\"\" LABEL=\"\"",
                "/dev/vg0/inner" => "FSTYPE=\"crypto_LUKS\" UUID=\"\" LABEL=\"\"",
                _ => "",
            };
            CommandOutput::ok(format!("{line}\n"))
        });
        let lv_info = |path: &str, vg: &str, name: &str| LvInfo {
            path: path.into(),
            vg: vg.into(),
            name: name.into(),
            size: "10g".into(),
            pool: None,
            attr: "-wi-ao----".into(),
        };
        let mut thin_pool = lv_info("/dev/vg0/pool", "vg0", "pool");
        thin_pool.attr = "twiaotz---".into();
        let lvm = LvmReport {
            vgs: Vec::new(),
            lvs: vec![
                lv_info("/dev/vg0/home", "vg0", "home"),
                lv_info("/dev/vg0/root", "vg0", "root"),
                thin_pool,
                lv_info("/dev/vg0/swap", "vg0", "swap"),
                // Container LV for a nested LUKS volume: not mountable.
                lv_info("/dev/vg0/inner", "vg0", "inner"),
            ],
            pools: Vec::new(),
        };
        let mounts = vec![MountPoint {
            target: "/".into(),
            source: "/dev/mapper/vg0-root".into(),
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df: None,
            capacity_key: Some("fs:253:1".into()),
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        }];
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Opened,
            Some(&FsInfo {
                fstype: "LVM2_member".into(),
                uuid: None,
                label: None,
            }),
            &mounts,
            Some(&lvm),
            Some("/dev/vg0/inner"),
            None,
            None,
        );
        // cryptroot is an LVM PV (not a filesystem), root is mounted,
        // pool/swap/inner are not mountable: only home remains.
        assert_eq!(available.len(), 1, "{available:?}");
        assert_eq!(available[0].source, "/dev/vg0/home");
        assert_eq!(available[0].fstype.as_deref(), Some("ext4"));
        assert_eq!(available[0].uuid.as_deref(), Some("fs-home"));
    }

    #[test]
    fn available_excludes_mounted_sibling_lvs_when_closed() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                return CommandOutput::ok(
                    "NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n\
                     NAME=\"vg0-root\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:1\" FSTYPE=\"ext4\" UUID=\"u-root\" LABEL=\"\"\n\
                     NAME=\"vg0-home\" KNAME=\"dm-2\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:2\" FSTYPE=\"ext4\" UUID=\"u-home\" LABEL=\"\"\n",
                );
            }
            CommandOutput::ok("")
        });
        runner.on("findmnt", |_, _| {
            CommandOutput::ok(
                "TARGET=\"/\" SOURCE=\"/dev/mapper/vg0-root\" FSTYPE=\"ext4\" OPTIONS=\"rw\" FSROOT=\"/\" UUID=\"u-root\" LABEL=\"\" MAJ:MIN=\"253:1\"\n",
            )
        });
        let fs = FakeFs::new();
        let ctx = Context::new(&runner, &fs);
        let snapshot = super::super::snapshot::SystemSnapshot::new(&ctx);
        let lv_info = |path: &str, name: &str| LvInfo {
            path: path.into(),
            vg: "vg0".into(),
            name: name.into(),
            size: "10g".into(),
            pool: None,
            attr: "-wi-ao----".into(),
        };
        let lvm = LvmReport {
            vgs: Vec::new(),
            lvs: vec![
                lv_info("/dev/vg0/root", "root"),
                lv_info("/dev/vg0/home", "home"),
            ],
            pools: Vec::new(),
        };
        // Closed volume: report mounts are empty, but the VG's root LV is
        // mounted on the running system and must not be offered again.
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Closed,
            None,
            &[],
            Some(&lvm),
            None,
            None,
            Some(&snapshot),
        );
        let sources: Vec<&str> = available.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(sources, vec!["/dev/vg0/home"], "{available:?}");
    }

    #[test]
    fn available_lists_unmounted_partitions_inside_opened_payload() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                return CommandOutput::ok(
                    "NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda1\" SIZE=\"100G\" MAJ:MIN=\"253:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n\
                     NAME=\"cryptroot1\" KNAME=\"dm-1\" TYPE=\"part\" PKNAME=\"dm-0\" SIZE=\"60G\" MAJ:MIN=\"253:1\" FSTYPE=\"btrfs\" UUID=\"fs-btrfs\" LABEL=\"data\"\n\
                     NAME=\"cryptroot2\" KNAME=\"dm-2\" TYPE=\"part\" PKNAME=\"dm-0\" SIZE=\"40G\" MAJ:MIN=\"253:2\" FSTYPE=\"ext4\" UUID=\"fs-ext4\" LABEL=\"\"\n\
                     NAME=\"cryptroot3\" KNAME=\"dm-3\" TYPE=\"crypt\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:3\" FSTYPE=\"crypto_LUKS\" UUID=\"\" LABEL=\"\"\n\
                     NAME=\"cryptroot4\" KNAME=\"dm-4\" TYPE=\"part\" PKNAME=\"dm-0\" SIZE=\"20G\" MAJ:MIN=\"253:4\" FSTYPE=\"btrfs\" UUID=\"fs-btrfs\" LABEL=\"data\"\n",
                );
            }
            CommandOutput::ok("")
        });
        let mut fs = FakeFs::new();
        // Mapper aliases so BlockNode::device_path resolves through `display`.
        fs.dirs.insert(
            "/dev/mapper".into(),
            vec![
                "cryptroot".into(),
                "cryptroot1".into(),
                "cryptroot2".into(),
                "cryptroot3".into(),
                "cryptroot4".into(),
            ],
        );
        for name in [
            "cryptroot",
            "cryptroot1",
            "cryptroot2",
            "cryptroot3",
            "cryptroot4",
        ] {
            let dm = match name {
                "cryptroot" => "dm-0",
                "cryptroot1" => "dm-1",
                "cryptroot2" => "dm-2",
                "cryptroot3" => "dm-3",
                _ => "dm-4",
            };
            fs.links
                .insert(format!("/dev/mapper/{name}"), format!("/dev/{dm}"));
        }
        let ctx = Context::new(&runner, &fs);
        let snapshot = super::super::snapshot::SystemSnapshot::new(&ctx);
        let mount = |source: &str| MountPoint {
            target: "/mnt/x".into(),
            source: source.into(),
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df: None,
            capacity_key: None,
            fsroot: None,
            stack: Vec::new(),
            stack_nodes: Vec::new(),
        };
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Opened,
            None,
            &[],
            None,
            None,
            None,
            Some(&snapshot),
        );
        let sources: Vec<&str> = available.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(
            sources,
            vec!["/dev/mapper/cryptroot1", "/dev/mapper/cryptroot2"],
            "{available:?}"
        );
        assert_eq!(available[0].fstype.as_deref(), Some("btrfs"));
        assert_eq!(available[0].uuid.as_deref(), Some("fs-btrfs"));
        assert_eq!(available[0].label.as_deref(), Some("data"));
        assert_eq!(available[0].size.as_deref(), Some("60G"));

        // A mounted partition (even through a subvolume suffix) is not offered.
        let mounts = vec![mount("/dev/mapper/cryptroot2[/@]")];
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Opened,
            None,
            &mounts,
            None,
            None,
            None,
            Some(&snapshot),
        );
        let sources: Vec<&str> = available.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(sources, vec!["/dev/mapper/cryptroot1"], "{available:?}");

        // A mounted device also covers its multi-device siblings: cryptroot4
        // shares the btrfs UUID with cryptroot1 and is not offered separately.
        let mounts = vec![mount("/dev/mapper/cryptroot1")];
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Opened,
            None,
            &mounts,
            None,
            None,
            None,
            Some(&snapshot),
        );
        let sources: Vec<&str> = available.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(sources, vec!["/dev/mapper/cryptroot2"], "{available:?}");

        // The mapper's own filesystem joins the same bookkeeping: it is
        // listed once, and its UUID covers multi-device siblings.
        let mapper_fs = FsInfo {
            fstype: "btrfs".into(),
            uuid: Some("fs-btrfs".into()),
            label: Some("data".into()),
        };
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Opened,
            Some(&mapper_fs),
            &[],
            None,
            None,
            None,
            Some(&snapshot),
        );
        let sources: Vec<&str> = available.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(
            sources,
            vec!["/dev/mapper/cryptroot", "/dev/mapper/cryptroot2"],
            "{available:?}"
        );

        // Mounted through another member of the same filesystem: neither the
        // mapper nor its sibling is offered.
        let mounts = vec![mount("/dev/mapper/cryptroot1[/@]")];
        let available = build_available(
            &runner,
            "cryptroot",
            OpenState::Opened,
            Some(&mapper_fs),
            &mounts,
            None,
            None,
            None,
            Some(&snapshot),
        );
        let sources: Vec<&str> = available.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(sources, vec!["/dev/mapper/cryptroot2"], "{available:?}");
    }

    #[test]
    fn build_available_snapshot_matches_per_lv_probe() {
        fn runner() -> MockRunner {
            let runner = MockRunner::new();
            runner.on("lsblk", |args, _| {
                if args.iter().any(|a| a.contains("MAJ:MIN")) {
                    return CommandOutput::ok(
                        "NAME=\"cryptroot\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"sda2\" SIZE=\"100G\" MAJ:MIN=\"253:0\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n\
                         NAME=\"vg0-lv0\" KNAME=\"dm-1\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:1\" FSTYPE=\"ext4\" UUID=\"u0\" LABEL=\"rootfs\"\n\
                         NAME=\"vg0-lv1\" KNAME=\"dm-2\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:2\" FSTYPE=\"\" UUID=\"\" LABEL=\"\"\n\
                         NAME=\"vg0-lv2\" KNAME=\"dm-3\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:3\" FSTYPE=\"xfs\" UUID=\"u2\" LABEL=\"data\"\n\
                         NAME=\"vg0-lv4\" KNAME=\"dm-4\" TYPE=\"lvm\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:4\" FSTYPE=\"swap\" UUID=\"swap-uuid\" LABEL=\"\"\n\
                         NAME=\"nested\" KNAME=\"dm-5\" TYPE=\"crypt\" PKNAME=\"dm-0\" SIZE=\"10G\" MAJ:MIN=\"253:5\" FSTYPE=\"crypto_LUKS\" UUID=\"\" LABEL=\"\"\n",
                    );
                }
                let dev = args.last().map(String::as_str).unwrap_or("");
                let line = match dev {
                    "/dev/vg0/lv0" => "FSTYPE=\"ext4\" UUID=\"u0\" LABEL=\"rootfs\"",
                    "/dev/vg0/lv2" => "FSTYPE=\"xfs\" UUID=\"u2\" LABEL=\"data\"",
                    "/dev/vg0/lv4" => "FSTYPE=\"swap\" UUID=\"swap-uuid\" LABEL=\"\"",
                    _ => "FSTYPE=\"\" UUID=\"\" LABEL=\"\"",
                };
                CommandOutput::ok(format!("{line}\n"))
            });
            runner
        }
        let lv_info = |path: &str, vg: &str, name: &str| LvInfo {
            path: path.into(),
            vg: vg.into(),
            name: name.into(),
            size: "10g".into(),
            pool: None,
            attr: "-wi-ao----".into(),
        };
        let mut thin_pool = lv_info("/dev/vg0/lv3", "vg0", "lv3");
        thin_pool.attr = "twiaotz---".into();
        let lvm = LvmReport {
            vgs: Vec::new(),
            lvs: vec![
                lv_info("/dev/vg0/lv0", "vg0", "lv0"),
                lv_info("/dev/vg0/lv1", "vg0", "lv1"),
                lv_info("/dev/vg0/lv2", "vg0", "lv2"),
                thin_pool,
                lv_info("/dev/vg0/lv4", "vg0", "lv4"),
            ],
            pools: Vec::new(),
        };

        let snap_runner = runner();
        let fs = FakeFs::new();
        let ctx = Context::new(&snap_runner, &fs);
        let snapshot = super::super::snapshot::SystemSnapshot::new(&ctx);
        let via_snapshot = build_available(
            &snap_runner,
            "cryptroot",
            OpenState::Opened,
            None,
            &[],
            Some(&lvm),
            None,
            None,
            Some(&snapshot),
        );

        let probe_runner = runner();
        let via_probe = build_available(
            &probe_runner,
            "cryptroot",
            OpenState::Opened,
            None,
            &[],
            Some(&lvm),
            None,
            None,
            None,
        );

        assert_eq!(via_snapshot, via_probe);
        let sources: Vec<&str> = via_snapshot.iter().map(|a| a.source.as_str()).collect();
        assert_eq!(sources, vec!["/dev/vg0/lv0", "/dev/vg0/lv2"]);
        let per_lv_calls = |runner: &MockRunner| {
            runner
                .calls_for("lsblk")
                .iter()
                .filter(|c| c.args.iter().any(|a| a == "FSTYPE,UUID,LABEL"))
                .count()
        };
        assert_eq!(per_lv_calls(&snap_runner), 0, "snapshot path probed per LV");
        // lv0, lv1 (empty), lv2 and lv4 (swap) are probed; thin pool is not.
        assert_eq!(per_lv_calls(&probe_runner), 4);
    }

    #[test]
    fn thin_pool_warnings_at_thresholds() {
        let report = LvmReport {
            vgs: Vec::new(),
            lvs: Vec::new(),
            pools: vec![ThinPoolInfo {
                vg: "vg0".into(),
                name: "pool".into(),
                size: "1t".into(),
                data_percent: Some(98),
                metadata_percent: Some(10),
            }],
        };
        let warnings = thin_pool_warnings(&report);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, "thin-pool-full");
        assert_eq!(warnings[0].severity, Severity::Error);
    }

    #[test]
    fn classify_keyfile_sources() {
        use crate::model::KeyfileKind;

        let fs = FakeFs::new();
        let (kind, name) = classify_keyfile(&fs, "/run/secrets/luks/ophion-shared-key", &[]);
        assert_eq!(kind, KeyfileKind::Sops);
        assert_eq!(name.as_deref(), Some("luks/ophion-shared-key"));

        let (kind, name) = classify_keyfile(&fs, "/run/agenix/db-key", &[]);
        assert_eq!(kind, KeyfileKind::Agenix);
        assert_eq!(name.as_deref(), Some("db-key"));

        let (kind, name) = classify_keyfile(
            &fs,
            "/run/credentials/cryptsetup@root.service/luks.key",
            &[],
        );
        assert_eq!(kind, KeyfileKind::SystemdCredential);
        assert_eq!(name.as_deref(), Some("cryptsetup@root.service/luks.key"));

        let (kind, name) = classify_keyfile(&fs, "/dev/urandom", &[]);
        assert_eq!(kind, KeyfileKind::Random);
        assert_eq!(name, None);

        let (kind, name) = classify_keyfile(
            &fs,
            "/run/secrets/ignored",
            &["keyscript=decrypt_keyctl".to_string()],
        );
        assert_eq!(kind, KeyfileKind::Keyscript);
        assert_eq!(name.as_deref(), Some("decrypt_keyctl"));

        let (kind, name) = classify_keyfile(&fs, "/crypto_keyfile.bin", &[]);
        assert_eq!(kind, KeyfileKind::Initrd);
        assert_eq!(name, None);

        let fs = FakeFs::new().with_block("/dev/disk/by-id/usb-key");
        let (kind, name) = classify_keyfile(&fs, "/dev/disk/by-id/usb-key", &[]);
        assert_eq!(kind, KeyfileKind::BlockDevice);
        assert_eq!(name, None);

        let fs = FakeFs::new()
            .with_link("/dev/disk/by-id/usb-key", "/dev/sdb1")
            .with_block("/dev/sdb1");
        let (kind, name) = classify_keyfile(&fs, "/dev/disk/by-id/usb-key", &[]);
        assert_eq!(kind, KeyfileKind::BlockDevice);
        assert_eq!(name, None);

        let fs = FakeFs::new();
        let (kind, name) = classify_keyfile(&fs, "/srv/custom/sops-secret", &[]);
        assert_eq!(kind, KeyfileKind::File);
        assert_eq!(name, None);
    }
}
