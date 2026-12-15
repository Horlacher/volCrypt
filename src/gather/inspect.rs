//! Detailed inspect report construction.

use super::scan::*;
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
    let open_names = dmsetup::open_mappings(ctx.runner);
    let index = build_device_index(ctx.runner, ctx.fs, &open_names);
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

    let backing_info = match &device {
        Some(device) if ctx.fs.is_block_device(device) => {
            lsblk::backing_info(ctx.runner, ctx.fs, device)
        }
        Some(device) if ctx.fs.is_regular_file(device) => {
            let size = ctx.fs.file_size(device).map(human_size_string);
            if size.is_some() {
                LsblkInfo {
                    size,
                    ..Default::default()
                }
            } else if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) {
                lsblk::backing_info(ctx.runner, ctx.fs, &format!("/dev/mapper/{mapping}"))
            } else {
                LsblkInfo::default()
            }
        }
        _ if open == OpenState::Opened && ctx.fs.is_mapper_present(&mapping) => {
            lsblk::backing_info(ctx.runner, ctx.fs, &format!("/dev/mapper/{mapping}"))
        }
        _ => LsblkInfo::default(),
    };
    let backing = (!backing_info.is_empty()).then_some(backing_info);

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
        let inv = findmnt_df::MountInventory::scan(ctx.runner, ctx.fs);
        let df = if ctx.df_human {
            findmnt_df::DfRequest::Human
        } else {
            findmnt_df::DfRequest::Bytes
        };
        if let Some(devno) = findmnt_df::mapper_devno(&inv.graph, ctx.fs, &mapping) {
            inv.under(ctx.runner, &[devno], df)
        } else {
            Vec::new()
        }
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

pub(super) fn keyfile_info(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    path: &str,
) -> KeyfileInfo {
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
    let insecure = mode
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
    }
}

/// Read the LUKS header of a container without the inspect resolution.
pub fn probe_container(ctx: &Context<'_>, device: &str) -> HeaderProbe {
    cryptsetup::probe_header(ctx.runner, ctx.fs, device)
}
