use super::*;

impl<'a> App<'a> {
    pub(in crate::app) fn unlock_form(&self, target: String) -> Screen {
        let format = self
            .devices
            .iter()
            .find(|device| device.key == target || device.name == target)
            .map(|device| device.volume_format())
            .unwrap_or_default();
        let mut form = Form::new(
            format!("Unlock {target}"),
            FormPurpose::Unlock { target },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note = match format {
            crate::model::VolumeFormat::Bitlk => {
                Some("BitLocker: enter the passphrase or the 48-digit recovery key.".into())
            }
            crate::model::VolumeFormat::Tcrypt => {
                Some("TrueCrypt/VeraCrypt: enter the passphrase.".into())
            }
            crate::model::VolumeFormat::Plain => {
                Some("Plain volume: a passphrase or key file is required.".into())
            }
            _ => None,
        };
        Screen::Form(form)
    }

    pub(in crate::app) fn add_key_form(&self, device: String) -> Screen {
        let crypttab_entry = self.matching_crypttab_entry_name(&device);
        let mut form = Form::new(
            format!("Create key on {device}"),
            FormPurpose::AddKey {
                device,
                crypttab_entry,
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        self.fill_new_keyfile_default(&mut form);
        Screen::Form(form)
    }

    /// Proposes `<keyfile_dir>/<display name>.key` for a new key file when the
    /// path is still free; the submit flow generates the missing file. An
    /// existing file is never proposed: the field stays empty so the user has
    /// to choose a path explicitly.
    fn default_new_keyfile_path(&self, form: &Form) -> Option<std::path::PathBuf> {
        let device = match &form.purpose {
            FormPurpose::AddKey { device, .. } | FormPurpose::ChangeKey { device } => device,
            _ => return None,
        };
        if form.value_by_label("new source") != SOURCE_KEY_FILE {
            return None;
        }
        let name = self
            .find_device_row(device)
            .map(Device::display_name)
            .filter(|name| !name.is_empty() && *name != "-")
            .map(str::to_string)
            .or_else(|| match &form.purpose {
                FormPurpose::AddKey {
                    crypttab_entry: Some(name),
                    ..
                } => Some(name.clone()),
                _ => None,
            })?;
        let path = crate::app::form::generated_keyfile_path_in(&self.settings.keyfile_dir, &name);
        (!path.exists()).then_some(path)
    }

    fn fill_new_keyfile_default(&self, form: &mut Form) {
        let Some(path) = self.default_new_keyfile_path(form) else {
            return;
        };
        let focused = form.focus;
        let Some(index) = form
            .fields
            .iter()
            .position(|field| field.label == "new key file path")
        else {
            return;
        };
        let field = &mut form.fields[index];
        if !field.value.is_empty() {
            return;
        }
        field.value = path.to_string_lossy().into_owned();
        if focused == index {
            form.cursor = field.value.chars().count();
        }
    }

    pub(in crate::app) fn remove_key_form(
        &self,
        device: String,
        slot: u32,
        removal: &crate::actions::UnlockPathRemoval,
        header: &crate::model::LuksHeader,
    ) -> Screen {
        let token_name = |id: u32| -> String {
            header
                .tokens
                .iter()
                .find(|t| t.id == id)
                .map(|t| format!("token {} ({})", t.id, t.kind))
                .unwrap_or_else(|| format!("token {id}"))
        };
        let mut form = Form::new(
            format!("Remove slot {slot} from {device}"),
            FormPurpose::RemoveKey {
                device: device.clone(),
                slot,
                token_ids: removal.tokens_to_remove.clone(),
                kept_token_ids: removal.kept_tokens.clone(),
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        let exclusive_names: Vec<String> = removal
            .tokens_to_remove
            .iter()
            .copied()
            .map(&token_name)
            .collect();
        let kept_names: Vec<String> = removal
            .kept_tokens
            .iter()
            .map(|(id, other_slots)| {
                let others = other_slots
                    .iter()
                    .map(|s| format!("slot {s}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{} (also unlocks {others})", token_name(*id))
            })
            .collect();
        form.note = if !exclusive_names.is_empty() && kept_names.is_empty() {
            Some(format!(
                "This slot is bound to {}. Removing it removes the token(s) that only it unlocks; \
                 the token(s) are exported and a header backup is taken first. \
                 The keyslot cannot be used again without re-importing the token.",
                exclusive_names.join(", ")
            ))
        } else if !exclusive_names.is_empty() && !kept_names.is_empty() {
            Some(format!(
                "This slot is bound to {}. Removing it removes {}; {} stay(s) (its reference to slot {slot} becomes stale). \
                 The removed token(s) are exported and a header backup is taken first. \
                 The keyslot cannot be used again without re-importing the token.",
                removal
                    .tokens_to_remove
                    .iter()
                    .chain(removal.kept_tokens.iter().map(|(id, _)| id))
                    .copied()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(&token_name)
                    .collect::<Vec<_>>()
                    .join(", "),
                exclusive_names.join(", "),
                kept_names.join(", "),
            ))
        } else if !kept_names.is_empty() {
            Some(format!(
                "This slot is bound to {}. Removing it does not remove the token(s); they also unlock other slots and stay (their reference to slot {slot} becomes stale).",
                kept_names.join(", "),
            ))
        } else {
            None
        };
        Screen::Form(form)
    }

    pub(in crate::app) fn change_key_form(&self, device: String, slot: Option<u32>) -> Screen {
        let mut form = Form::new(
            format!("Edit keyslot in {device}"),
            FormPurpose::ChangeKey { device },
            Vec::new(),
        );
        if let Some(slot) = slot {
            form.fields
                .push(FormField::text("slot (empty = auto)", slot.to_string()));
        }
        self.sync_key_form(&mut form);
        self.fill_new_keyfile_default(&mut form);
        // Fresh form: keep focus at the first field (the slot pre-seed above
        // would otherwise make sync_key_form restore focus to the slot field).
        form.focus = 0;
        form.cursor = 0;
        Screen::Form(form)
    }

    pub(in crate::app) fn change_passphrase_form(&self, device: String) -> Screen {
        let mut note = "Finds every key slot unlocked by the old password and updates them. Other slots are unchanged. Hardware tokens are not supported here; use the token's own dialog.".to_string();
        if let Some(header) = self
            .devices
            .iter()
            .find(|row| row.key == device)
            .and_then(|row| row.header.header())
        {
            let enabled = header.enabled_slots();
            let count = enabled.len();
            let max_memory_kib = enabled.iter().filter_map(|slot| slot.memory_kib).max();
            let heavy = max_memory_kib.is_some_and(|memory| memory >= 524_288);
            if count >= 2 || heavy {
                note.push('\n');
                let target = self.settings.target_unlock_secs;
                if count == 1 {
                    note.push_str(&format!(
                        "Tests 1 key slot - it runs the full key derivation (tuned for a ~{target}s unlock). This can take a while."
                    ));
                } else {
                    let total = ((target * count as f64) * 10.0).round() / 10.0;
                    note.push_str(&format!(
                        "Tests {count} key slots - each runs the full key derivation (tuned for a ~{target}s unlock per slot, ~{total}s total). This can take a while."
                    ));
                }
                if let Some(memory_kib) = max_memory_kib.filter(|memory| *memory >= 524_288) {
                    note.push_str(&format!(
                        "\nLargest slot: Argon2 with {} MiB - one test can take seconds.",
                        memory_kib / 1024
                    ));
                }
            }
        }
        let mut form = Form::new(
            format!("Change passphrase for {device}"),
            FormPurpose::ChangePassphrase { device },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note = Some(note);
        Screen::Form(form)
    }

    pub(in crate::app) fn test_key_form(&self, device: String, slot: Option<u32>) -> Screen {
        let mut form = Form::new(
            format!("Test key for {device}"),
            FormPurpose::TestKey { device, slot },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note = Some(match slot {
            Some(slot) => format!("Tests the selected key slot (slot {slot})."),
            None => "Tests the key against all key slots.".into(),
        });
        Screen::Form(form)
    }

    pub(in crate::app) fn header_backup_form(&self, device: String) -> Screen {
        let name = device.rsplit('/').next().unwrap_or(&device);
        Screen::Form(Form::new(
            format!("Backup header of {device}"),
            FormPurpose::HeaderBackup {
                device: device.clone(),
            },
            vec![FormField::text(
                "output path",
                crate::paths::header_backup_path(&self.ctx.backup_dir, name).to_string_lossy(),
            )
            .with_browse(Browse::SaveFile)],
        ))
    }

    pub(in crate::app) fn edit_label_form(&self, device: String) -> Screen {
        let (label, subsystem) = self
            .devices
            .iter()
            .find(|row| row.key == device)
            .map(|row| {
                (
                    row.luks_label().unwrap_or("").to_string(),
                    row.luks_subsystem().unwrap_or("").to_string(),
                )
            })
            .unwrap_or_default();
        let subsystem = if subsystem.is_empty() {
            "(no subsystem)".to_string()
        } else {
            subsystem
        };
        Screen::Form(
            Form::new(
                format!("Edit label of {device}"),
                FormPurpose::EditLabel {
                    device: device.clone(),
                },
                vec![FormField::text("label", label).with_placeholder("(no label)")],
            )
            .with_note(format!(
                "Subsystem: {subsystem} (read-only, set by tooling)."
            )),
        )
    }

    pub(in crate::app) fn convert_key_form(
        &self,
        device: String,
        slot: u32,
        current: Option<crate::model::KeySlot>,
    ) -> Screen {
        let already_argon2id = current.as_ref().is_some_and(|slot| {
            slot.pbkdf
                .as_deref()
                .is_some_and(|pbkdf| pbkdf.eq_ignore_ascii_case("argon2id"))
        });
        let mut form = Form::new(
            format!("Re-derive PBKDF of slot {slot}"),
            FormPurpose::ConvertKeyPbkdf {
                device: device.clone(),
                slot,
                current,
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note = Some(if already_argon2id {
            "This keyslot already uses Argon2id; re-derive only to tune stronger parameters. \
             A verified header backup is taken first; the key itself does not change."
                .into()
        } else {
            "Argon2id keyslots can break boot loaders that only support PBKDF2 (GRUB). \
             A verified header backup is taken first; the key itself does not change."
                .into()
        });
        Screen::Form(form)
    }

    pub(in crate::app) fn token_export_form(&self, device: String, token_id: u32) -> Screen {
        let mut form = Form::new(
            format!("Export token {token_id} of {device}"),
            FormPurpose::TokenExport {
                device: device.clone(),
                token_id,
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note = Some(
            "The token payload may contain sensitive metadata; it is written 0600 and never \
             overwrites an existing file."
                .into(),
        );
        Screen::Form(form)
    }

    pub(in crate::app) fn token_import_form(&self, device: String) -> Screen {
        let mut form = Form::new(
            format!("Import a token into {device}"),
            FormPurpose::TokenImport {
                device: device.clone(),
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note =
            Some("An imported token may not unlock anything until its keyslot exists.".into());
        Screen::Form(form)
    }

    pub(in crate::app) fn token_remove_form(
        &self,
        device: String,
        token_id: u32,
        slots: Vec<u32>,
        kept_slots: Vec<(u32, Vec<u32>)>,
    ) -> Screen {
        let mut form = Form::new(
            format!("Remove token {token_id} of {device}"),
            FormPurpose::TokenRemove {
                device: device.clone(),
                token_id,
                slots: slots.clone(),
                kept_slots: kept_slots.clone(),
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        let kept_list = if kept_slots.is_empty() {
            String::new()
        } else {
            let ks = kept_slots
                .iter()
                .map(|(s, _)| s.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!(" Slot(s) {ks} stay (also used by other tokens).")
        };
        form.note = Some(if slots.is_empty() {
            format!(
                "A verified header backup is taken and the token is exported before removal. This \
                 removes the token only, not its keyslot.{kept_list}"
            )
        } else {
            let slot_list = slots
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "A verified header backup is taken and the token is exported before removal. \
                 This also removes keyslot(s) {slot_list} that only this token unlocks.{kept_list} \
                 Use a key from a slot that is not being removed."
            )
        });
        Screen::Form(form)
    }

    pub(in crate::app) fn header_restore_form(&self, device: String) -> Screen {
        Screen::Form(
            Form::new(
                format!("Restore header of {device}"),
                FormPurpose::HeaderRestore {
                    device: device.clone(),
                },
                vec![
                    FormField::text("backup path", "")
                        .with_browse(Browse::OpenFile)
                        .with_browse_start(crate::paths::header_backup_dir(&self.ctx.backup_dir)),
                    FormField::text("type the device path to confirm", ""),
                ],
            )
            .with_note(
                "This overwrites the on-disk LUKS header with the backup. A wrong or damaged \
                 backup can make the volume unreadable. Back up the current header first \
                 (b on the keys screen).",
            ),
        )
    }

    pub(in crate::app) fn header_repair_form(&self, device: String) -> Screen {
        let mut form = Form::new(
            format!("Repair header metadata of {device}"),
            FormPurpose::HeaderRepair {
                device: device.clone(),
            },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        form.note = Some(
            "Repair rewrites damaged LUKS2 metadata from the remaining header copy. \
             A fresh header backup is taken and verified first; a failed repair may \
             leave the volume unreadable. The backup path is kept in every message."
                .into(),
        );
        Screen::Form(form)
    }

    pub(in crate::app) fn header_convert_form(&self, device: &Device) -> Screen {
        let target = device.key.clone();
        let open = device.open == crate::model::OpenState::Opened;
        let mut form = Form::new(
            format!("Convert header of {target} to LUKS2"),
            FormPurpose::ConvertToLuks2 { device: target },
            Vec::new(),
        );
        self.sync_key_form(&mut form);
        let close_first = if open { "Close the volume first. " } else { "" };
        form.note = Some(format!(
            "{close_first}Update initramfs and test boot before rebooting. \
             This is irreversible: LUKS2 does not downgrade cleanly, and the pre-convert \
             header backup is the only rollback."
        ));
        Screen::Form(form)
    }

    pub(in crate::app) fn wipe_form(&self, device: String) -> Screen {
        Screen::Form(
            Form::new(
                format!("Wipe all keys of {device}"),
                FormPurpose::Wipe {
                    device: device.clone(),
                },
                vec![FormField::text(
                    "type the device name or path to confirm",
                    "",
                )],
            )
            .with_note(
                "This erases every key slot: all passphrases and key files stop working. \
                 The encrypted data stays on disk but becomes unreadable unless you have a \
                 header backup. Back up the header first (b on the keys screen).",
            ),
        )
    }

    pub(in crate::app) fn crypttab_form(&self, name: Option<String>) -> Result<Screen> {
        let doc = match CrypttabDocument::read(&self.ctx.crypttab_path) {
            Ok(doc) => doc,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => CrypttabDocument::default(),
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "reading {}: {err}",
                    self.ctx.crypttab_path.display()
                ))
            }
        };
        if let Some(name) = name.as_deref() {
            if doc.find(name).is_none() {
                return Err(anyhow::anyhow!(
                    "crypttab entry '{name}' not found in {}",
                    self.ctx.crypttab_path.display()
                ));
            }
        }
        Ok(self.crypttab_form_from_doc(&doc, name))
    }

    pub(in crate::app) fn crypttab_form_from_doc(
        &self,
        doc: &CrypttabDocument,
        name: Option<String>,
    ) -> Screen {
        let existing = name.as_deref().and_then(|name| doc.find(name).cloned());
        Screen::Form(Form::new(
            match &existing {
                Some(entry) => format!("Edit {}", entry.name),
                None => "Create crypttab entry".into(),
            },
            FormPurpose::CrypttabEntry {
                original: existing.as_ref().map(|entry| entry.name.clone()),
            },
            vec![
                FormField::text(
                    "name",
                    existing
                        .as_ref()
                        .map(|e| e.name.clone())
                        .unwrap_or_default(),
                ),
                FormField::text(
                    "device",
                    existing
                        .as_ref()
                        .map(|e| e.device.clone())
                        .unwrap_or_default(),
                ),
                crypttab_create_keyfile_field(),
                FormField::text(
                    "key file",
                    existing
                        .as_ref()
                        .map(|e| e.keyfile.clone())
                        .unwrap_or_else(|| "-".into()),
                )
                .with_browse(Browse::OpenFile)
                .with_browse_start(self.settings.keyfile_dir.clone()),
                FormField::text(
                    "options",
                    existing
                        .as_ref()
                        .map(|e| e.options.join(","))
                        .unwrap_or_default(),
                ),
            ],
        ))
    }

    /// Edit the crypttab entry of the selected volume, or create one prefilled
    /// from the volume when it is not in crypttab yet.
    pub(in crate::app) fn crypttab_form_for_device(&self, device: &Device) -> Result<Screen> {
        if let Some(entry) = &device.crypttab {
            return self.crypttab_form(Some(entry.name.clone()));
        }
        let default_options = match device.volume_format() {
            crate::model::VolumeFormat::Bitlk => "bitlk",
            crate::model::VolumeFormat::Tcrypt => "tcrypt",
            crate::model::VolumeFormat::Plain => "plain",
            _ => "luks",
        };
        let label = device.luks_label().filter(|label| !label.is_empty());
        let base_name = label
            .and_then(crypttab_name_from_label)
            .or_else(|| crypttab_name_from_label(device.display_name()))
            .or_else(|| {
                device
                    .device_path
                    .as_deref()
                    .unwrap_or(&device.key)
                    .rsplit('/')
                    .next()
                    .and_then(crypttab_name_from_label)
            })
            .unwrap_or_default();
        let mut used: Vec<String> = self
            .ctx
            .entries()?
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        used.extend(crate::backend::dmsetup::open_mappings(self.ctx.runner));
        let name = if base_name.is_empty() {
            String::new()
        } else {
            unique_crypttab_name(&base_name, |candidate| {
                used.iter().any(|used| used == candidate)
            })
        };
        let title = match label {
            Some(label) => format!("Create crypttab entry for {label}"),
            None => {
                let identity = device.display_name();
                let identity = if identity == "-" {
                    device.device_path.as_deref().unwrap_or(&device.key)
                } else {
                    identity
                };
                format!("Create crypttab entry for {identity}")
            }
        };
        Ok(Screen::Form(Form::new(
            title,
            FormPurpose::CrypttabEntry { original: None },
            vec![
                FormField::text("name", name),
                FormField::text(
                    "device",
                    device
                        .device_path
                        .clone()
                        .unwrap_or_else(|| device.key.clone()),
                ),
                crypttab_create_keyfile_field(),
                FormField::text("key file", "-")
                    .with_browse(Browse::OpenFile)
                    .with_browse_start(self.settings.keyfile_dir.clone()),
                FormField::text("options", default_options),
            ],
        )))
    }

    pub(in crate::app) fn add_file_crypttab_form(
        &self,
        path: &std::path::Path,
        header: &crate::model::HeaderProbe,
    ) -> Screen {
        let stem = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let base = crypttab_name_from_label(&stem).unwrap_or_else(|| "volume".to_string());
        let mut used: Vec<String> = self
            .ctx
            .entries()
            .map(|entries| entries.into_iter().map(|entry| entry.name).collect())
            .unwrap_or_default();
        used.extend(crate::backend::dmsetup::open_mappings(self.ctx.runner));
        let name =
            unique_crypttab_name(&base, |candidate| used.iter().any(|used| used == candidate));
        let options = match header.format() {
            crate::model::VolumeFormat::Bitlk => "bitlk,noauto",
            crate::model::VolumeFormat::Tcrypt => "tcrypt,noauto",
            crate::model::VolumeFormat::Plain => "plain,noauto",
            _ => "luks,noauto",
        };
        Screen::Form(Form::new(
            format!("Add {} to crypttab", path.display()),
            FormPurpose::AddFileCrypttab,
            vec![
                FormField::text("name", name),
                FormField::text("device", path.display().to_string()),
                FormField::text("key file", "-")
                    .with_browse(Browse::OpenFile)
                    .with_browse_start(self.settings.keyfile_dir.clone()),
                FormField::text("options", options),
            ],
        ))
    }

    pub(in crate::app) fn edit_crypttab_for(&self, device: &Device) -> Result<Option<Screen>> {
        Ok(Some(self.crypttab_form_for_device(device)?))
    }

    pub(in crate::app) fn crypttab_screen(&self) -> Result<Option<Screen>> {
        let doc = if self.ctx.crypttab_path.exists() {
            CrypttabDocument::read(&self.ctx.crypttab_path)?
        } else {
            CrypttabDocument::default()
        };
        Ok(Some(Screen::Crypttab {
            doc,
            selected: 0,
            dirty: false,
        }))
    }

    pub(in crate::app) fn format_screen(&mut self) -> Result<Option<Screen>> {
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let blocks = self.run_animated("Scanning devices...", move || {
            crate::cli::format_targets(runner, fs)
        });
        let mut targets: Vec<crate::app::format::TargetRow> = blocks
            .into_iter()
            .map(crate::app::format::TargetRow::from_block)
            .collect();
        targets.push(crate::app::format::TargetRow::file_picker());

        let mut selected = 0usize;
        let mut note = None;
        if let Some(device) = self.selected_device() {
            let opened = device.open == crate::model::OpenState::Opened;
            if opened {
                note =
                    Some("Opened mapper selected; choose a block device or file to format.".into());
            }
            let candidate = device
                .device_path
                .clone()
                .or_else(|| device.container.clone())
                .or_else(|| {
                    let key = &device.key;
                    key.starts_with('/').then(|| key.clone())
                });
            if let Some(candidate) = candidate {
                let block_pos = targets.iter().position(|row| {
                    matches!(
                        &row.target,
                        crate::app::format::FormatTarget::Block { path, .. } if path == &candidate
                    )
                });
                if !opened {
                    if let Some(pos) = block_pos {
                        selected = pos;
                    }
                }
                if !opened && block_pos.is_none() {
                    // File containers are targeted by their file path:
                    // preselect it as a file row (guards still apply).
                    let is_file = fs.is_regular_file(&candidate)
                        || std::fs::metadata(&candidate)
                            .map(|meta| meta.is_file())
                            .unwrap_or(false);
                    if is_file {
                        let size_bytes = fs
                            .file_size(&candidate)
                            .or_else(|| std::fs::metadata(&candidate).ok().map(|meta| meta.len()));
                        let insert_at = targets.len().saturating_sub(1);
                        targets.insert(
                            insert_at,
                            crate::app::format::TargetRow {
                                target: crate::app::format::FormatTarget::File {
                                    path: candidate.clone().into(),
                                    exists: true,
                                    size_bytes,
                                },
                                size: size_bytes.map(crate::actions::format_container_size),
                                identity: None,
                                warnings: Vec::new(),
                                probed: false,
                                pkname: None,
                            },
                        );
                        selected = insert_at;
                    }
                }
            }
        }

        let version = LuksVersion::Luks2;
        let default_device = targets
            .get(selected)
            .and_then(|row| match &row.target {
                crate::app::format::FormatTarget::Block { path, .. } => Some(path.clone()),
                crate::app::format::FormatTarget::File { path, .. }
                    if !path.as_os_str().is_empty() =>
                {
                    Some(path.display().to_string())
                }
                _ => None,
            })
            .unwrap_or_default();
        let options = FormatOptions::defaults(default_device, version);
        let target = targets.get(selected).and_then(|row| {
            if row.is_file_picker() {
                None
            } else {
                Some(row.target.clone())
            }
        });
        let state = FormatState {
            targets,
            selected,
            version,
            options,
            recommendation: None,
            benchmark: None,
            error: note,
            target,
        };
        Ok(Some(Screen::Format(state)))
    }

    pub(in crate::app) fn handle_form_key(
        &mut self,
        form: &mut Form,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        if form.picker.is_some() {
            return Ok(self.handle_picker_key(form, key));
        }
        let focused_is_choice = form
            .fields
            .get(form.focus)
            .is_some_and(|field| field.is_choice());
        match key.code {
            KeyCode::Esc => return Ok(Some(Screen::Back)),
            KeyCode::F(2) => self.open_picker(form),
            KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.open_picker(form)
            }
            KeyCode::Tab | KeyCode::Down => {
                form.focus = (form.focus + 1) % form.fields.len().max(1);
                form.cursor = field_len(form);
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.focus = form
                    .focus
                    .checked_sub(1)
                    .unwrap_or_else(|| form.fields.len().saturating_sub(1));
                form.cursor = field_len(form);
            }
            KeyCode::Left if focused_is_choice => {
                let caps = self.key_source_caps_for_form(form);
                cycle_form_choice(
                    form,
                    false,
                    &self.settings.keyfile_dir,
                    &self.ctx.backup_dir,
                    &caps,
                );
                if matches!(form.purpose, FormPurpose::FormatOptions { .. }) {
                    self.sync_format_choices(form);
                }
            }
            KeyCode::Right if focused_is_choice => {
                let caps = self.key_source_caps_for_form(form);
                cycle_form_choice(
                    form,
                    true,
                    &self.settings.keyfile_dir,
                    &self.ctx.backup_dir,
                    &caps,
                );
                if matches!(form.purpose, FormPurpose::FormatOptions { .. }) {
                    self.sync_format_choices(form);
                }
            }
            KeyCode::Char(' ') if focused_is_choice => {
                let caps = self.key_source_caps_for_form(form);
                cycle_form_choice(
                    form,
                    true,
                    &self.settings.keyfile_dir,
                    &self.ctx.backup_dir,
                    &caps,
                );
                if matches!(form.purpose, FormPurpose::FormatOptions { .. }) {
                    self.sync_format_choices(form);
                }
            }
            KeyCode::Backspace if !focused_is_choice => edit_field(form, |chars, cursor| {
                if *cursor > 0 {
                    chars.remove(*cursor - 1);
                    *cursor -= 1;
                }
            }),
            KeyCode::Delete if !focused_is_choice => edit_field(form, |chars, cursor| {
                if *cursor < chars.len() {
                    chars.remove(*cursor);
                }
            }),
            KeyCode::Left => form.cursor = form.cursor.saturating_sub(1),
            KeyCode::Right => form.cursor = (form.cursor + 1).min(field_len(form)),
            KeyCode::Home => form.cursor = 0,
            KeyCode::End => form.cursor = field_len(form),
            KeyCode::Char(c) if !focused_is_choice => edit_field(form, |chars, cursor| {
                chars.insert(*cursor, c);
                *cursor += 1;
            }),
            KeyCode::Enter => {
                let form = form.clone();
                return self.submit_form(form);
            }
            _ => {}
        }
        if focused_is_choice
            && matches!(
                key.code,
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
            )
        {
            self.fill_new_keyfile_default(form);
        }
        Ok(None)
    }

    pub(in crate::app) fn open_picker(&self, form: &mut Form) {
        let Some(field) = form.fields.get(form.focus) else {
            return;
        };
        if field.browse == Browse::None {
            return;
        }
        form.picker = Some(Picker::open(
            &field.value,
            field.browse,
            field.browse_start.clone(),
            self.ctx.fs,
        ));
    }

    pub(in crate::app) fn handle_picker_key(
        &self,
        form: &mut Form,
        key: KeyEvent,
    ) -> Option<Screen> {
        let outcome = form
            .picker
            .as_mut()
            .map(|picker| picker.handle_key(key, self.ctx.fs))
            .unwrap_or(PickerOutcome::None);
        match outcome {
            PickerOutcome::Cancel => form.picker = None,
            PickerOutcome::Selected(path) => {
                if let Some(field) = form.fields.get_mut(form.focus) {
                    field.value = path.to_string_lossy().into_owned();
                    form.cursor = field.value.chars().count();
                    form.warning_confirmed = false;
                }
                form.picker = None;
            }
            PickerOutcome::None => {}
        }
        None
    }
}
