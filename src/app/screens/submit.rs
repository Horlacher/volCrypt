use super::*;

impl<'a> App<'a> {
    pub(in crate::app) fn submit_form(&mut self, form: Form) -> Result<Option<Screen>> {
        match form.purpose.clone() {
            FormPurpose::Unlock { target } => self.submit_unlock(form, target),
            FormPurpose::AddKey { device } => self.submit_add_key(form, device),
            FormPurpose::RemoveKey { device, slot } => self.submit_remove_key(form, device, slot),
            FormPurpose::TestKey { device, slot } => self.submit_test_key(form, device, slot),
            FormPurpose::ChangeKey { device } => self.submit_change_key(form, device),
            FormPurpose::HeaderBackup { device } => self.submit_header_backup(form, device),
            FormPurpose::HeaderRestore { device } => self.submit_header_restore(form, device),
            FormPurpose::Wipe { device } => self.submit_wipe(form, device),
            FormPurpose::EditLabel { device } => self.submit_edit_label(form, device),
            FormPurpose::CrypttabEntry { original } => self.submit_crypttab_entry(form, original),
            FormPurpose::SettingsCrypttab => self.submit_settings_crypttab(form),
            FormPurpose::FormatPickFile { state } => self.submit_format_pick_file(form, state),
            FormPurpose::FormatOptions { state } => self.submit_format_options(form, state),
            FormPurpose::FormatAdvanced { state, passphrase } => self.submit_format_advanced(form, state, passphrase),
            FormPurpose::FormatPost { options, target } => self.submit_format_post(form, options, target),
        }
    }

    pub(in crate::app) fn submit_unlock(
        &mut self,
        form: Form,
        target: String,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source");
        let input = match key_input(&form, source, "") {
            Ok(input) => input,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let in_crypttab = crate::crypttab::find_by_name(&self.ctx.entries()?, &target).is_some();
        let plan = match &input {
            KeyInput::File(key_file) => {
                if in_crypttab {
                    actions::plan_open(&self.ctx, &target, Some(key_file))?
                } else {
                    actions::plan_manual_open(&self.ctx, &target, Some(key_file), None)?
                }
            }
            KeyInput::Passphrase(passphrase) => {
                let passphrase_bytes = passphrase.as_bytes();
                if in_crypttab {
                    actions::plan_open_with_secret(
                        &self.ctx,
                        &target,
                        None,
                        Some(passphrase_bytes),
                    )?
                } else {
                    actions::plan_manual_open(&self.ctx, &target, None, Some(passphrase_bytes))?
                }
            }
        };
        drop(input);
        Ok(Some(self.confirm_run_plan(
            "unlock".into(),
            plan,
            None,
            Vec::new(),
            "",
        )?))
    }

    pub(in crate::app) fn submit_add_key(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let existing_source = form.value_by_label("existing source");
        let new_source = form.value_by_label("new source");
        let slot_raw = form.value_by_label("slot (empty = next)").trim();
        let slot = if slot_raw.is_empty() {
            None
        } else {
            match slot_raw.parse::<u32>() {
                Ok(slot) => Some(slot),
                Err(_) => {
                    return Ok(Some(form_error(
                        form,
                        "slot must be a number (or empty for the next free slot)",
                    )))
                }
            }
        };
        let pbkdf = if form.value_by_label(ADVANCED_OPTIONS_LABEL) == ADVANCED_OPTIONS_YES {
            match form.value_by_label(ADVANCED_PBKDF_LABEL) {
                PBKDF_ARGON2ID => match argon2_options(&form) {
                    Ok((iter_time_ms, memory_kib, threads)) => actions::KeySlotPbkdf::Argon2id {
                        iter_time_ms,
                        memory_kib,
                        threads,
                    },
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                },
                PBKDF_ARGON2I => match argon2_options(&form) {
                    Ok((iter_time_ms, memory_kib, threads)) => actions::KeySlotPbkdf::Argon2i {
                        iter_time_ms,
                        memory_kib,
                        threads,
                    },
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                },
                PBKDF_PBKDF2 => match optional_number(&form, ADVANCED_ITERATIONS_LABEL) {
                    Ok(iterations) => actions::KeySlotPbkdf::Pbkdf2 { iterations },
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                },
                PBKDF_DEFAULT => match optional_number(&form, ADVANCED_TIME_LABEL) {
                    Ok(iter_time_ms) => actions::KeySlotPbkdf::Default { iter_time_ms },
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                },
                _ => actions::KeySlotPbkdf::Default { iter_time_ms: None },
            }
        } else {
            actions::KeySlotPbkdf::Default { iter_time_ms: None }
        };
        let argon2 = matches!(
            pbkdf,
            actions::KeySlotPbkdf::Argon2id { .. } | actions::KeySlotPbkdf::Argon2i { .. }
        );
        if argon2
            && self
                .find_device_row(&device)
                .and_then(|row| row.header.header())
                .is_some_and(|header| header.version == 1)
        {
            return Ok(Some(form_error(form, "argon2 is only supported on LUKS2")));
        }

        let (existing, existing_secret) = match key_input(&form, existing_source, "existing ")
            .and_then(KeyInput::into_key_file)
        {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let new_key = match new_key_input(&form, new_source) {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };

        // Keyslots live on the LUKS container device, not on the opened mapper.
        let device = self.resolve_header_device(&device);
        let options = actions::KeySlotOptions { slot, pbkdf };
        let screen = match &new_key {
            KeyInput::File(new_key_path) => {
                let steps = actions::add_key_steps(&device, &existing, new_key_path, &options);
                self.run_steps_screen("create key", &format!("added key to '{device}'"), &steps)
            }
            KeyInput::Passphrase(new_pass) => {
                let steps = actions::add_key_steps_with_new_secret(
                    &device,
                    &existing,
                    new_pass.as_bytes(),
                    &options,
                );
                self.run_steps_screen("create key", &format!("added key to '{device}'"), &steps)
            }
        };
        drop(new_key);
        drop(existing_secret);
        Ok(Some(screen))
    }

    pub(in crate::app) fn submit_remove_key(
        &mut self,
        form: Form,
        device: String,
        slot: u32,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source");
        let (key, secret) = match key_input(&form, source, "").and_then(KeyInput::into_key_file) {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let secrets: Vec<_> = secret.into_iter().collect();
        let device = self.resolve_header_device(&device);
        match actions::enabled_slot_count(self.ctx.runner, &device) {
            Some(1) => {
                return Ok(Some(form_error(
                    form,
                    "refusing to remove the last usable key slot",
                )));
            }
            None => {
                return Ok(Some(form_error(
                    form,
                    "cannot verify the remaining key slots; refusing to remove a key slot",
                )));
            }
            _ => {}
        }
        let plan = actions::remove_key_plan(&device, &key, slot);
        Ok(Some(Screen::Confirm {
            title: format!("Remove key slot {slot}"),
            text: format!("{}\nType 'remove' to confirm.", plan.shell_line()),
            typed: String::new(),
            action: ConfirmAction::RunPlan {
                title: "remove key".into(),
                plan,
                token: Some("remove".into()),
                secrets,
            },
        }))
    }

    pub(in crate::app) fn submit_test_key(
        &mut self,
        form: Form,
        device: String,
        slot: Option<u32>,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source");
        let (key, secret) = match key_input(&form, source, "").and_then(KeyInput::into_key_file) {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let secrets: Vec<_> = secret.into_iter().collect();
        // Keyslots live on the LUKS container device, not on the opened mapper.
        let device = self.resolve_header_device(&device);
        let mut args = vec![
            "open".to_string(),
            "--test-passphrase".to_string(),
            "--verbose".to_string(),
            "--key-file".to_string(),
            key.to_string_lossy().into_owned(),
        ];
        if let Some(slot) = slot {
            args.push("--key-slot".to_string());
            args.push(slot.to_string());
        }
        if device.starts_with('-') {
            args.push("--".into());
        }
        args.push(device.clone());
        let plan = crate::actions::CommandPlan::new("cryptsetup", args)
            .with_note("test whether the key unlocks the device");
        // Read-only: the submitted form is confirmation enough.
        Ok(Some(self.confirm_run_plan(
            "test key".into(),
            plan,
            None,
            secrets,
            "",
        )?))
    }

    pub(in crate::app) fn submit_change_key(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let current_source = form.value_by_label("current source");
        let new_source = form.value_by_label("new source");
        let slot = form
            .value_by_label("slot (empty = auto)")
            .trim()
            .parse()
            .ok();

        let (current_key, secret) =
            match key_input(&form, current_source, "current ").and_then(KeyInput::into_key_file) {
                Ok(key) => key,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            };
        let secrets: Vec<_> = secret.into_iter().collect();
        let new_key = match new_key_input(&form, new_source) {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        // Keyslots live on the LUKS container device, not on the opened mapper.
        let device = self.resolve_header_device(&device);
        let plan = match &new_key {
            KeyInput::File(new_key_path) => {
                actions::change_key_plan(&device, &current_key, new_key_path, slot)
            }
            KeyInput::Passphrase(new_pass) => actions::change_key_plan_with_new_secret(
                &device,
                &current_key,
                new_pass.as_bytes(),
                slot,
            ),
        };
        drop(new_key);
        Ok(Some(Screen::Confirm {
            title: "Edit keyslot".into(),
            text: plan.shell_line(),
            typed: String::new(),
            action: ConfirmAction::RunPlan {
                title: "edit keyslot".into(),
                plan,
                token: None,
                secrets,
            },
        }))
    }

    fn resolve_header_device(&self, key: &str) -> String {
        let row = self.devices.iter().find(|row| row.key == key);
        if let Some(row) = row {
            if let Some(device_path) = row
                .device_path
                .as_deref()
                .filter(|device_path| device_path.starts_with('/'))
            {
                return self
                    .ctx
                    .fs
                    .resolve_link(device_path)
                    .unwrap_or_else(|| device_path.to_string());
            }
            if let Some(container) = row
                .container
                .as_deref()
                .filter(|container| !container.is_empty() && *container != "-" && *container != ".")
            {
                if container.starts_with('/') {
                    return self
                        .ctx
                        .fs
                        .resolve_link(container)
                        .unwrap_or_else(|| container.to_string());
                }
                return crate::crypttab::resolve_device_spec(
                    self.ctx.runner,
                    self.ctx.fs,
                    container,
                );
            }
            if let Some(source) = row
                .crypttab
                .as_ref()
                .map(|entry| entry.device.trim())
                .filter(|source| !source.is_empty() && *source != "-")
            {
                if source.starts_with('/') {
                    return self
                        .ctx
                        .fs
                        .resolve_link(source)
                        .unwrap_or_else(|| source.to_string());
                }
                return crate::crypttab::resolve_device_spec(self.ctx.runner, self.ctx.fs, source);
            }
        }
        actions::resolve_target_device(&self.ctx, key).unwrap_or_else(|_| key.to_string())
    }

    pub(in crate::app) fn submit_header_backup(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let output = PathBuf::from(form.value(0));
        actions::prepare_header_dir(&output)?;
        let target_device = self.resolve_header_device(&device);
        let plan = actions::header_backup_plan(&target_device, &output);
        let runner = self.ctx.runner;
        let output_path = output.clone();
        let result = self.run_animated("Backing up header...", move || {
            actions::run_header_backup(runner, &target_device, &output_path)
        })?;
        self.after_command(
            "backup header",
            &format!("backed up header to '{}'", output.display()),
            &plan.shell_line(),
            &result,
        )
    }

    pub(in crate::app) fn submit_header_restore(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let input = PathBuf::from(form.value(0));
        let typed = form.value(1).trim();
        let accepted = self.accepted_device_names(&device);
        if !accepted.iter().any(|accepted| accepted == typed) {
            return Ok(Some(form_error(
                form,
                "device path read-back did not match",
            )));
        }
        let target_device = self.resolve_header_device(&device);
        let preflight =
            match actions::preflight_header_restore(self.ctx.runner, &target_device, &input) {
                Ok(preflight) => preflight,
                Err(err) => return Ok(Some(form_error(form, err.to_string()))),
            };
        let mut text = format!("Restore {} into {target_device}?", input.display());
        if let Some(uuid) = &preflight.backup_uuid {
            text.push_str(&format!("\nBackup UUID: {uuid}"));
        }
        if let Some(uuid) = &preflight.target_uuid {
            text.push_str(&format!("\nTarget UUID: {uuid}"));
        }
        if let Some(warning) = &preflight.warning {
            text.push_str(&format!("\nWarning: {warning}"));
        }
        text.push_str("\nType 'RESTORE' to confirm.");
        Ok(Some(Screen::Confirm {
            title: "Restore header".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::RestoreHeader {
                device: target_device,
                input,
            },
        }))
    }

    pub(in crate::app) fn submit_wipe(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let typed = form.value(0).trim();
        let accepted = self.accepted_device_names(&device);
        if !accepted.iter().any(|accepted| accepted == typed) {
            return Ok(Some(form_error(form, "confirmation text did not match")));
        }
        // Keyslots live on the LUKS container device, not on the opened mapper.
        let device = self.resolve_header_device(&device);
        Ok(Some(Screen::Confirm {
            title: "Wipe keys".into(),
            text: format!(
                "This erases ALL key slots on {device}.\n\
                         The data stays but becomes unreadable without a header backup.\n\
                         Type 'WIPE' to confirm."
            ),
            typed: String::new(),
            action: ConfirmAction::Wipe { device },
        }))
    }

    pub(in crate::app) fn submit_edit_label(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let label = form.value_by_label("label").to_string();
        if let Err(err) = actions::validate_label_value("label", &label) {
            return Ok(Some(form_error(form, err)));
        }
        let Some(row) = self.devices.iter().find(|row| row.key == device) else {
            return Ok(Some(form_error(form, "volume is no longer listed")));
        };
        let Some(container) = row.container.clone() else {
            return Ok(Some(form_error(
                form,
                "no header device is known for this volume",
            )));
        };
        let current_label = row.luks_label().unwrap_or("").to_string();
        let change =
            actions::LabelChange::new((label != current_label).then_some(label.as_str()), None);
        if change.is_empty() {
            return Ok(Some(form_error(form, "label is unchanged")));
        }
        let plan = match actions::label_plan(&container, &change) {
            Ok(plan) => plan,
            Err(err) => {
                return Ok(Some(form_error(form, err.to_string())));
            }
        };
        let mut text = format!("{}\n", plan.shell_line());
        if change.label.is_some() {
            text.push_str(&format!(
                "label: {} -> {}\n",
                metadata_display(&current_label),
                metadata_display(&label)
            ));
        }
        let references = actions::label_references(&self.ctx, &current_label);
        if !current_label.is_empty() && !references.is_empty() {
            text.push_str("warning: changing this label can break:\n");
            for reference in references {
                text.push_str(&format!("  {reference}\n"));
            }
        }
        if change.label.is_some() {
            text.push_str("warning: /dev/disk/by-label consumers may stop resolving.\n");
        }
        Ok(Some(Screen::Confirm {
            title: "Edit label".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::EditLabel {
                plan,
                form: Box::new(form),
            },
        }))
    }

    pub(in crate::app) fn current_crypttab_doc(&self) -> Option<CrypttabDocument> {
        self.back_stack
            .iter()
            .rev()
            .find_map(|screen| match screen {
                Screen::Crypttab { doc, .. } => Some(doc.clone()),
                _ => None,
            })
    }

    pub(in crate::app) fn submit_crypttab_entry(
        &mut self,
        form: Form,
        original: Option<String>,
    ) -> Result<Option<Screen>> {
        let name = form.value_by_label("name").trim().to_string();
        let device = form.value_by_label("device").trim().to_string();
        let keyfile_raw = form.value_by_label("key file").trim().to_string();
        let options_raw = form.value_by_label("options").trim().to_string();
        let create_keyfile = form.value_by_label(CREATE_KEYFILE_LABEL).trim() == CREATE_KEYFILE_YES;

        if let Err(msg) = validate_crypttab_field("name", &name, false) {
            return Ok(Some(form_error(form, msg)));
        }
        if let Err(msg) = validate_crypttab_field("device", &device, false) {
            return Ok(Some(form_error(form, msg)));
        }
        if let Err(msg) = validate_crypttab_field("key file", &keyfile_raw, false) {
            return Ok(Some(form_error(form, msg)));
        }
        let options = match parse_options_strict(&options_raw) {
            Ok(options) => options,
            Err(msg) => {
                return Ok(Some(form_error(form, msg)));
            }
        };

        if create_keyfile {
            if name.is_empty() {
                return Ok(Some(form_error(form, "name is required")));
            }
            if device.is_empty() {
                return Ok(Some(form_error(form, "device is required")));
            }

            let keyfile = if keyfile_disabled(&keyfile_raw) {
                available_generated_keyfile_path(&name)
            } else {
                PathBuf::from(keyfile_raw)
            };
            let existing_source = form.value_by_label("existing source");
            let (existing_key, secret) = match key_input(&form, existing_source, "existing ")
                .and_then(KeyInput::into_key_file)
            {
                Ok(key) => key,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            };
            let secrets: Vec<_> = secret.into_iter().collect();

            // The keyslot lives on the container device; a bare mapping name
            // must be resolved to its backing device first.
            let keyslot_device =
                actions::resolve_target_device(&self.ctx, &device).unwrap_or_else(|_| {
                    crate::crypttab::resolve_device_spec(self.ctx.runner, self.ctx.fs, &device)
                });
            let source_description = if is_key_file_source(existing_source) {
                "existing key file"
            } else {
                "existing passphrase"
            };
            let confirmation_text = format!(
                "Generate random keyfile: {}\n\
                         Add new LUKS key slot on: {}\n\
                         Link crypttab key file for '{name}': {}\n\
                         Authorize with: {source_description}",
                keyfile.display(),
                keyslot_device,
                keyfile.display(),
            );

            return Ok(Some(Screen::Confirm {
                title: "Create keyfile + key slot".into(),
                text: confirmation_text,
                typed: String::new(),
                action: ConfirmAction::CreateCrypttabKeyfile {
                    name,
                    device,
                    keyslot_device,
                    keyfile,
                    options,
                    original,
                    existing_key,
                    secrets,
                },
            }));
        }

        let mut doc = match self.crypttab_doc_for_edit() {
            Ok(doc) => doc,
            Err(err) => {
                return Ok(Some(form_error(
                    form,
                    format!("cannot read {}: {err}", self.ctx.crypttab_path.display()),
                )));
            }
        };
        if let Some(original) = &original {
            doc.remove(original);
        }
        let entry_name = name.clone();
        doc.upsert(crate::model::CrypttabEntry {
            name,
            device,
            keyfile: keyfile_raw,
            options,
        });
        let selected = doc
            .entries()
            .iter()
            .position(|entry| entry.name == entry_name)
            .unwrap_or(0);
        Ok(Some(Screen::Crypttab {
            doc,
            selected,
            dirty: true,
        }))
    }

    pub(in crate::app) fn submit_settings_crypttab(
        &mut self,
        form: Form,
    ) -> Result<Option<Screen>> {
        let path = form.value(0).trim();
        if path.is_empty() {
            return Ok(Some(form_error(form, "crypttab path must not be empty")));
        }
        self.ctx.crypttab_path = PathBuf::from(path);
        // A parked editor document belongs to the previous path.
        self.crypttab_tab = None;
        self.refresh();
        Ok(Some(Screen::Back))
    }

    pub(in crate::app) fn submit_format_pick_file(
        &mut self,
        form: Form,
        mut state: Box<FormatState>,
    ) -> Result<Option<Screen>> {
        let path = form.value_by_label("file path").trim().to_string();
        if path.is_empty() {
            return Ok(Some(form_error(form, "file path is required")));
        }
        let p = PathBuf::from(&path);
        let exists = p.exists();
        let size_bytes = std::fs::metadata(&p).ok().map(|m| m.len());
        let size = size_bytes.map(human_bytes);
        if !exists {
            return Ok(Some(form_error(
                form,
                format!("{path} does not exist; creating new container files is not available yet"),
            )));
        }
        // Replace or add file target row (keep picker row at end).
        let row = crate::app::format::TargetRow {
            target: crate::app::format::FormatTarget::File {
                path: p.clone(),
                exists,
                size_bytes,
            },
            size,
            identity: None,
            warnings: Vec::new(),
            probed: false,
            pkname: None,
        };
        if let Some(pos) = state.targets.iter().position(|r| matches!(&r.target, crate::app::format::FormatTarget::File { path: fp, .. } if !fp.as_os_str().is_empty() && fp == &p)) {
            state.targets[pos] = row;
            state.selected = pos;
        } else {
            let insert_at = state.targets.len().saturating_sub(1);
            state.targets.insert(insert_at, row);
            state.selected = insert_at;
        }
        state.error = None;
        self.sync_format_target(&mut state);
        self.probe_format_target(&mut state);
        Ok(Some(Screen::Format(*state)))
    }

    pub(in crate::app) fn submit_format_options(
        &mut self,
        form: Form,
        mut state: Box<FormatState>,
    ) -> Result<Option<Screen>> {
        // Apply options from form
        let version = match form.value_by_label("version") {
            "LUKS1" => LuksVersion::Luks1,
            _ => LuksVersion::Luks2,
        };
        state.version = version;
        state.options.version = version;
        state.options = FormatOptions::defaults(state.options.device.clone(), version);
        // keep device
        self.sync_format_target(&mut state);
        state.options.version = version;

        let key_source = form.value_by_label("key source").to_string();
        let mut passphrase: Option<String> = None;
        match key_source.as_str() {
            FORMAT_KEY_SOURCE_CREATE => {
                let path = form.value_by_label("new keyfile").trim();
                if path.is_empty() { return Ok(Some(form_error(form, "new keyfile path is required"))); }
                state.options.key_file = Some(PathBuf::from(path));
                state.options.create_key_file = true;
            }
            FORMAT_KEY_SOURCE_PASSPHRASE => {
                let p1 = form.value_by_label("passphrase").to_string();
                let p2 = form.value_by_label("repeat passphrase").to_string();
                if p1.is_empty() { return Ok(Some(form_error(form, "passphrase is required"))); }
                if p1 != p2 { return Ok(Some(form_error(form, "passphrases do not match"))); }
                passphrase = Some(p1);
                state.options.key_file = None;
                state.options.create_key_file = false;
            }
            _ => {
                let path = form.value_by_label("key file").trim();
                if path.is_empty() { return Ok(Some(form_error(form, "key file path is required"))); }
                state.options.key_file = Some(PathBuf::from(path));
                state.options.create_key_file = false;
            }
        }

        if version == LuksVersion::Luks2 {
            let label = form.value_by_label("label").to_string();
            if let Err(err) = actions::validate_label_value("label", &label) {
                return Ok(Some(form_error(form, err)));
            }
            state.options.label = (!label.is_empty()).then_some(label);
        } else {
            state.options.label = None;
        }

        let pbkdf_mode = form.value_by_label("pbkdf").to_string();
        if pbkdf_mode == FORMAT_PBKDF_RECOMMENDED {
            // run benchmark now if needed
            if state.recommendation.is_none() || state.benchmark.is_none() {
                let runner = self.ctx.runner;
                let out = self.run_animated("Benchmarking...", move || runner.run("cryptsetup", &["benchmark"]));
                if out.success {
                    let bench = benchmark::parse(&out.stdout);
                    let rec = match version {
                        LuksVersion::Luks2 => bench.argon2id.as_ref().map(|argon| {
                            benchmark::recommend_argon2id(argon, self.settings.target_unlock_secs, None, None)
                        }),
                        LuksVersion::Luks1 => bench.pbkdf2_sha512.or(bench.pbkdf2_sha256).map(|iters| {
                            benchmark::recommend_pbkdf2(iters, self.settings.target_unlock_secs)
                        }),
                    };
                    state.benchmark = Some(bench);
                    state.recommendation = rec;
                } else {
                    return Ok(Some(form_error(form, "cryptsetup benchmark failed")));
                }
            }
            self.sync_format_options_from_recommendation(&mut state);
        } else {
            // manual defaults already set by defaults()
        }

        let advanced = form.value_by_label("advanced options") == ADVANCED_OPTIONS_YES;
        if advanced {
            let mut adv = Form::new(
                "Advanced format options",
                FormPurpose::FormatAdvanced {
                    state: state.clone(),
                    passphrase: passphrase.clone().map(|p| p.into_bytes()),
                },
                Vec::new(),
            );
            sync_format_advanced_form(&mut adv, version == LuksVersion::Luks2);
            return Ok(Some(Screen::Form(adv)));
        }

        self.finish_format_to_confirm(*state, passphrase)
    }

    pub(in crate::app) fn submit_format_advanced(
        &mut self,
        form: Form,
        mut state: Box<FormatState>,
        passphrase: Option<Vec<u8>>,
    ) -> Result<Option<Screen>> {
        let version = state.version;
        if version == LuksVersion::Luks2 {
            let memory_kib: u64 = form.value_by_label("memory (KiB)").trim().parse().map_err(|_| anyhow::anyhow!("memory must be a number")).unwrap_or(1048576);
            let iter_time_ms: u64 = form.value_by_label("time cost (ms)").trim().parse().unwrap_or(2000);
            let threads: u32 = form.value_by_label("parallel threads").trim().parse().unwrap_or(4);
            state.options.pbkdf = FormatPbkdf::Argon2id { memory_kib, iter_time_ms, threads };
        } else {
            let iterations: u64 = form.value_by_label("PBKDF2 iterations").trim().parse().unwrap_or(100000);
            state.options.pbkdf = FormatPbkdf::Pbkdf2 { iterations };
        }
        let cipher = form.value_by_label("cipher").trim();
        if !cipher.is_empty() { state.options.cipher = cipher.to_string(); }
        let key_size: u32 = form.value_by_label("key size (bits)").trim().parse().unwrap_or(state.options.key_size);
        state.options.key_size = key_size;
        let subsystem = form.value_by_label("subsystem").trim().to_string();
        if version == LuksVersion::Luks2 {
            state.options.subsystem = (!subsystem.is_empty()).then_some(subsystem);
        }
        let passphrase = passphrase.map(|b| String::from_utf8_lossy(&b).into_owned());
        self.finish_format_to_confirm(*state, passphrase)
    }

    fn finish_format_to_confirm(
        &mut self,
        state: FormatState,
        passphrase: Option<String>,
    ) -> Result<Option<Screen>> {
        let Some(target) = state.target.clone() else {
            return Ok(Some(self.message("format", "no target selected")));
        };
        if state.options.device.is_empty() {
            return Ok(Some(self.message("format", "no target selected")));
        }
        let options = state.options.clone();
        let passphrase_bytes = passphrase.as_deref().map(|p| p.as_bytes().to_vec());

        // Build preview plan
        let plan = if let Some(bytes) = &passphrase_bytes {
            actions::format_plan_with_passphrase(&options, bytes)
        } else {
            actions::format_plan(&options)
        };

        // Guard reasons
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let mut guard_reasons: Vec<String> = Vec::new();
        match &target {
            crate::app::format::FormatTarget::Block { path, kind } => {
                guard_reasons.extend(actions::format_device_guard_reasons(runner, fs, path));
                if matches!(kind, crate::app::format::BlockKind::Disk) {
                    // aggregate children
                    let disk_name = path.rsplit('/').next().unwrap_or(path).to_string();
                    let children: Vec<String> = state.targets.iter().filter_map(|row| match &row.target {
                        crate::app::format::FormatTarget::Block { path: child_path, kind: crate::app::format::BlockKind::Partition } => {
                            let child_name = child_path.rsplit('/').next().unwrap_or(child_path);
                            let by_pkname = row.pkname.as_deref().is_some_and(|pk| pk == disk_name);
                            let by_name = child_name.starts_with(&disk_name) && child_name.len() > disk_name.len();
                            (by_pkname || by_name).then(|| child_path.clone())
                        }
                        _ => None,
                    }).collect();
                    for child in children {
                        for reason in actions::format_device_guard_reasons(runner, fs, &child) {
                            guard_reasons.push(format!("{child}: {reason}"));
                        }
                    }
                }
            }
            crate::app::format::FormatTarget::File { path, exists, .. } => {
                if !*exists {
                    guard_reasons.push("file does not exist (creation not available yet)".into());
                }
                // attached loop check
                let path_str = path.display().to_string();
                let out = runner.run("losetup", &["-j", &path_str]);
                if out.success {
                    for line in out.stdout.lines() {
                        if let Some(dev) = line.split(':').next().map(str::trim).filter(|s| !s.is_empty()) {
                            guard_reasons.push(format!("attached to loop device {dev}"));
                            for reason in actions::format_device_guard_reasons(runner, fs, dev) {
                                guard_reasons.push(format!("{dev}: {reason}"));
                            }
                        }
                    }
                }
            }
        }
        guard_reasons.sort();
        guard_reasons.dedup();
        if !guard_reasons.is_empty() {
            let mut msg = String::from("Refusing to format:\n");
            for r in &guard_reasons { msg.push_str(&format!("- {r}\n")); }
            return Ok(Some(self.message("format blocked", msg)));
        }

        let mut text = String::new();
        let size = state.targets.iter().find(|r| r.target == target).and_then(|r| r.size.clone());
        let identity = state.targets.iter().find(|r| r.target == target).and_then(|r| r.identity.clone());
        text.push_str(&format!("Target: {} ({})\n", target.display_path(), target.kind_label()));
        if let Some(size) = size { text.push_str(&format!("Size: {size}\n")); }
        if let Some(identity) = identity { text.push_str(&format!("Identity: {identity}\n")); }
        text.push_str("This DESTROYS every header and key slot on the target.\n");
        text.push_str(&format!("{}\n", plan.shell_line()));
        text.push_str("Type 'FORMAT' to confirm.");

        // Pass secret via SecretFile if passphrase was provided? format_plan_with_passphrase already embeds it in plan.stdin.
        // But we must not store secret in FormatState. The plan carries stdin bytes; that's in the ConfirmAction plan.
        // Also create_key_file will be handled at confirm time.
        Ok(Some(Screen::Confirm {
            title: "Format device".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::Format {
                options,
                passphrase: passphrase_bytes,
                target,
            },
        }))
    }

    pub(in crate::app) fn sync_format_options_from_recommendation(&self, state: &mut FormatState) {
        match (&state.recommendation, state.version) {
            (Some(benchmark::Recommendation::Argon2id { memory_kib, threads, estimated_secs, .. }), LuksVersion::Luks2) => {
                state.options.pbkdf = FormatPbkdf::Argon2id { memory_kib: *memory_kib, iter_time_ms: (*estimated_secs).max(1) * 1000, threads: *threads };
            }
            (Some(benchmark::Recommendation::Pbkdf2 { iterations, .. }), LuksVersion::Luks1) => {
                state.options.pbkdf = FormatPbkdf::Pbkdf2 { iterations: *iterations };
            }
            _ => {}
        }
    }

    pub(in crate::app) fn submit_format_post(
        &mut self,
        form: Form,
        _options: FormatOptions,
        target: crate::app::format::FormatTarget,
    ) -> Result<Option<Screen>> {
        let open_now = form.value_by_label("open now") == "yes";
        let add_crypttab = form.value_by_label("add to crypttab") == "yes";
        let name = form.value_by_label("name").trim().to_string();
        let key_file = form.value_by_label("key file").trim().to_string();
        let options_str = form.value_by_label("options").trim().to_string();

        if add_crypttab {
            let mut doc = self.crypttab_doc_for_edit()?;
            let keyfile_val = if key_file.is_empty() { "-".into() } else { key_file.clone() };
            let opts = if options_str.is_empty() { vec!["luks".into()] } else { parse_options_strict(&options_str).map_err(|e| anyhow::anyhow!(e))? };
            let device = match &target {
                crate::app::format::FormatTarget::Block { path, .. } => path.clone(),
                crate::app::format::FormatTarget::File { path, .. } => path.display().to_string(),
            };
            let entry_name = if name.is_empty() { "volume".into() } else { name.clone() };
            doc.upsert(crate::model::CrypttabEntry { name: entry_name.clone(), device, keyfile: keyfile_val, options: opts });
            // save? better just open editor dirty
            // But spec says "add to crypttab" - we can save directly? safer to show in editor as dirty.
            let selected = doc.entries().iter().position(|e| e.name == entry_name).unwrap_or(0);
            // store for return; but we may also open.
            if !open_now {
                self.back_stack.clear();
                return Ok(Some(Screen::Crypttab { doc, selected, dirty: true }));
            }
            // if open_now too, save? keep dirty and proceed to open.
            // For simplicity open then show crypttab.
            self.crypttab_tab = Some(CrypttabTabState { doc, selected, dirty: true });
        }

        if open_now {
            if name.is_empty() {
                return Ok(Some(self.message("format", "name is required to open")));
            }
            // Use key file if present
            let open_res = if !key_file.is_empty() {
                let k = PathBuf::from(&key_file);
                actions::plan_manual_open(&self.ctx, &name, Some(&k), None)
            } else {
                // passphrase was used for format - we don't have it anymore.
                return Ok(Some(self.message("format", "Volume formatted. Open it from Volumes (passphrase was not retained).")));
            };
            match open_res {
                Ok(plan) => {
                    let out = self.run_plan("Opening...", &plan);
                    self.refresh();
                    if !out.success {
                        return Ok(Some(self.message("open failed", command_message_text(&plan.shell_line(), &out))));
                    }
                    self.back_stack.clear();
                    self.set_status(StatusKind::Success, format!("formatted and opened '{name}'"), Some(command_message_text(&plan.shell_line(), &out)));
                    return Ok(Some(Screen::Main));
                }
                Err(err) => return Ok(Some(self.message("open failed", err.to_string()))),
            }
        }

        self.back_stack.clear();
        Ok(Some(Screen::Main))
    }

    pub(in crate::app) fn after_command(
        &mut self,
        title: &str,
        done: &str,
        command: &str,
        output: &crate::backend::CommandOutput,
    ) -> Result<Option<Screen>> {
        self.refresh();
        Ok(Some(self.finish_command(
            done,
            format!("{title} failed"),
            command,
            output,
        )))
    }

    /// Accept the row key, its container and its device path as the typed
    /// read-back for destructive forms.
    fn accepted_device_names(&self, device: &str) -> Vec<String> {
        let mut accepted = vec![device.to_string()];
        if let Some(row) = self.devices.iter().find(|row| row.key == device) {
            if let Some(container) = &row.container {
                accepted.push(container.clone());
            }
            if let Some(device_path) = &row.device_path {
                accepted.push(device_path.clone());
            }
        }
        accepted
    }

    /// The crypttab document being edited, or the one on disk. A missing file
    /// is an empty document.
    pub(in crate::app) fn crypttab_doc_for_edit(&self) -> Result<CrypttabDocument> {
        if let Some(doc) = self.current_crypttab_doc() {
            return Ok(doc);
        }
        // A document parked in the Crypttab tab (possibly unsaved) wins
        // over the file on disk, or a per-volume entry form would silently
        // drop the parked edits.
        if let Some(state) = &self.crypttab_tab {
            return Ok(state.doc.clone());
        }
        match CrypttabDocument::read(&self.ctx.crypttab_path) {
            Ok(doc) => Ok(doc),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(CrypttabDocument::default())
            }
            Err(err) => Err(err.into()),
        }
    }
}

fn human_bytes(bytes: u64) -> String {
    const K: f64 = 1024.0;
    let b = bytes as f64;
    if b >= K*K*K { format!("{:.1}G", b/(K*K*K)) }
    else if b >= K*K { format!("{:.1}M", b/(K*K)) }
    else if b >= K { format!("{:.1}K", b/K) }
    else { format!("{bytes}B") }
}

fn form_error(form: Form, message: impl Into<String>) -> Screen {
    Screen::Form(Form {
        error: Some(message.into()),
        ..form
    })
}

/// Key material entered in a form: a key file path or a passphrase.
enum KeyInput {
    File(PathBuf),
    Passphrase(String),
}

impl Drop for KeyInput {
    fn drop(&mut self) {
        if let KeyInput::Passphrase(value) = self {
            use zeroize::Zeroize;
            value.zeroize();
        }
    }
}

/// Read the key selected by `source` from a form. `prefix` names the fields
/// (`""`, `"existing "` or `"current "`).
fn key_input(form: &Form, source: &str, prefix: &str) -> Result<KeyInput, String> {
    let key_file = form
        .value_by_label(&format!("{prefix}key file path"))
        .trim()
        .to_string();
    let passphrase = form
        .value_by_label(&format!("{prefix}passphrase"))
        .to_string();
    if (source == SOURCE_PASSPHRASE && !key_file.is_empty())
        || (source == SOURCE_KEY_FILE && !passphrase.is_empty())
    {
        return Err("provide either a passphrase or a key file, not both".into());
    }
    if is_key_file_source(source) {
        if key_file.is_empty() {
            return Err(format!("{prefix}key file path is required"));
        }
        Ok(KeyInput::File(PathBuf::from(key_file)))
    } else {
        if passphrase.is_empty() {
            return Err(format!("{prefix}passphrase is required"));
        }
        Ok(KeyInput::Passphrase(passphrase))
    }
}

/// Parse an optional numeric advanced field: empty is "cryptsetup default".
fn optional_number(form: &Form, label: &str) -> Result<Option<u64>, String> {
    let raw = form.value_by_label(label).trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let value = raw
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a number"))?;
    if value == 0 {
        return Err(format!("{label} must be greater than zero"));
    }
    Ok(Some(value))
}

type Argon2Numbers = (Option<u64>, Option<u64>, Option<u32>);

fn argon2_options(form: &Form) -> Result<Argon2Numbers, String> {
    let iter_time_ms = optional_number(form, ADVANCED_TIME_LABEL)?;
    let memory_kib = optional_number(form, ADVANCED_MEMORY_LABEL)?;
    let threads = optional_number(form, ADVANCED_THREADS_LABEL)?
        .map(u32::try_from)
        .transpose()
        .map_err(|_| format!("{ADVANCED_THREADS_LABEL} is too large"))?;
    Ok((iter_time_ms, memory_kib, threads))
}

/// Read the new key of an add/change form and validate a new passphrase.
fn new_key_input(form: &Form, source: &str) -> Result<KeyInput, String> {
    let new_file = form.value_by_label("new key file path").trim().to_string();
    let new_pass = form.value_by_label("new passphrase").to_string();
    let repeat = form.value_by_label("repeat new passphrase").to_string();
    if (source == SOURCE_PASSPHRASE && !new_file.is_empty())
        || (source == SOURCE_KEY_FILE && !new_pass.is_empty())
    {
        return Err("provide either a passphrase or a key file, not both".into());
    }
    if is_key_file_source(source) {
        if new_file.is_empty() {
            return Err("new key file path is required".into());
        }
        Ok(KeyInput::File(PathBuf::from(new_file)))
    } else {
        validate_new_passphrase(&new_pass, &repeat)?;
        Ok(KeyInput::Passphrase(new_pass))
    }
}

impl KeyInput {
    /// The path for `--key-file`, plus the temporary secret file that has to
    /// stay alive until the command ran.
    fn into_key_file(mut self) -> Result<(PathBuf, Option<std::sync::Arc<SecretFile>>), String> {
        match &mut self {
            KeyInput::File(path) => Ok((std::mem::take(path), None)),
            KeyInput::Passphrase(passphrase) => {
                let mut bytes = std::mem::take(passphrase);
                let secret = std::sync::Arc::new(
                    SecretFile::create(bytes.as_bytes()).map_err(|err| err.to_string())?,
                );
                use zeroize::Zeroize;
                bytes.zeroize();
                let path = secret.path().to_path_buf();
                Ok((path, Some(secret)))
            }
        }
    }
}
