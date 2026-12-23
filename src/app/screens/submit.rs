use super::*;
use crate::app::form::SecretBytes;

impl<'a> App<'a> {
    pub(in crate::app) fn token_export_base(
        &self,
        device: &str,
        token_id: u32,
    ) -> std::path::PathBuf {
        let name = device.rsplit('/').next().unwrap_or(device);
        crate::paths::token_export_path(&self.ctx.backup_dir, name, token_id)
    }

    pub(in crate::app) fn submit_form(&mut self, form: Form) -> Result<Option<Screen>> {
        let disabled_msg = form.fields.iter().find_map(|field| {
            field
                .disabled_reason(&field.value)
                .map(|reason| format!("{}: {}", field.label, reason))
        });
        if let Some(msg) = disabled_msg {
            return Ok(Some(form_error(form, msg)));
        }
        match form.purpose.clone() {
            FormPurpose::Unlock { target } => self.submit_unlock(form, target),
            FormPurpose::AddKey { device, .. } => self.submit_add_key(form, device),
            FormPurpose::RemoveKey {
                device,
                slot,
                token_ids,
                kept_token_ids,
            } => self.submit_remove_key(form, device, slot, token_ids, kept_token_ids),
            FormPurpose::TestKey { device, slot } => self.submit_test_key(form, device, slot),
            FormPurpose::ChangeKey { device } => self.submit_change_key(form, device),
            FormPurpose::ChangePassphrase { device } => self.submit_change_passphrase(form, device),
            FormPurpose::HeaderBackup { device } => self.submit_header_backup(form, device),
            FormPurpose::HeaderRestore { device } => self.submit_header_restore(form, device),
            FormPurpose::HeaderRepair { device } => self.submit_header_repair(form, device),
            FormPurpose::ConvertToLuks2 { device } => self.submit_convert_to_luks2(form, device),
            FormPurpose::ConvertKeyPbkdf { device, slot, .. } => {
                self.submit_convert_key(form, device, slot)
            }
            FormPurpose::TokenExport { device, token_id } => {
                self.submit_token_export(form, device, token_id)
            }
            FormPurpose::TokenImport { device } => self.submit_token_import(form, device),
            FormPurpose::TokenRemove {
                device,
                token_id,
                slots,
                kept_slots,
            } => self.submit_token_remove(form, device, token_id, slots, kept_slots),
            FormPurpose::Wipe { device } => self.submit_wipe(form, device),
            FormPurpose::EditLabel { device } => self.submit_edit_label(form, device),
            FormPurpose::CrypttabEntry { original } => self.submit_crypttab_entry(form, original),
            FormPurpose::SettingsCrypttab => self.submit_settings_crypttab(form),
            FormPurpose::SettingsKeyDir => self.submit_settings_key_dir(form),
            FormPurpose::SettingsBackupDir => self.submit_settings_backup_dir(form),
            FormPurpose::FormatPickFile { state } => self.submit_format_pick_file(form, state),
            FormPurpose::FormatOptions { state, .. } => self.submit_format_options(form, state),
            FormPurpose::FormatPost { options, target } => {
                self.submit_format_post(form, options, target)
            }
            FormPurpose::AddFilePick => self.submit_add_file_pick(form),
            FormPurpose::AddFileChoice { path, header } => {
                self.submit_add_file_choice(form, path, header)
            }
            FormPurpose::AddFileCrypttab => self.submit_add_file_crypttab(form),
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
        // Manual opens do not see crypttab options, so carry the detached
        // header explicitly (the post-format "open now" path lands here).
        let detached = self
            .devices
            .iter()
            .find(|row| {
                row.key == target
                    || row.device_path.as_deref() == Some(target.as_str())
                    || row.container.as_deref() == Some(target.as_str())
            })
            .map(|row| self.header_source_for(&row.key))
            .transpose()?
            .unwrap_or_default();
        let mut plan = match &input {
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
        if !in_crypttab {
            detached.apply(&mut plan);
        }
        drop(input);
        Ok(Some(self.confirm_run_plan(
            "unlock".into(),
            plan,
            None,
            Vec::new(),
            Some(&target),
            "",
        )?))
    }

    pub(in crate::app) fn submit_add_key(
        &mut self,
        mut form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let existing_source = form.value_by_label("existing source").to_string();
        let new_source = form.value_by_label("new source").to_string();
        let is_hardware = crate::app::key_source::is_hardware_source(&new_source);
        let existing_hw = crate::app::key_source::is_hardware_source(&existing_source);

        let parse_existing_unlock = |form: &Form,
                                     existing_source: &str|
         -> std::result::Result<
            crate::actions::enroll::UnlockSource,
            String,
        > {
            match existing_source {
                SOURCE_FIDO2 => {
                    let dev = form
                        .value_by_label("existing fido2 device")
                        .trim()
                        .to_string();
                    if dev.is_empty() {
                        return Err("existing fido2 device is required".into());
                    }
                    if !crate::actions::enroll::is_valid_device_path(&dev) {
                        return Err(
                            "existing fido2 device must be 'auto' or an absolute path with no whitespace/commas"
                                .into(),
                        );
                    }
                    Ok(crate::actions::enroll::UnlockSource::Fido2 { device: dev })
                }
                SOURCE_TPM2 => {
                    let dev = form
                        .value_by_label("existing tpm2 device")
                        .trim()
                        .to_string();
                    if dev.is_empty() {
                        return Err("existing tpm2 device is required".into());
                    }
                    if !crate::actions::enroll::is_valid_device_path(&dev) {
                        return Err(
                            "existing tpm2 device must be 'auto' or an absolute path with no whitespace/commas"
                                .into(),
                        );
                    }
                    Ok(crate::actions::enroll::UnlockSource::Tpm2 { device: dev })
                }
                _ => Err("unsupported existing hardware source".into()),
            }
        };

        let (unlock, existing_key_secret, token_authorize) = if existing_hw {
            if is_hardware {
                let unlock = match parse_existing_unlock(&form, &existing_source) {
                    Ok(unlock) => unlock,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                (Some(unlock), None, None)
            } else {
                (None, None, Some(self.token_authorize_for(&existing_source)))
            }
        } else {
            let (existing, existing_secret) = match key_input(&form, &existing_source, "existing ")
                .and_then(KeyInput::into_key_file)
            {
                Ok(key) => key,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            };
            (
                Some(crate::actions::enroll::UnlockSource::KeyFile(existing)),
                existing_secret,
                None,
            )
        };

        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let resolved_device = self.resolve_header_device(&device);

        if is_hardware {
            let unlock = unlock.expect("enrollment path always has an unlock source");
            if let crate::actions::enroll::UnlockSource::KeyFile(ref existing) = unlock {
                if existing_source.as_str() == SOURCE_KEY_FILE && existing.as_os_str() == "-" {
                    return Ok(Some(form_error(
                        form,
                        "hardware enrollment needs a real existing key file path, not '-'",
                    )));
                }
            }
            if header.detached.is_some() {
                return Ok(Some(form_error(
                    form,
                    "hardware enrollment does not support detached headers; enroll with systemd-cryptenroll on the data device or reattach the header",
                )));
            }

            let (options, pin_value) = match parse_hardware_enroll_options(&form, &new_source) {
                Ok(v) => v,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            };

            if matches!(
                options.kind(),
                crate::actions::enroll::HardwareTokenKind::Fido2
            ) {
                if let crate::actions::enroll::UnlockSource::Fido2 { device } = &unlock {
                    if device == "auto" {
                        return Ok(Some(form_error(
                            form,
                            "fido2 device must be an explicit /dev/hidrawN path: systemd does not support automatic discovery when enrolling and unlocking with FIDO2 tokens",
                        )));
                    }
                }
            }

            // Warnings via existing second-Enter flow.
            if new_source.as_str() == SOURCE_TPM2 {
                if let crate::actions::enroll::HardwareEnrollOptions::Tpm2(ref tpm2) = options {
                    if tpm2.pcrs.is_empty() && !form.warning_confirmed {
                        form.warning_confirmed = true;
                        form.error = Some(
                            "Empty PCRs bind the TPM2 token without a PCR policy (weaker). Press Enter again to continue."
                                .into(),
                        );
                        return Ok(Some(Screen::Form(form)));
                    }
                }
            }
            if new_source.as_str() == SOURCE_FIDO2 {
                if let crate::actions::enroll::HardwareEnrollOptions::Fido2(ref fido2) = options {
                    if !fido2.with_client_pin
                        && !fido2.with_user_presence
                        && !form.warning_confirmed
                    {
                        form.warning_confirmed = true;
                        form.error = Some(
                            "FIDO2 enrollment without a client PIN and without user presence can unlock without any user interaction. Press Enter again to continue."
                                .into(),
                        );
                        return Ok(Some(Screen::Form(form)));
                    }
                }
            }

            let probe_target = header.probe_target(&resolved_device).into_owned();
            let header_probe = crate::backend::cryptsetup::detect_format(
                self.ctx.runner,
                self.ctx.fs,
                &probe_target,
                None,
            );
            match header_probe {
                crate::model::HeaderProbe::Valid(h) if h.version == 2 => {}
                crate::model::HeaderProbe::Valid(_)
                | crate::model::HeaderProbe::Bitlk(_)
                | crate::model::HeaderProbe::Tcrypt(_)
                | crate::model::HeaderProbe::Plain => {
                    return Ok(Some(form_error(
                        form,
                        "hardware keys require LUKS2; convert the header first",
                    )));
                }
                crate::model::HeaderProbe::Invalid | crate::model::HeaderProbe::Na => {
                    return Ok(Some(form_error(
                        form,
                        "hardware keys require a valid LUKS2 header; convert the header first",
                    )));
                }
            }

            let Some(program) = crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs)
            else {
                return Ok(Some(form_error(
                    form,
                    "systemd-cryptenroll not found; install systemd-cryptenroll",
                )));
            };

            let version =
                crate::actions::enroll::systemd_cryptenroll_version(self.ctx.runner, &program);
            let needs_pin = options.needs_pin();
            match version {
                Some(v) if v < 252 => {
                    return Ok(Some(form_error(
                        form,
                        format!("hardware enrollment requires systemd 252+ (found {v})"),
                    )));
                }
                None if needs_pin => {
                    return Ok(Some(form_error(
                        form,
                        "PIN enrollment needs systemd 256+; set pin to no or enroll with systemd-cryptenroll manually",
                    )));
                }
                Some(v) if needs_pin && v < 256 => {
                    return Ok(Some(form_error(
                        form,
                        format!("PIN enrollment needs systemd 256+ (found {v}); set pin to no or enroll with systemd-cryptenroll manually"),
                    )));
                }
                _ => {}
            }

            let mut credential = None;
            if needs_pin {
                let pin = pin_value.ok_or_else(|| "PIN is required".to_string());
                let pin = match pin {
                    Ok(pin) => pin,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                let cred = crate::actions::SecretCredentialDir::create(
                    crate::actions::enroll::credential_name(&options),
                    pin.as_slice(),
                )
                .map_err(|err| anyhow::anyhow!(err.to_string()));
                let cred = match cred {
                    Ok(cred) => cred,
                    Err(err) => return Ok(Some(form_error(form, err.to_string()))),
                };
                drop(pin);
                credential = Some(std::sync::Arc::new(cred));
            }

            // Secrets have been extracted/moved; clear remaining form secret fields
            // before building the confirm screen.
            form.zeroize_secrets();

            let matches = self.matching_crypttab_entry_names(&device);
            let ambiguous = matches.len() > 1;
            let single = if matches.len() == 1 {
                matches.first().cloned()
            } else {
                None
            };
            let update_choice = form.value_by_label("update crypttab entry");
            let update_crypttab = single.is_some() && update_choice != "no";
            let crypttab_entry = if update_crypttab {
                single.clone()
            } else {
                None
            };
            let crypttab_token_additions = crate::actions::enroll::crypttab_token_options(&options);

            let existing_key_file =
                matches!(&unlock, crate::actions::enroll::UnlockSource::KeyFile(_));
            let enroll_plan = crate::actions::enroll::systemd_cryptenroll_plan(
                &program,
                &probe_target,
                &options,
                &unlock,
                credential.as_ref().map(|cred| cred.dir()),
            );
            let enroll_shell = enroll_plan.shell_line();

            let mut text = format!(
                "Device: {resolved_device}\nHeader: {probe_target}\nKind: {}\nOptions: {}\nAuthorize: {}\n",
                options.kind().label(),
                options.describe(),
                unlock.describe(),
            );
            if existing_key_file {
                text.push_str("\nThe existing key is verified before the token is enrolled.\n");
            } else {
                text.push_str(
                    "\nThe existing hardware token authorizes the enrollment (no separate key verification step).\n",
                );
            }
            text.push_str(&format!(
                "Enroll:\n  {enroll_shell}\n\nThe existing key stays valid. Keep a recovery path (passphrase or recovery key). The enrolled hardware may require touch/confirmation. If the FIDO2 token needs a PIN to be set first, do that with your vendor/system tool before enrolling here (interactive PIN-setup prompts are not supported inside the TUI)."
            ));
            if let Some(name) = &single {
                if update_crypttab {
                    text.push_str(&format!("\n\nAfter enrollment: update crypttab entry '{name}' (opens Crypttab tab dirty; nothing is written without explicit save)."));
                    text.push_str(&format!(
                        "\nSuggested crypttab options: {}",
                        crypttab_token_additions.join(",")
                    ));
                } else {
                    text.push_str(&format!("\n\nCrypttab entry '{name}' will not be updated."));
                    text.push_str(&format!(
                        "\nSuggested crypttab options: {}",
                        crypttab_token_additions.join(",")
                    ));
                }
            } else if ambiguous {
                text.push_str("\n\nMultiple crypttab entries match; update manually.");
                text.push_str(&format!(
                    "\nSuggested crypttab options: {}",
                    crypttab_token_additions.join(",")
                ));
            } else {
                text.push_str(&format!(
                    "\n\nSuggested crypttab options: {}",
                    crypttab_token_additions.join(",")
                ));
            }

            return Ok(Some(Screen::Confirm {
                title: format!("Enroll {} token", options.kind().label()),
                text,
                typed: String::new(),
                action: ConfirmAction::EnrollToken {
                    device: resolved_device,
                    probe_target,
                    options,
                    unlock,
                    existing_key_secret,
                    credential,
                    crypttab_entry,
                    crypttab_entry_hint: single.clone(),
                    crypttab_token_additions,
                    wipe_slot_after: None,
                },
            }));
        }

        // Passphrase/key-file path (existing behavior) or token-only authorize.
        let existing = match &unlock {
            Some(crate::actions::enroll::UnlockSource::KeyFile(path)) => Some(path.clone()),
            Some(crate::actions::enroll::UnlockSource::Fido2 { .. })
            | Some(crate::actions::enroll::UnlockSource::Tpm2 { .. })
            | None => None,
        };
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
        let pbkdf = match parse_pbkdf_fields(&form) {
            Ok(pbkdf) => pbkdf,
            Err(msg) => return Ok(Some(form_error(form, msg))),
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

        let new_key = match new_key_input(&form, &new_source) {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let created_keyfile = match &new_key {
            KeyInput::File(path) if !path.exists() => {
                if let Err(err) = actions::create_random_keyfile(path) {
                    return Ok(Some(form_error(
                        form,
                        format!("creating new key file {}: {err}", path.display()),
                    )));
                }
                Some(path.clone())
            }
            _ => None,
        };

        let options = actions::KeySlotOptions { slot, pbkdf };
        let screen = match &new_key {
            KeyInput::File(new_key_path) => {
                let mut steps = if let Some(existing) = &existing {
                    actions::add_key_steps(&resolved_device, existing, new_key_path, &options)
                } else {
                    let authorize = token_authorize
                        .clone()
                        .expect("token-only path always has an authorize value");
                    vec![
                        actions::PlanStep {
                            label: "verify token".into(),
                            plan: actions::verify_key_plan_token_only(&resolved_device, &authorize),
                        },
                        actions::PlanStep {
                            label: "add new key".into(),
                            plan: actions::add_key_plan_token_only(
                                &resolved_device,
                                new_key_path,
                                &options,
                                &authorize,
                            ),
                        },
                        actions::PlanStep {
                            label: "verify new key".into(),
                            plan: actions::verify_key_plan(&resolved_device, new_key_path),
                        },
                    ]
                };
                for step in &mut steps {
                    header.apply(&mut step.plan);
                }
                self.run_steps_screen(
                    "create key",
                    &format!("added key to '{resolved_device}'"),
                    &steps,
                    &resolved_device,
                )
            }
            KeyInput::Passphrase(new_pass) => {
                let mut steps = if let Some(existing) = &existing {
                    actions::add_key_steps_with_new_secret(
                        &resolved_device,
                        existing,
                        new_pass.as_bytes(),
                        &options,
                    )
                } else {
                    let authorize = token_authorize
                        .clone()
                        .expect("token-only path always has an authorize value");
                    vec![
                        actions::PlanStep {
                            label: "verify token".into(),
                            plan: actions::verify_key_plan_token_only(&resolved_device, &authorize),
                        },
                        actions::PlanStep {
                            label: "add new key".into(),
                            plan: actions::add_key_plan_with_new_secret_token_only(
                                &resolved_device,
                                new_pass.as_bytes(),
                                &options,
                                &authorize,
                            ),
                        },
                        actions::PlanStep {
                            label: "verify new key".into(),
                            plan: actions::verify_key_plan_with_secret(
                                &resolved_device,
                                new_pass.as_bytes(),
                            ),
                        },
                    ]
                };
                for step in &mut steps {
                    header.apply(&mut step.plan);
                }
                self.run_steps_screen(
                    "create key",
                    &format!("added key to '{resolved_device}'"),
                    &steps,
                    &resolved_device,
                )
            }
        };
        drop(new_key);
        drop(existing_key_secret);
        Ok(Some(match (created_keyfile, screen) {
            (Some(path), Screen::Message { title, mut text }) => {
                text.push_str(&format!(
                    "\nA random key file was created at {} and kept; remove it if no key slot was added.",
                    path.display()
                ));
                Screen::Message { title, text }
            }
            (_, screen) => screen,
        }))
    }

    pub(in crate::app) fn submit_remove_key(
        &mut self,
        form: Form,
        device: String,
        slot: u32,
        token_ids: Vec<u32>,
        kept_token_ids: Vec<(u32, Vec<u32>)>,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source").to_string();
        let is_hardware = crate::app::key_source::is_hardware_source(&source);
        let (key, secrets, hw_unlock): (
            Option<PathBuf>,
            Vec<std::sync::Arc<SecretFile>>,
            Option<crate::actions::enroll::UnlockSource>,
        ) = if is_hardware {
            let label = if source == "fido2" {
                "fido2 device"
            } else {
                "tpm2 device"
            };
            let dev = form.value_by_label(label).trim().to_string();
            if dev.is_empty() {
                return Ok(Some(form_error(form, format!("{label} is required"))));
            }
            if !crate::actions::enroll::is_valid_device_path(&dev) {
                return Ok(Some(form_error(
                    form,
                    format!("{label} must be 'auto' or an absolute path with no whitespace/commas"),
                )));
            }
            let unlock = if source == "fido2" {
                crate::actions::enroll::UnlockSource::Fido2 { device: dev }
            } else {
                crate::actions::enroll::UnlockSource::Tpm2 { device: dev }
            };
            (None, Vec::new(), Some(unlock))
        } else {
            let (key, secret) =
                match key_input(&form, &source, "").and_then(KeyInput::into_key_file) {
                    Ok(key) => key,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
            (Some(key), secret.into_iter().collect(), None)
        };
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let target_device = self.resolve_header_device(&device);
        let probe = header.probe_target(&target_device).into_owned();
        let live = match crate::backend::cryptsetup::detect_format(
            self.ctx.runner,
            self.ctx.fs,
            &probe,
            None,
        ) {
            crate::model::HeaderProbe::Valid(h) => h,
            _ => return Ok(Some(form_error(form, "could not read a valid LUKS header"))),
        };

        let removal = crate::actions::removal_from_slot(&live, slot);
        if removal.slots_to_remove.is_empty() {
            return Ok(Some(form_error(
                form,
                format!("key slot {slot} no longer exists; please retry"),
            )));
        }
        let mut expected_token_ids = token_ids.clone();
        expected_token_ids.sort();
        expected_token_ids.dedup();
        let mut expected_kept = kept_token_ids.clone();
        expected_kept.sort_by_key(|(id, _)| *id);
        for (_, slots) in &mut expected_kept {
            slots.sort();
            slots.dedup();
        }
        if removal.tokens_to_remove != expected_token_ids || removal.kept_tokens != expected_kept {
            return Ok(Some(form_error(
                form,
                "the token/slot mapping changed; please retry",
            )));
        }
        if crate::actions::removal_guard_refuses(&live, &removal) {
            return Ok(Some(form_error(
                form,
                "refusing to remove the last usable key slot",
            )));
        }
        if live.enabled_slots().is_empty() {
            return Ok(Some(form_error(
                form,
                "cannot verify the remaining key slots; refusing to remove a key slot",
            )));
        }

        let kept_line = if removal.kept_tokens.is_empty() {
            String::new()
        } else {
            let names = removal
                .kept_tokens
                .iter()
                .map(|(tid, other_slots)| {
                    let others = other_slots
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("token {tid} (also registered on slot {others})")
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("\nkeep: {names}")
        };

        if expected_token_ids.is_empty() {
            let mut plan = if let Some(unlock) = &hw_unlock {
                let Some(program) =
                    crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs)
                else {
                    return Ok(Some(form_error(
                        form,
                        "systemd-cryptenroll not found; install systemd-cryptenroll",
                    )));
                };
                actions::enroll::systemd_cryptenroll_wipe_slot_plan(
                    &program,
                    &target_device,
                    slot,
                    unlock,
                )
            } else {
                let key = key
                    .as_ref()
                    .expect("key file required for non-hardware remove");
                actions::remove_key_plan(&target_device, key, slot)
            };
            header.apply(&mut plan);
            return Ok(Some(Screen::Confirm {
                title: format!("Remove key slot {slot}"),
                text: format!(
                    "{}{}\nType 'remove' to confirm.",
                    plan.shell_line(),
                    kept_line
                ),
                typed: String::new(),
                action: ConfirmAction::RunPlan {
                    title: "remove key".into(),
                    plan,
                    token: Some("remove".into()),
                    device: Some(target_device),
                    secrets,
                },
            }));
        }

        if hw_unlock.is_some() {
            return Ok(Some(form_error(
                form,
                "hardware-token removal is not supported yet when bound tokens must also be removed; use a passphrase or key file for this case",
            )));
        }
        let key = key
            .as_ref()
            .expect("key file required for non-hardware remove")
            .clone();

        let backup = PathBuf::from(form.value_by_label("header backup path").trim());
        if backup.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "header backup path is required")));
        }
        let mut exports: Vec<(u32, PathBuf)> = Vec::new();
        for tid in &expected_token_ids {
            let export =
                actions::available_header_backup_path(&self.token_export_base(&device, *tid));
            exports.push((*tid, export));
        }
        let token_list = expected_token_ids
            .iter()
            .map(|id| format!("token {id}"))
            .collect::<Vec<_>>()
            .join(", ");
        let export_list = exports
            .iter()
            .map(|(id, p)| format!("#{id} -> {}", p.display()))
            .collect::<Vec<_>>()
            .join("\n");
        let mut plan = actions::remove_key_plan(&target_device, &key, slot);
        header.apply(&mut plan);
        let text = format!(
            "Remove key slot {slot} and {token_list}?{kept_line}\n\n{}\n\nbackup: {}\nexports:\n{}\n\nThis removes the token(s) that only this slot unlocks. A token and its keyslot cannot be used separately.\nType 'remove' to confirm.",
            plan.shell_line(),
            backup.display(),
            export_list,
        );
        Ok(Some(Screen::Confirm {
            title: format!("Remove key slot {slot} + token(s)"),
            text,
            typed: String::new(),
            action: ConfirmAction::RemoveUnlockPath {
                device: target_device,
                slots: vec![slot],
                token_ids: expected_token_ids,
                backup,
                exports,
                unlock: crate::actions::enroll::UnlockSource::KeyFile(key),
                secrets,
                header,
                token: "remove".into(),
            },
        }))
    }

    pub(in crate::app) fn submit_test_key(
        &mut self,
        form: Form,
        device: String,
        slot: Option<u32>,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source").to_string();
        let is_hardware = crate::app::key_source::is_hardware_source(&source);
        let (key, secrets): (Option<PathBuf>, Vec<_>) = if is_hardware {
            (None, Vec::new())
        } else {
            let (key, secret) =
                match key_input(&form, &source, "").and_then(KeyInput::into_key_file) {
                    Ok(key) => key,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
            (Some(key), secret.into_iter().collect())
        };
        // Keyslots live on the LUKS container device, not on the opened mapper.
        let header = self.header_source_for(&device);
        let device = self.resolve_header_device(&device);
        let mut args = vec![
            "open".to_string(),
            "--test-passphrase".to_string(),
            "--verbose".to_string(),
        ];
        if let Some(key) = &key {
            args.push("--key-file".to_string());
            args.push(key.to_string_lossy().into_owned());
        } else {
            args.push("--token-only".to_string());
        }
        if let Some(slot) = slot {
            args.push("--key-slot".to_string());
            args.push(slot.to_string());
        }
        if device.starts_with('-') {
            args.push("--".into());
        }
        args.push(device.clone());
        let mut plan = crate::actions::CommandPlan::new("cryptsetup", args)
            .with_note("test whether the key unlocks the device");
        if is_hardware {
            plan = self.token_authorize_for(&source).apply(plan);
        }
        let header = match header {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        header.apply(&mut plan);
        // Read-only, so the submitted form is confirmation enough. A test is
        // run on purpose to see the verdict, so both outcomes stay in a
        // dialog instead of the transient status line.
        let _secrets = secrets;
        let output = self.run_plan("Testing key...", &plan);
        self.refresh();
        if output.success {
            self.invalidate_inspect_cache(Some(&device));
            self.discard_submitted_form();
        }
        let scope = match slot {
            Some(slot) => format!("key slot {slot}"),
            None => "all key slots".to_string(),
        };
        let (title, verdict) = if output.success {
            ("test key passed", format!("The key unlocks {scope}."))
        } else {
            (
                "test key failed",
                format!("The key does not unlock {scope}."),
            )
        };
        Ok(Some(self.message(
            title,
            format!(
                "{verdict}\n\n{}",
                crate::app::command_message_text(&plan.shell_line(), &output)
            ),
        )))
    }

    fn submit_change_key_hardware_enroll(
        &mut self,
        mut form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let current_source = form.value_by_label("current source").to_string();
        let new_source = form.value_by_label("new source").to_string();
        let slot_raw = [
            "old slot to wipe (empty = enroll only)",
            "slot (empty = auto)",
        ]
        .iter()
        .find_map(|label| {
            form.fields
                .iter()
                .find(|field| field.label == *label)
                .map(|field| field.value.trim())
        })
        .unwrap_or("");
        let wipe_slot_after = if slot_raw.is_empty() {
            None
        } else {
            match slot_raw.parse::<u32>() {
                Ok(slot) => Some(slot),
                Err(_) => return Ok(Some(form_error(form, "slot must be a number or empty"))),
            }
        };
        if wipe_slot_after.is_some() {
            let token_type = crate::app::key_source::KeySourceKind::from_label(&new_source)
                .and_then(|kind| kind.token_type());
            let handler_found = token_type.is_some_and(|kind| {
                crate::backend::cryptsetup::systemd_token_handler_dir_for(self.ctx.fs, kind)
                    .is_some()
            });
            if !handler_found {
                let needed = token_type.unwrap_or("hardware");
                return Ok(Some(form_error(
                    form,
                    format!(
                        "the systemd LUKS2 token handler for {needed} is required to verify the new token before a wipe (set VOLCRYPT_CRYPTSETUP_TOKEN_PATH); clear the slot to enroll only"
                    ),
                )));
            }
        }

        let (unlock, existing_key_secret) = match current_source.as_str() {
            "fido2" => {
                let dev = form
                    .value_by_label("current fido2 device")
                    .trim()
                    .to_string();
                if dev.is_empty() {
                    return Ok(Some(form_error(form, "current fido2 device is required")));
                }
                if !crate::actions::enroll::is_valid_device_path(&dev) {
                    return Ok(Some(form_error(
                        form,
                        "current fido2 device must be 'auto' or an absolute path with no whitespace/commas",
                    )));
                }
                (
                    crate::actions::enroll::UnlockSource::Fido2 { device: dev },
                    None,
                )
            }
            "tpm2" => {
                let dev = form
                    .value_by_label("current tpm2 device")
                    .trim()
                    .to_string();
                if dev.is_empty() {
                    return Ok(Some(form_error(form, "current tpm2 device is required")));
                }
                if !crate::actions::enroll::is_valid_device_path(&dev) {
                    return Ok(Some(form_error(
                        form,
                        "current tpm2 device must be 'auto' or an absolute path with no whitespace/commas",
                    )));
                }
                (
                    crate::actions::enroll::UnlockSource::Tpm2 { device: dev },
                    None,
                )
            }
            _ => {
                let (existing, secret) = match key_input(&form, &current_source, "current ")
                    .and_then(KeyInput::into_key_file)
                {
                    Ok(key) => key,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                (
                    crate::actions::enroll::UnlockSource::KeyFile(existing),
                    secret,
                )
            }
        };

        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let resolved_device = self.resolve_header_device(&device);
        if header.detached.is_some() {
            return Ok(Some(form_error(
                form,
                "hardware enrollment does not support detached headers; enroll with systemd-cryptenroll on the data device or reattach the header",
            )));
        }

        let (options, pin_value) = match parse_hardware_enroll_options(&form, &new_source) {
            Ok(v) => v,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };

        if matches!(
            options.kind(),
            crate::actions::enroll::HardwareTokenKind::Fido2
        ) {
            if let crate::actions::enroll::UnlockSource::Fido2 { device } = &unlock {
                if device == "auto" {
                    return Ok(Some(form_error(
                        form,
                        "fido2 device must be an explicit /dev/hidrawN path: systemd does not support automatic discovery when enrolling and unlocking with FIDO2 tokens",
                    )));
                }
            }
        }

        let probe_target = header.probe_target(&resolved_device).into_owned();
        let header_probe = crate::backend::cryptsetup::detect_format(
            self.ctx.runner,
            self.ctx.fs,
            &probe_target,
            None,
        );
        match header_probe {
            crate::model::HeaderProbe::Valid(h) if h.version == 2 => {}
            _ => {
                return Ok(Some(form_error(
                    form,
                    "hardware keys require a valid LUKS2 header",
                )))
            }
        }

        let Some(program) = crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs) else {
            return Ok(Some(form_error(
                form,
                "systemd-cryptenroll not found; install systemd-cryptenroll",
            )));
        };
        let version =
            crate::actions::enroll::systemd_cryptenroll_version(self.ctx.runner, &program);
        let needs_pin = options.needs_pin();
        match version {
            Some(v) if v < 252 => {
                return Ok(Some(form_error(
                    form,
                    format!("hardware enrollment requires systemd 252+ (found {v})"),
                )))
            }
            None if needs_pin => {
                return Ok(Some(form_error(
                    form,
                    "PIN enrollment needs systemd 256+; set pin to no or enroll with systemd-cryptenroll manually",
                )))
            }
            Some(v) if needs_pin && v < 256 => {
                return Ok(Some(form_error(
                    form,
                    format!("PIN enrollment needs systemd 256+ (found {v}); set pin to no or enroll with systemd-cryptenroll manually"),
                )))
            }
            _ => {}
        }

        let mut credential = None;
        if options.needs_pin() {
            let pin = match pin_value {
                Some(pin) => pin,
                None => return Ok(Some(form_error(form, "PIN is required"))),
            };
            let cred = crate::actions::SecretCredentialDir::create(
                crate::actions::enroll::credential_name(&options),
                pin.as_slice(),
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()));
            let cred = match cred {
                Ok(cred) => cred,
                Err(err) => return Ok(Some(form_error(form, err.to_string()))),
            };
            drop(pin);
            credential = Some(std::sync::Arc::new(cred));
        }

        form.zeroize_secrets();
        let enroll_plan = crate::actions::enroll::systemd_cryptenroll_plan(
            &program,
            &probe_target,
            &options,
            &unlock,
            credential.as_ref().map(|cred| cred.dir()),
        );
        let mut text = format!(
            "Device: {resolved_device}\nHeader: {probe_target}\nKind: {}\nOptions: {}\nAuthorize: {}\n\nEnroll:\n  {}\n\nThis enrolls a new token (it does not change an existing slot in place).",
            options.kind().label(),
            options.describe(),
            unlock.describe(),
            enroll_plan.shell_line(),
        );
        let matches = self.matching_crypttab_entry_names(&device);
        let single = if matches.len() == 1 {
            matches.first().cloned()
        } else {
            None
        };
        let update_choice = form.value_by_label("update crypttab entry");
        let update_crypttab = single.is_some() && update_choice != "no";
        let crypttab_token_additions = crate::actions::enroll::crypttab_token_options(&options);
        let crypttab_entry = if wipe_slot_after.is_none() && update_crypttab {
            single.clone()
        } else {
            None
        };

        if let Some(slot) = wipe_slot_after {
            text.push_str(&format!(
                "\nAfter the new token is verified, you will be asked to confirm wiping old slot {slot}."
            ));
            if !crypttab_token_additions.is_empty() {
                text.push_str(&format!(
                    "\nSuggested crypttab options: {}",
                    crypttab_token_additions.join(", ")
                ));
            }
        } else {
            text.push_str("\nNo old slot will be wiped (enroll only).");
            if let Some(name) = &single {
                if update_crypttab {
                    text.push_str(&format!(
                        "\n\nAfter enrollment: update crypttab entry '{name}' (opens Crypttab tab dirty; nothing is written without explicit save)."
                    ));
                } else {
                    text.push_str(&format!("\n\nCrypttab entry '{name}' will not be updated."));
                }
            } else if matches.len() > 1 {
                text.push_str("\n\nMultiple crypttab entries match; update manually.");
            }
            if !crypttab_token_additions.is_empty() {
                text.push_str(&format!(
                    "\nSuggested crypttab options: {}",
                    crypttab_token_additions.join(", ")
                ));
            }
        }

        Ok(Some(Screen::Confirm {
            title: format!("Enroll {} token", options.kind().label()),
            text,
            typed: String::new(),
            action: ConfirmAction::EnrollToken {
                device: resolved_device,
                probe_target,
                options,
                unlock,
                existing_key_secret,
                credential,
                crypttab_entry,
                crypttab_entry_hint: single.clone(),
                crypttab_token_additions,
                wipe_slot_after,
            },
        }))
    }

    pub(in crate::app) fn submit_change_key(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let current_source = form.value_by_label("current source").to_string();
        let new_source = form.value_by_label("new source").to_string();
        let is_new_hardware = crate::app::key_source::is_hardware_source(&new_source);

        if is_new_hardware {
            return self.submit_change_key_hardware_enroll(form, device);
        }

        let slot_raw = form.value_by_label("slot (empty = auto)").trim();
        let slot = match slot_raw {
            "" => None,
            value => match value.parse::<u32>() {
                Ok(slot) => Some(slot),
                Err(_) => return Ok(Some(form_error(form, "slot must be a number or empty"))),
            },
        };

        let (current_key, secret) =
            match key_input(&form, &current_source, "current ").and_then(KeyInput::into_key_file) {
                Ok(key) => key,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            };
        let secrets: Vec<_> = secret.into_iter().collect();
        let new_key = match new_key_input(&form, &new_source) {
            Ok(key) => key,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        // Keyslots live on the LUKS container device, not on the opened mapper.
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let device = self.resolve_header_device(&device);
        let mut plan = match &new_key {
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
        header.apply(&mut plan);
        let create_keyfile = match &new_key {
            KeyInput::File(path) if !path.exists() => Some(path.clone()),
            _ => None,
        };
        drop(new_key);
        let (text, action) = if let Some(keyfile) = create_keyfile {
            let text = format!(
                "{}\n\nA new random key file will be created at {}.",
                plan.shell_line(),
                keyfile.display()
            );
            (
                text,
                ConfirmAction::RunPlanWithKeyfile {
                    title: "edit keyslot".into(),
                    plan,
                    token: None,
                    device: Some(device),
                    secrets,
                    keyfile,
                },
            )
        } else {
            (
                plan.shell_line(),
                ConfirmAction::RunPlan {
                    title: "edit keyslot".into(),
                    plan,
                    token: None,
                    device: Some(device),
                    secrets,
                },
            )
        };
        Ok(Some(Screen::Confirm {
            title: "Edit keyslot".into(),
            text,
            typed: String::new(),
            action,
        }))
    }

    pub(in crate::app) fn submit_change_passphrase(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let old_pw = form.value_by_label("old password").to_string();
        let new_pw = form.value_by_label("new password").to_string();
        let repeat = form.value_by_label("repeat new password").to_string();
        if old_pw.is_empty() {
            return Ok(Some(form_error(form, "Old password is required.")));
        }
        if new_pw.is_empty() {
            return Ok(Some(form_error(form, "New password is required.")));
        }
        if new_pw != repeat {
            return Ok(Some(form_error(form, "New passwords do not match.")));
        }

        let Some(row) = self.devices.iter().find(|row| row.key == device) else {
            return Ok(Some(form_error(form, "volume is no longer listed")));
        };
        let Some(luks) = row.header.header().cloned() else {
            return Ok(Some(form_error(
                form,
                "no LUKS header is available for this volume",
            )));
        };
        let enabled: Vec<u32> = luks.enabled_slots().iter().map(|s| s.id).collect();
        if enabled.is_empty() {
            return Ok(Some(form_error(
                form,
                "No enabled key slots found on this device.",
            )));
        }

        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let target_device = self.resolve_header_device(&device);

        // Materialize old password as temp keyfile for verification + change.
        let (old_key, old_secret) = match KeyInput::Passphrase(old_pw.clone()).into_key_file() {
            Ok(v) => v,
            Err(err) => return Ok(Some(form_error(form, err))),
        };
        let secrets: Vec<_> = old_secret.into_iter().collect();

        // Detect matching slots.
        let runner = self.ctx.runner;
        let total_slots = enabled.len();
        let mut matched: Vec<u32> = Vec::new();
        let mut verification_error: Option<String> = None;
        for (index, slot) in enabled.iter().copied().enumerate() {
            let label = format!("Checking key slot {slot} ({}/{total_slots})...", index + 1);
            let target_for_check = target_device.clone();
            let header_for_check = header.clone();
            let old_key_for_check = old_key.clone();
            let (matched_slot, error) = self.run_animated(&label, move || {
                let mut plan =
                    actions::verify_key_plan_for_slot(&target_for_check, &old_key_for_check, slot);
                header_for_check.apply(&mut plan);
                let output = plan.run(runner);
                // A wrong passphrase is a normal non-match; anything else is a
                // command problem the user should see instead of "wrong password".
                let error = (!output.success
                    && !output.stderr.trim().is_empty()
                    && !output
                        .stderr
                        .to_ascii_lowercase()
                        .contains("no key available"))
                .then(|| {
                    output
                        .stderr
                        .trim()
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_string()
                });
                (output.success, error)
            });
            if matched_slot {
                matched.push(slot);
            }
            if verification_error.is_none() {
                verification_error = error;
            }
        }

        if matched.is_empty() {
            if let Some(error) = verification_error {
                return Ok(Some(form_error(
                    form,
                    format!("Key slot verification failed: {error}"),
                )));
            }
            return Ok(Some(form_error(
                form,
                "Current password does not unlock any key slot on this device.",
            )));
        }

        let mut text = format!(
            "Changes key slot(s) {} - all opened by the old password. Other slots unchanged.\n\
             The old password stops working for those slots. Update scripts, crypttab and initramfs that use it.",
            matched.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        );
        if matched.len() == enabled.len() {
            text.push_str(
                "\nEvery enabled slot is affected - a wrong new password can lock you out.",
            );
        }
        text.push_str(&format!(
            "\nTested {} key slot(s); {} matched. Will change {} sequentially.",
            enabled.len(),
            matched.len(),
            matched.len()
        ));

        Ok(Some(Screen::Confirm {
            title: "Change passphrase".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::ChangePassphrase {
                device: target_device,
                slots: matched,
                old_key_file: old_key,
                new_passphrase: crate::app::form::SecretBytes::new(new_pw.into_bytes()),
                secrets,
                header,
            },
        }))
    }

    pub(in crate::app) fn header_source_for(
        &self,
        key: &str,
    ) -> anyhow::Result<crate::actions::HeaderSource> {
        let Some(entry) = self
            .devices
            .iter()
            .find(|row| row.key == key)
            .and_then(|row| row.crypttab.as_ref())
        else {
            // Standalone rows have no crypttab entry, hence no detached header.
            return Ok(crate::actions::HeaderSource::default());
        };
        crate::actions::HeaderSource::from_entry(entry)
    }

    /// Non-blocking warnings for a `header=` path typed into the crypttab editor.
    fn header_option_warnings(&self, header_path: &str) -> Vec<String> {
        crate::gather::header_file_warnings(header_path, self.ctx.fs)
            .into_iter()
            .map(|warning| warning.message)
            .collect()
    }

    pub(in crate::app) fn resolve_header_device(&self, key: &str) -> String {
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
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let mut plan = actions::header_backup_plan(&target_device, &output);
        header.apply(&mut plan);
        let runner = self.ctx.runner;
        let output_path = output.clone();
        let result = self.run_animated("Backing up header...", move || {
            actions::run_header_backup_with_header(runner, &target_device, &output_path, &header)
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
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let header_target = header
            .detached
            .as_deref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| target_device.clone());
        if header.detached.is_some() && !self.ctx.fs.path_exists(&header_target) {
            return Ok(Some(form_error(
                form,
                format!(
                    "detached header {header_target} is missing; refusing to restore into a path that does not exist"
                ),
            )));
        }
        let preflight =
            match actions::preflight_header_restore(self.ctx.runner, &header_target, &input) {
                Ok(preflight) => preflight,
                Err(err) => return Ok(Some(form_error(form, err.to_string()))),
            };
        let mut text = match &header.detached {
            Some(path) => format!(
                "Restore {} into detached header {} (data device {})?",
                input.display(),
                path.display(),
                target_device
            ),
            None => format!("Restore {} into {target_device}?", input.display()),
        };
        if let Some(uuid) = &preflight.backup_uuid {
            text.push_str(&format!("\nBackup UUID: {uuid}"));
        }
        if let Some(uuid) = &preflight.target_uuid {
            text.push_str(&format!("\nTarget UUID: {uuid}"));
        }
        if let Some(warning) = &preflight.warning {
            text.push_str(&format!("\nWarning: {warning}"));
        }
        if header.detached.is_some() {
            text.push_str(
                "\nThe detached header file is overwritten; the data device is not modified.",
            );
        }
        text.push_str("\nType 'RESTORE' to confirm.");
        Ok(Some(Screen::Confirm {
            title: "Restore header".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::RestoreHeader {
                device: target_device,
                input,
                header,
            },
        }))
    }

    pub(in crate::app) fn submit_header_repair(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let backup = PathBuf::from(form.value_by_label("header backup path").trim());
        if backup.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "header backup path is required")));
        }
        let typed = form
            .value_by_label("type the device name or path to confirm")
            .trim()
            .to_string();
        let accepted = self.accepted_device_names(&device);
        if !accepted.iter().any(|name| name == &typed) {
            return Ok(Some(form_error(
                form,
                "device path read-back did not match",
            )));
        }
        let target_device = self.resolve_header_device(&device);
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        if let Err(err) =
            actions::preflight_header_repair(self.ctx.runner, self.ctx.fs, &target_device, &header)
        {
            return Ok(Some(form_error(form, err.to_string())));
        }
        let mut backup_plan = actions::header_backup_plan(&target_device, &backup);
        header.apply(&mut backup_plan);
        let mut repair_plan = actions::repair_plan(&target_device);
        header.apply(&mut repair_plan);
        let text = format!(
            "Repair LUKS2 metadata on {target_device}?\n\
             Backup: {}\n\n\
             {}\n\
             {}\n\n\
             Type 'REPAIR' to confirm.",
            backup.display(),
            backup_plan.shell_line(),
            repair_plan.shell_line(),
        );
        Ok(Some(Screen::Confirm {
            title: "Repair header".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::RepairHeader {
                device: target_device,
                backup,
                header,
            },
        }))
    }

    pub(in crate::app) fn submit_convert_to_luks2(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let backup = PathBuf::from(form.value_by_label("header backup path").trim());
        if backup.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "header backup path is required")));
        }
        let source = form.value_by_label("source").to_string();
        let input = match key_input(&form, &source, "") {
            Ok(input) => input,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let (key_file, secret) = match input.into_key_file() {
            Ok(value) => value,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let secrets: Vec<std::sync::Arc<SecretFile>> = secret.into_iter().collect();
        let target_device = self.resolve_header_device(&device);
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let entry = self.ctx.entries().ok().and_then(|entries| {
            entries
                .into_iter()
                .find(|entry| entry.name == device || entry.device == target_device)
        });
        let preflight = match actions::preflight_luks2_conversion(
            self.ctx.runner,
            self.ctx.fs,
            &target_device,
            entry.as_ref(),
        ) {
            Ok(preflight) => preflight,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let mut backup_plan = actions::header_backup_plan(&target_device, &backup);
        header.apply(&mut backup_plan);
        let mut convert_plan = actions::convert_to_luks2_plan(&target_device);
        header.apply(&mut convert_plan);
        let mut verify_plan = actions::verify_key_plan(&target_device, &key_file);
        header.apply(&mut verify_plan);
        let slots = preflight
            .keyslots
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let text = format!(
            "Convert {target_device} to LUKS2?\n\
             UUID: {}\n\
             Key slots: {}\n\
             Backup: {}\n\n\
             {}\n{}\n{}\n\n\
             Type 'CONVERT' to confirm.",
            preflight.uuid,
            if slots.is_empty() { "-" } else { &slots },
            backup.display(),
            backup_plan.shell_line(),
            convert_plan.shell_line(),
            verify_plan.shell_line(),
        );
        Ok(Some(Screen::Confirm {
            title: "Convert header to LUKS2".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::ConvertToLuks2 {
                device: target_device,
                backup,
                key_file,
                secrets,
                entry,
                header,
            },
        }))
    }

    pub(in crate::app) fn submit_convert_key(
        &mut self,
        form: Form,
        device: String,
        slot: u32,
    ) -> Result<Option<Screen>> {
        let backup = PathBuf::from(form.value_by_label("header backup path").trim());
        if backup.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "header backup path is required")));
        }
        let source = form.value_by_label("source");
        let input = match key_input(&form, source, "") {
            Ok(input) => input,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let target_device = self.resolve_header_device(&device);
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let mut requested = match parse_pbkdf_fields(&form) {
            Ok(pbkdf) => pbkdf,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        if form.value_by_label("benchmark") != "no" {
            let target_seconds = crate::app::shared_target_unlock_secs().unwrap_or(2.0);
            let runner = self.ctx.runner;
            let bench = self.run_animated("Benchmarking...", move || {
                let output = runner.run("cryptsetup", &["benchmark"]);
                output
                    .success
                    .then(|| crate::benchmark::parse(&output.stdout))
            });
            match bench {
                Some(bench) => {
                    requested =
                        actions::recommend_convert_key_pbkdf(&bench, target_seconds, &requested)
                }
                None => {
                    return Ok(Some(form_error(
                        form,
                        "cryptsetup benchmark failed; disable benchmark and set PBKDF parameters explicitly",
                    )))
                }
            }
        }
        let preflight = match actions::preflight_key_conversion(
            self.ctx.runner,
            &target_device,
            &header,
            slot,
            &requested,
        ) {
            Ok(preflight) => preflight,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let current = preflight
            .slot
            .as_ref()
            .map(actions::describe_slot)
            .unwrap_or_default();
        if preflight.already_modern {
            return Ok(Some(form_error(
                form,
                format!(
                    "keyslot {slot} already uses argon2id ({current}); choose explicit stronger parameters"
                ),
            )));
        }
        let token = if preflight.is_last_enabled_slot {
            "CONVERT LAST"
        } else {
            "CONVERT"
        };
        let (key_file, secret) = match input.into_key_file() {
            Ok(value) => value,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let secrets: Vec<std::sync::Arc<SecretFile>> = secret.into_iter().collect();
        let steps =
            actions::convert_key_steps(&target_device, &key_file, slot, &requested, &header);
        let mut backup_plan = actions::header_backup_plan(&target_device, &backup);
        header.apply(&mut backup_plan);
        let text = format!(
            "Re-derive keyslot {slot} of {target_device}?\n\
             current: {current}\n\
             target : {}\n\
             backup : {}\n\n\
             {}\n\
             {}\n\
             {}\n\n\
             Type '{token}' to confirm.",
            actions::describe_pbkdf(&requested),
            backup.display(),
            backup_plan.shell_line(),
            steps[0].plan.shell_line(),
            steps[1].plan.shell_line(),
        );
        Ok(Some(Screen::Confirm {
            title: "Re-derive keyslot PBKDF".into(),
            text,
            typed: String::new(),
            action: ConfirmAction::ConvertKeyPbkdf {
                device: target_device,
                slot,
                backup,
                pbkdf: requested,
                key_file,
                secrets,
                token: token.into(),
                header,
            },
        }))
    }

    pub(in crate::app) fn submit_token_export(
        &mut self,
        form: Form,
        device: String,
        token_id: u32,
    ) -> Result<Option<Screen>> {
        let output = PathBuf::from(form.value_by_label("output path").trim());
        if output.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "output path is required")));
        }
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let target = self.resolve_header_device(&device);
        let plan = actions::token_export_plan_with_header(&target, token_id, &header);
        let command = plan.shell_line();
        let runner = self.ctx.runner;
        let result = self.run_animated("Exporting token...", move || plan.run(runner));
        if !result.success {
            return Ok(Some(self.message(
                "token export failed",
                format!("{command}\n\n{}", result.stderr.trim()),
            )));
        }
        match actions::write_token_export(&output, result.stdout.trim()) {
            Ok(()) => {
                self.invalidate_inspect_cache(Some(&device));
                let probe = header.probe_target(&target).into_owned();
                if probe != device {
                    self.invalidate_inspect_cache(Some(&probe));
                }
                Ok(Some(self.message(
                    "token exported",
                    format!("wrote token {token_id} to {}", output.display()),
                )))
            }
            Err(err) => Ok(Some(self.message("token export failed", err.to_string()))),
        }
    }

    pub(in crate::app) fn submit_token_import(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let json_file = PathBuf::from(form.value_by_label("json file").trim());
        if json_file.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "json file is required")));
        }
        if let Err(err) = actions::validate_token_json_file(&json_file) {
            return Ok(Some(form_error(form, err.to_string())));
        }
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let target = self.resolve_header_device(&device);
        let plan = actions::token_import_plan_with_header(&target, &json_file, &header);
        let command = plan.shell_line();
        let runner = self.ctx.runner;
        let result = self.run_animated("Importing token...", move || plan.run(runner));
        if !result.success {
            return Ok(Some(self.message(
                "token import failed",
                format!("{command}\n\n{}", result.stderr.trim()),
            )));
        }
        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        let probe = header.probe_target(&target).into_owned();
        if probe != device {
            self.invalidate_inspect_cache(Some(&probe));
        }
        Ok(Some(self.message(
            "token imported",
            "the token may not unlock anything until its keyslot exists",
        )))
    }

    pub(in crate::app) fn submit_token_remove(
        &mut self,
        form: Form,
        device: String,
        token_id: u32,
        slots: Vec<u32>,
        kept_slots: Vec<(u32, Vec<u32>)>,
    ) -> Result<Option<Screen>> {
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let target = self.resolve_header_device(&device);
        let probe = header.probe_target(&target).into_owned();
        let live = match crate::backend::cryptsetup::detect_format(
            self.ctx.runner,
            self.ctx.fs,
            &probe,
            None,
        ) {
            crate::model::HeaderProbe::Valid(h) => h,
            _ => return Ok(Some(form_error(form, "could not read a valid LUKS header"))),
        };
        let removal = crate::actions::removal_from_token(&live, token_id);
        if !live.tokens.iter().any(|t| t.id == token_id) {
            return Ok(Some(form_error(
                form,
                format!("token {token_id} no longer exists"),
            )));
        }
        let mut expected_slots = slots.clone();
        expected_slots.sort();
        expected_slots.dedup();
        let mut expected_kept = kept_slots.clone();
        expected_kept.sort_by_key(|(id, _)| *id);
        for (_, toks) in &mut expected_kept {
            toks.sort();
            toks.dedup();
        }
        if removal.slots_to_remove != expected_slots || removal.kept_slots != expected_kept {
            return Ok(Some(form_error(
                form,
                "the token/slot mapping changed; please retry",
            )));
        }

        let backup = PathBuf::from(form.value_by_label("header backup path").trim());
        if backup.as_os_str().is_empty() {
            return Ok(Some(form_error(form, "header backup path is required")));
        }

        let kept_line = if removal.kept_slots.is_empty() {
            String::new()
        } else {
            let names = removal
                .kept_slots
                .iter()
                .map(|(slot, other_tokens)| {
                    let others = other_tokens
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("slot {slot} (also used by token {others})")
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("\nkeep: {names}")
        };

        // Compound case: token + slots that only it unlocks.
        if !removal.slots_to_remove.is_empty() {
            if crate::actions::removal_guard_refuses(&live, &removal) {
                return Ok(Some(form_error(
                    form,
                    "this would leave no usable key slot",
                )));
            }
            let source = form.value_by_label("source").to_string();
            let is_hardware = crate::app::key_source::is_hardware_source(&source);
            let (unlock, secrets): (
                crate::actions::enroll::UnlockSource,
                Vec<std::sync::Arc<SecretFile>>,
            ) = if is_hardware {
                let label = if source == "fido2" {
                    "fido2 device"
                } else {
                    "tpm2 device"
                };
                let dev = form.value_by_label(label).trim().to_string();
                if dev.is_empty() {
                    return Ok(Some(form_error(form, format!("{label} is required"))));
                }
                if !crate::actions::enroll::is_valid_device_path(&dev) {
                    return Ok(Some(form_error(
                        form,
                        format!(
                            "{label} must be 'auto' or an absolute path with no whitespace/commas"
                        ),
                    )));
                }
                let unlock = if source == "fido2" {
                    crate::actions::enroll::UnlockSource::Fido2 { device: dev }
                } else {
                    crate::actions::enroll::UnlockSource::Tpm2 { device: dev }
                };
                (unlock, Vec::new())
            } else {
                let (key, secret) =
                    match key_input(&form, &source, "").and_then(KeyInput::into_key_file) {
                        Ok(key) => key,
                        Err(msg) => return Ok(Some(form_error(form, msg))),
                    };
                (
                    crate::actions::enroll::UnlockSource::KeyFile(key),
                    secret.into_iter().collect(),
                )
            };
            let export =
                actions::available_header_backup_path(&self.token_export_base(&device, token_id));
            let token_label = format!("token {token_id}");
            let slot_list = removal
                .slots_to_remove
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let text = format!(
                "Remove {token_label} and keyslot(s) {slot_list}?{kept_line}\n\nbackup: {}\nexport: {}\n\nThis removes the token and the slot(s) only it unlocks. A token and its keyslot cannot be used separately.\nType 'REMOVE TOKEN {token_id} SLOT {slot_list}' to confirm.",
                backup.display(),
                export.display(),
            );
            let confirm_token = format!("REMOVE TOKEN {token_id} SLOT {slot_list}");
            return Ok(Some(Screen::Confirm {
                title: format!("Remove token {token_id} + slot(s)"),
                text,
                typed: String::new(),
                action: ConfirmAction::RemoveUnlockPath {
                    device: target,
                    slots: removal.slots_to_remove.clone(),
                    token_ids: vec![token_id],
                    backup,
                    exports: vec![(token_id, export)],
                    unlock,
                    secrets,
                    header,
                    token: confirm_token,
                },
            }));
        }

        // Token-only removal (no slots removed).
        let expected = format!("REMOVE TOKEN {token_id}");
        if form.value_by_label("confirmation").trim() != expected {
            return Ok(Some(form_error(
                form,
                format!("type '{expected}' to confirm"),
            )));
        }
        let export =
            actions::available_header_backup_path(&self.token_export_base(&device, token_id));
        let runner = self.ctx.runner;
        let run_target = target.clone();
        let run_probe = probe.clone();
        let run_header = header.clone();
        let run_backup = backup.clone();
        let run_export = export.clone();
        let result = self.run_animated("Removing token...", move || -> Result<String> {
            let backup_output = actions::run_header_backup_with_header(
                runner,
                &run_target,
                &run_backup,
                &run_header,
            )?;
            if !backup_output.success {
                anyhow::bail!("header backup failed; token was not removed");
            }
            let check = actions::verify_header_backup(runner, &run_probe, &run_backup);
            if check.verdict != crate::model::HeaderBackupVerdict::Match {
                anyhow::bail!(
                    "backup verification failed ({}); token was not removed",
                    actions::summarize_backup_check(&check)
                );
            }
            let export_output =
                actions::token_export_plan_with_header(&run_target, token_id, &run_header)
                    .run(runner);
            if !export_output.success {
                anyhow::bail!(
                    "token export failed ({}); token was not removed",
                    export_output.stderr.trim()
                );
            }
            actions::write_token_export(&run_export, export_output.stdout.trim())?;
            let remove_output =
                actions::token_remove_plan_with_header(&run_target, token_id, &run_header)
                    .run(runner);
            if !remove_output.success {
                anyhow::bail!(
                    "token removal failed ({}); the header backup is at {}",
                    remove_output.stderr.trim(),
                    run_backup.display()
                );
            }
            Ok(format!(
                "backup: {}\nexport: {}",
                run_backup.display(),
                run_export.display()
            ))
        });
        match result {
            Ok(details) => {
                self.refresh();
                self.invalidate_inspect_cache(Some(&device));
                let probe2 = header.probe_target(&target).into_owned();
                if probe2 != device {
                    self.invalidate_inspect_cache(Some(&probe2));
                }
                let kept_msg = if removal.kept_slots.is_empty() {
                    "its keyslot is unchanged.".to_string()
                } else {
                    let names = removal
                        .kept_slots
                        .iter()
                        .map(|(slot, _)| format!("slot {slot}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("its keyslot(s) stay: {names}.")
                };
                Ok(Some(self.message(
                    "token removed",
                    format!("token {token_id} removed; {kept_msg}\n{details}"),
                )))
            }
            Err(err) => Ok(Some(self.message("token removal failed", err.to_string()))),
        }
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
        let header = match self.header_source_for(&device) {
            Ok(header) => header,
            Err(err) => return Ok(Some(form_error(form, err.to_string()))),
        };
        let device = self.resolve_header_device(&device);
        Ok(Some(Screen::Confirm {
            title: "Wipe keys".into(),
            text: format!(
                "This erases ALL key slots on {device}.\n\
                         The data stays but becomes unreadable without a header backup.\n\
                         Type 'WIPE' to confirm."
            ),
            typed: String::new(),
            action: ConfirmAction::Wipe { device, header },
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
        let mut plan = match actions::label_plan(&container, &change) {
            Ok(plan) => plan,
            Err(err) => {
                return Ok(Some(form_error(form, err.to_string())));
            }
        };
        self.header_source_for(&device)?.apply(&mut plan);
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
        mut form: Form,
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
        if let Some(header_path) = options.iter().find_map(|o| o.strip_prefix("header=")) {
            if let Err(msg) = validate_crypttab_field("header", header_path, false) {
                return Ok(Some(form_error(form, msg)));
            }
            if !std::path::Path::new(header_path).is_absolute() {
                return Ok(Some(form_error(
                    form,
                    "header= must be an absolute path".to_string(),
                )));
            }
            let warnings = self.header_option_warnings(header_path);
            if !warnings.is_empty() && !form.warning_confirmed {
                form.warning_confirmed = true;
                form.error = Some(format!(
                    "warning: {}. Press Enter again to accept.",
                    warnings.join("; ")
                ));
                return Ok(Some(Screen::Form(form)));
            }
        }

        if create_keyfile {
            if name.is_empty() {
                return Ok(Some(form_error(form, "name is required")));
            }
            if device.is_empty() {
                return Ok(Some(form_error(form, "device is required")));
            }

            let keyfile = if keyfile_disabled(&keyfile_raw) {
                available_generated_keyfile_path_in(&self.settings.keyfile_dir, &name)
            } else {
                PathBuf::from(&keyfile_raw)
            };
            let existing_source = form.value_by_label("existing source").to_string();
            let (authorize, secrets): (
                crate::app::confirm::AddKeyAuthorize,
                Vec<std::sync::Arc<SecretFile>>,
            ) = if crate::app::key_source::is_hardware_source(&existing_source) {
                (
                    crate::app::confirm::AddKeyAuthorize::Token(
                        self.token_authorize_for(&existing_source),
                    ),
                    Vec::new(),
                )
            } else {
                let (existing_key, secret) = match key_input(&form, &existing_source, "existing ")
                    .and_then(KeyInput::into_key_file)
                {
                    Ok(key) => key,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                (
                    crate::app::confirm::AddKeyAuthorize::KeyFile(existing_key),
                    secret.into_iter().collect(),
                )
            };

            // The keyslot lives on the container device; a bare mapping name
            // must be resolved to its backing device first.
            let keyslot_device =
                actions::resolve_target_device(&self.ctx, &device).unwrap_or_else(|_| {
                    crate::crypttab::resolve_device_spec(self.ctx.runner, self.ctx.fs, &device)
                });
            let pending_entry = crate::model::CrypttabEntry {
                name: name.clone(),
                device: device.clone(),
                keyfile: keyfile_raw.clone(),
                options: options.clone(),
            };
            let header = match actions::HeaderSource::from_entry(&pending_entry) {
                Ok(header) => header,
                Err(err) => return Ok(Some(form_error(form, err.to_string()))),
            };
            if let Some(path) = &header.detached {
                let path = path.to_string_lossy();
                if !self.ctx.fs.path_exists(&path) {
                    return Ok(Some(form_error(
                        form,
                        format!(
                            "detached header {path} is missing; refusing to add a key slot to it"
                        ),
                    )));
                }
            }
            let is_hardware = crate::app::key_source::is_hardware_source(&existing_source);
            let source_description = if is_hardware {
                "hardware token (token-only)"
            } else if is_key_file_source(&existing_source) {
                "existing key file"
            } else {
                "existing passphrase"
            };
            let mut confirmation_text = format!(
                "Generate random keyfile: {}\n\
                         Add new LUKS key slot on: {}\n\
                         Link crypttab key file for '{name}': {}\n\
                         Authorize with: {source_description}",
                keyfile.display(),
                keyslot_device,
                keyfile.display(),
            );
            if let Some(path) = &header.detached {
                confirmation_text.push_str(&format!("\nDetached header: {}", path.display()));
            }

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
                    authorize,
                    secrets,
                    header,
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

    fn submit_settings_private_dir(
        &mut self,
        mut form: Form,
        apply: impl FnOnce(&mut Self, PathBuf),
    ) -> Result<Option<Screen>> {
        let raw = form.value(0).trim();
        let normalized = match crate::app::settings::normalize_private_dir(raw) {
            Ok(path) => path,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        let warnings = match crate::app::settings::private_dir_check(&normalized, self.ctx.fs) {
            Ok(warnings) => warnings,
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };

        if !form.warning_confirmed && !warnings.is_empty() {
            form.warning_confirmed = true;
            form.error = Some(format!(
                "warning: {}. Press Enter again to accept.",
                warnings.join("; ")
            ));
            return Ok(Some(Screen::Form(form)));
        }

        apply(self, normalized);
        Ok(Some(Screen::Back))
    }

    pub(in crate::app) fn submit_settings_key_dir(&mut self, form: Form) -> Result<Option<Screen>> {
        self.submit_settings_private_dir(form, |app, path| app.settings.keyfile_dir = path)
    }

    pub(in crate::app) fn submit_settings_backup_dir(
        &mut self,
        form: Form,
    ) -> Result<Option<Screen>> {
        self.submit_settings_private_dir(form, |app, path| {
            app.settings.backup_dir = path.clone();
            app.ctx.backup_dir = path;
            app.invalidate_inspect_cache(None);
        })
    }

    pub(in crate::app) fn submit_format_pick_file(
        &mut self,
        form: Form,
        state: Box<FormatState>,
    ) -> Result<Option<Screen>> {
        let path = form.value_by_label("file path").trim().to_string();
        if path.is_empty() {
            return Ok(Some(form_error(form, "file path is required")));
        }
        let p = PathBuf::from(&path);
        let metadata = match std::fs::metadata(&p) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if self.ctx.fs.is_regular_file(&path) || self.ctx.fs.path_exists(&path) {
                    // Known only to the filesystem probe (test doubles):
                    // treat it like a picked existing file.
                    let size_bytes = self.ctx.fs.file_size(&path);
                    let row = crate::app::format::TargetRow {
                        target: crate::app::format::FormatTarget::File {
                            path: p.clone(),
                            exists: true,
                            size_bytes,
                        },
                        size: size_bytes.map(human_bytes),
                        identity: None,
                        warnings: Vec::new(),
                        probed: false,
                        pkname: None,
                    };
                    return self.finish_format_pick(state, row);
                }
                // Missing file: a pending creation. The options form asks
                // for a size and the file is created after confirmation.
                let row = crate::app::format::TargetRow {
                    target: crate::app::format::FormatTarget::File {
                        path: p.clone(),
                        exists: false,
                        size_bytes: None,
                    },
                    size: None,
                    identity: None,
                    warnings: Vec::new(),
                    probed: false,
                    pkname: None,
                };
                return self.finish_format_pick(state, row);
            }
            Err(err) => {
                return Ok(Some(form_error(
                    form,
                    format!("cannot read {}: {err}", p.display()),
                )));
            }
        };
        if !metadata.is_file() {
            return Ok(Some(form_error(
                form,
                format!("{} is not a regular file", p.display()),
            )));
        }
        let size_bytes = Some(metadata.len());
        let size = size_bytes.map(human_bytes);
        // Replace or add file target row (keep picker row at end).
        let row = crate::app::format::TargetRow {
            target: crate::app::format::FormatTarget::File {
                path: p.clone(),
                exists: true,
                size_bytes,
            },
            size,
            identity: None,
            warnings: Vec::new(),
            probed: false,
            pkname: None,
        };
        self.finish_format_pick(state, row)
    }

    fn finish_format_pick(
        &mut self,
        mut state: Box<FormatState>,
        row: crate::app::format::TargetRow,
    ) -> Result<Option<Screen>> {
        let p = row.target.display_path();
        if let Some(pos) = state.targets.iter().position(|r| {
            matches!(&r.target, crate::app::format::FormatTarget::File { path: fp, .. } if !fp.as_os_str().is_empty() && fp.display().to_string() == p)
        }) {
            state.targets[pos] = row;
            state.selected = pos;
        } else {
            let insert_at = state.targets.len().saturating_sub(1);
            state.targets.insert(insert_at, row);
            state.selected = insert_at;
        }
        state.error = None;
        self.sync_format_target(&mut state);
        // The picker was opened from the target list and replaces it: drop
        // the stale copy below so Esc from the updated list leaves the wizard.
        if matches!(self.back_stack.last(), Some(Screen::Format(_))) {
            self.back_stack.pop();
        }
        Ok(Some(Screen::Replace(Box::new(Screen::Format(*state)))))
    }

    pub(in crate::app) fn submit_add_file_pick(&mut self, form: Form) -> Result<Option<Screen>> {
        let path = form.value_by_label("file path").trim().to_string();
        if path.is_empty() {
            return Ok(Some(form_error(form, "file path is required")));
        }
        let p = PathBuf::from(&path);
        match std::fs::metadata(&p) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Ok(Some(form_error(
                        form,
                        format!("{} is not a regular file", p.display()),
                    )));
                }
            }
            Err(err) => {
                if self.ctx.fs.is_regular_file(&path) {
                    // Known to the filesystem probe (test doubles).
                } else if err.kind() == std::io::ErrorKind::NotFound {
                    return Ok(Some(form_error(form, format!("{path} does not exist"))));
                } else {
                    return Ok(Some(form_error(
                        form,
                        format!("cannot read {}: {err}", p.display()),
                    )));
                }
            }
        }
        let header = probe_added_file(self.ctx.runner, self.ctx.fs, &path);
        if let Some(index) =
            crate::app::listed_file_index(self.ctx.fs, &self.devices, &path, &header)
        {
            let existing = &self.devices[index];
            let label = existing.display_name();
            let label = if label == "-" {
                existing.key.as_str()
            } else {
                label
            };
            return Ok(Some(self.message(
                "already listed",
                format!("{path} is already listed as {label}"),
            )));
        }
        let recognized = !matches!(
            header,
            crate::model::HeaderProbe::Invalid | crate::model::HeaderProbe::Na
        );
        let (choices, note) = if recognized {
            (
                vec![
                    "session only".to_string(),
                    "add to crypttab".to_string(),
                    "cancel".to_string(),
                ],
                format!(
                    "{path}: {} header recognized. Add it to the list?",
                    header.label()
                ),
            )
        } else {
            (
                vec![
                    "format file".to_string(),
                    "session only".to_string(),
                    "cancel".to_string(),
                ],
                format!(
                    "{path}: no recognizable header found. Format it as a new LUKS container, or add it anyway."
                ),
            )
        };
        let mut form = Form::new(
            "Add file container",
            FormPurpose::AddFileChoice { path: p, header },
            vec![FormField::choice("action", choices, 0)],
        );
        form.note = Some(note);
        Ok(Some(Screen::Form(form)))
    }

    pub(in crate::app) fn submit_add_file_choice(
        &mut self,
        form: Form,
        path: PathBuf,
        header: crate::model::HeaderProbe,
    ) -> Result<Option<Screen>> {
        let action = form.value_by_label("action").trim().to_string();
        match action.as_str() {
            "cancel" => Ok(Some(Screen::Back)),
            "session only" => {
                let device = self.session_device_for_file(&path, header);
                self.devices.push(device);
                crate::naming::assign_display_names(&mut self.devices);
                let index = self.devices.len() - 1;
                self.select_device_index(index);
                self.back_stack.clear();
                self.set_status(
                    StatusKind::Success,
                    format!("added {} (temporary, not in crypttab)", path.display()),
                    None,
                );
                Ok(Some(Screen::Main))
            }
            "format file" => {
                let Some(Screen::Format(mut state)) = self.format_screen()? else {
                    return Ok(Some(
                        self.message("format", "could not open the format wizard"),
                    ));
                };
                let path_str = path.display().to_string();
                let size_bytes = self
                    .ctx
                    .fs
                    .file_size(&path_str)
                    .or_else(|| std::fs::metadata(&path).ok().map(|meta| meta.len()));
                let row = crate::app::format::TargetRow {
                    target: crate::app::format::FormatTarget::File {
                        path: path.clone(),
                        exists: true,
                        size_bytes,
                    },
                    size: size_bytes.map(actions::format_container_size),
                    identity: None,
                    warnings: Vec::new(),
                    probed: false,
                    pkname: None,
                };
                let insert_at = state.targets.len().saturating_sub(1);
                state.targets.insert(insert_at, row);
                state.selected = insert_at;
                self.sync_format_target(&mut state);
                Ok(Some(Screen::Format(state)))
            }
            "add to crypttab" => Ok(Some(self.add_file_crypttab_form(&path, &header))),
            _ => Ok(Some(form_error(form, format!("unknown action '{action}'")))),
        }
    }

    pub(in crate::app) fn submit_add_file_crypttab(
        &mut self,
        mut form: Form,
    ) -> Result<Option<Screen>> {
        let name = form.value_by_label("name").trim().to_string();
        let device = form.value_by_label("device").trim().to_string();
        let keyfile_raw = form.value_by_label("key file").trim().to_string();
        let options_raw = form.value_by_label("options").trim().to_string();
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
            Err(msg) => return Ok(Some(form_error(form, msg))),
        };
        if let Some(header_path) = options.iter().find_map(|o| o.strip_prefix("header=")) {
            if let Err(msg) = validate_crypttab_field("header", header_path, false) {
                return Ok(Some(form_error(form, msg)));
            }
            if !std::path::Path::new(header_path).is_absolute() {
                return Ok(Some(form_error(
                    form,
                    "header= must be an absolute path".to_string(),
                )));
            }
            let warnings = self.header_option_warnings(header_path);
            if !warnings.is_empty() && !form.warning_confirmed {
                form.warning_confirmed = true;
                form.error = Some(format!(
                    "warning: {}. Press Enter again to accept.",
                    warnings.join("; ")
                ));
                return Ok(Some(Screen::Form(form)));
            }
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
        if doc.find(&name).is_some() {
            return Ok(Some(form_error(
                form,
                format!("crypttab entry '{name}' already exists; choose a different name"),
            )));
        }
        let entry_name = name.clone();
        doc.upsert(crate::model::CrypttabEntry {
            name,
            device,
            keyfile: keyfile_raw,
            options,
        });
        if let Err(err) = doc.save_with_backup(&self.ctx.crypttab_path, &self.ctx.backup_dir) {
            return Ok(Some(form_error(
                form,
                format!("cannot write {}: {err}", self.ctx.crypttab_path.display()),
            )));
        }
        self.crypttab_tab = None;
        self.back_stack.clear();
        self.refresh();
        if let Some(position) = self
            .devices
            .iter()
            .position(|device| device.name == entry_name || device.key == entry_name)
        {
            self.select_device_index(position);
        }
        self.set_status(
            StatusKind::Success,
            format!("added '{entry_name}' to crypttab"),
            None,
        );
        Ok(Some(Screen::Main))
    }

    /// Keep a formatted file represented in the list for this session.
    ///
    /// A crypttab or session row already representing the file is only
    /// selected; an open standalone mapping is upgraded to a session row so
    /// the file keeps its `TMP` identity after it is locked.
    pub(in crate::app) fn ensure_file_listed(
        &mut self,
        path: &std::path::Path,
        header_source: Option<&std::path::Path>,
    ) {
        let probe_path = header_source.unwrap_or(path).display().to_string();
        let header = probe_added_file(self.ctx.runner, self.ctx.fs, &probe_path);
        let path_str = path.display().to_string();
        match crate::app::listed_file_index(self.ctx.fs, &self.devices, &path_str, &header) {
            Some(index) => {
                if self.devices[index].source == crate::model::DeviceSource::Standalone {
                    self.devices[index] = self.session_device_for_file(path, header);
                }
                self.select_device_index(index);
            }
            None => {
                self.devices
                    .push(self.session_device_for_file(path, header));
                let index = self.devices.len() - 1;
                self.select_device_index(index);
            }
        }
        crate::naming::assign_display_names(&mut self.devices);
    }

    pub(in crate::app) fn session_device_for_file(
        &self,
        path: &std::path::Path,
        header: crate::model::HeaderProbe,
    ) -> crate::model::Device {
        use crate::model::{DeviceSource, LsblkInfo, LvmInfo, OpenState};
        let path_str = path.display().to_string();
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let size_bytes = fs
            .file_size(&path_str)
            .or_else(|| std::fs::metadata(path).ok().map(|meta| meta.len()));
        let canon = |candidate: &str| {
            fs.resolve_link(candidate)
                .unwrap_or_else(|| candidate.to_string())
        };
        let wanted = canon(&path_str);
        let loop_files = crate::backend::lsblk::loop_backing_files(runner);
        let mut mapper = None;
        for name in crate::backend::dmsetup::open_mappings(runner) {
            let status = crate::backend::cryptsetup::status(runner, &name);
            let file = status.loop_backing.clone().or_else(|| {
                status
                    .device
                    .as_deref()
                    .and_then(|device| loop_files.get(device).cloned())
            });
            if let Some(file) = file {
                if canon(&file) == wanted {
                    mapper = Some(name);
                    break;
                }
            }
        }
        let open = if mapper.is_some() {
            OpenState::Opened
        } else {
            OpenState::Closed
        };
        let uid = match &header {
            crate::model::HeaderProbe::Valid(header) => Some(header.uuid.clone()),
            crate::model::HeaderProbe::Bitlk(header) => header.guid.clone(),
            _ => None,
        }
        .filter(|uuid| !uuid.is_empty());
        let format = header.format();
        let (mounts, fs_info) = match &mapper {
            Some(mapper) if fs.is_mapper_present(mapper) => {
                let source = format!("/dev/mapper/{mapper}");
                let inv = crate::backend::findmnt_df::MountInventory::scan(runner, fs);
                let mounts = if let Some(devno) =
                    crate::backend::findmnt_df::mapper_devno(&inv.graph, fs, mapper)
                {
                    inv.under(
                        runner,
                        &[devno],
                        crate::backend::findmnt_df::DfRequest::None,
                    )
                } else {
                    Vec::new()
                };
                (mounts, crate::backend::lsblk::fs_identity(runner, &source))
            }
            _ => (Vec::new(), None),
        };
        let mut device = crate::model::Device {
            stack: Vec::new(),
            key: mapper.clone().unwrap_or_else(|| path_str.clone()),
            name: mapper.clone().unwrap_or_else(|| "-".to_string()),
            display: None,
            source: DeviceSource::Session,
            container: Some(path_str.clone()),
            device_path: Some(path_str),
            crypttab: None,
            mapper,
            open,
            header,
            format,
            uid,
            backing: size_bytes.map(|bytes| LsblkInfo {
                size: Some(actions::format_container_size(bytes)),
                ..Default::default()
            }),
            fs: fs_info,
            mounts,
            lvm: LvmInfo::None,
            warnings: Vec::new(),
        };
        device.warnings = crate::model::compute_warnings_with_keyfile_status(&device, None, None);
        device
    }

    pub(in crate::app) fn submit_format_options(
        &mut self,
        mut form: Form,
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

        // Pending creations carry their parsed size to the confirmation;
        // invalid sizes are form errors and nothing is created.
        let pending_creation = matches!(
            &state.target,
            Some(crate::app::format::FormatTarget::File { path, exists: false, .. })
                if !path.as_os_str().is_empty()
        );
        let create_file_size: Option<u64> = if pending_creation {
            match actions::parse_container_size(form.value_by_label("size")) {
                Ok(bytes) => Some(bytes),
                Err(msg) => return Ok(Some(form_error(form, msg))),
            }
        } else {
            None
        };

        // A pending creation under a missing parent directory can never
        // succeed, so it is a hard form error here rather than an
        // overridable guard reason on the confirmation screen.
        if pending_creation {
            if let Some(path) = match &state.target {
                Some(crate::app::format::FormatTarget::File { path, .. }) => Some(path.clone()),
                _ => None,
            } {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let parent_str = parent.display().to_string();
                    if !parent.exists() && !self.ctx.fs.path_exists(&parent_str) {
                        return Ok(Some(form_error(
                            form,
                            format!("parent directory {} does not exist", parent.display()),
                        )));
                    }
                }
            }
        }

        let detached_header = form
            .value_by_label("detached header (optional)")
            .trim()
            .to_string();
        state.options.header_path = if detached_header.is_empty() {
            None
        } else {
            let header_path = PathBuf::from(&detached_header);
            if !header_path.is_absolute() {
                return Ok(Some(form_error(
                    form,
                    "detached header must be an absolute path".to_string(),
                )));
            }
            if detached_header.chars().any(char::is_control) {
                return Ok(Some(form_error(
                    form,
                    "detached header path must not contain control characters".to_string(),
                )));
            }
            if std::fs::symlink_metadata(&header_path).is_ok() {
                return Ok(Some(form_error(
                    form,
                    format!(
                        "detached header {} already exists (or is a symlink); refusing to overwrite",
                        detached_header
                    ),
                )));
            }
            Some(header_path)
        };

        let key_source = form.value_by_label("key source").to_string();
        match key_source.as_str() {
            FORMAT_KEY_SOURCE_CREATE => {
                let path = form.value_by_label("new keyfile").trim();
                if path.is_empty() {
                    return Ok(Some(form_error(form, "new keyfile path is required")));
                }
                state.options.key_file = Some(PathBuf::from(path));
                state.options.create_key_file = true;
            }
            FORMAT_KEY_SOURCE_PASSPHRASE => {
                // Validate only: extraction and zeroizing happen after the
                // label and advanced fields pass, so a validation error
                // returns the live form with the passphrase intact to retry.
                let p1 = form.value_by_label("passphrase");
                let p2 = form.value_by_label("repeat passphrase");
                if p1.is_empty() {
                    return Ok(Some(form_error(form, "passphrase is required")));
                }
                if p1 != p2 {
                    return Ok(Some(form_error(form, "passphrases do not match")));
                }
                state.options.key_file = None;
                state.options.create_key_file = false;
            }
            _ => {
                let path = form.value_by_label("key file").trim().to_string();
                if path.is_empty() {
                    return Ok(Some(form_error(form, "key file path is required")));
                }
                let key_path = PathBuf::from(&path);
                // Fail here, before the destructive token, when the typed
                // key file cannot be there at all. Real metadata wins; the
                // trait probe covers test doubles.
                let keyfile_ok = match std::fs::metadata(&key_path) {
                    Ok(meta) => meta.is_file(),
                    Err(_) => self.ctx.fs.is_regular_file(&path) || self.ctx.fs.path_exists(&path),
                };
                if !keyfile_ok {
                    return Ok(Some(form_error(
                        form,
                        format!("key file {path} does not exist or is not a regular file"),
                    )));
                }
                state.options.key_file = Some(key_path);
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

        let advanced = form.value_by_label("advanced options") == ADVANCED_OPTIONS_YES;
        let pbkdf_mode = form.value_by_label("pbkdf").to_string();
        let passphrase: Option<SecretBytes> = if advanced {
            // The visible advanced fields are authoritative: they win over a
            // "recommended" benchmark selection.
            if version == LuksVersion::Luks2 {
                let memory_kib = match parse_positive_u64(
                    form.value_by_label("memory (KiB)"),
                    "memory (KiB)",
                    1_048_576,
                ) {
                    Ok(v) => v,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                let iter_time_ms = match parse_positive_u64(
                    form.value_by_label("time cost (ms)"),
                    "time cost (ms)",
                    2000,
                ) {
                    Ok(v) => v,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                let threads = match parse_positive_u32(
                    form.value_by_label("parallel threads"),
                    "parallel threads",
                    4,
                ) {
                    Ok(v) => v,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                state.options.pbkdf = FormatPbkdf::Argon2id {
                    memory_kib,
                    iter_time_ms,
                    threads,
                };
            } else {
                let iterations = match parse_positive_u64(
                    form.value_by_label("PBKDF2 iterations"),
                    "PBKDF2 iterations",
                    100_000,
                ) {
                    Ok(v) => v,
                    Err(msg) => return Ok(Some(form_error(form, msg))),
                };
                state.options.pbkdf = FormatPbkdf::Pbkdf2 { iterations };
            }
            let cipher = form.value_by_label("cipher").trim();
            if cipher.is_empty() {
                return Ok(Some(form_error(form, "cipher is required")));
            }
            state.options.cipher = cipher.to_string();
            let key_size = match parse_positive_u32(
                form.value_by_label("key size (bits)"),
                "key size (bits)",
                state.options.key_size,
            ) {
                Ok(v) => v,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            };
            state.options.key_size = key_size;
            if version == LuksVersion::Luks2 {
                let subsystem = form.value_by_label("subsystem").trim().to_string();
                if let Err(err) = actions::validate_label_value("subsystem", &subsystem) {
                    return Ok(Some(form_error(form, err)));
                }
                state.options.subsystem = (!subsystem.is_empty()).then_some(subsystem);
            }
            extract_format_passphrase(&mut form, &key_source)
        } else if pbkdf_mode == FORMAT_PBKDF_RECOMMENDED {
            // The benchmark needs no secret, so it runs before extraction:
            // a benchmark failure returns the live form with the typed
            // passphrase intact for a retry.
            if state.recommendation.is_none() || state.benchmark.is_none() {
                let runner = self.ctx.runner;
                let out = self.run_animated("Benchmarking...", move || {
                    runner.run("cryptsetup", &["benchmark"])
                });
                if out.success {
                    let bench = benchmark::parse(&out.stdout);
                    let rec = match version {
                        LuksVersion::Luks2 => bench.argon2id.as_ref().map(|argon| {
                            benchmark::recommend_argon2id(
                                argon,
                                self.settings.target_unlock_secs,
                                None,
                                None,
                            )
                        }),
                        LuksVersion::Luks1 => {
                            bench.pbkdf2_sha512.or(bench.pbkdf2_sha256).map(|iters| {
                                benchmark::recommend_pbkdf2(iters, self.settings.target_unlock_secs)
                            })
                        }
                    };
                    state.benchmark = Some(bench);
                    state.recommendation = rec;
                } else {
                    return Ok(Some(form_error(form, "cryptsetup benchmark failed")));
                }
            }
            self.sync_format_options_from_recommendation(&mut state);
            extract_format_passphrase(&mut form, &key_source)
        } else {
            // manual defaults already set by defaults()
            extract_format_passphrase(&mut form, &key_source)
        };

        self.finish_format_to_confirm(*state, passphrase, create_file_size)
    }

    fn finish_format_to_confirm(
        &mut self,
        state: FormatState,
        passphrase: Option<SecretBytes>,
        create_file_size: Option<u64>,
    ) -> Result<Option<Screen>> {
        let Some(target) = state.target.clone() else {
            return Ok(Some(self.message("format", "no target selected")));
        };
        if state.options.device.is_empty() {
            return Ok(Some(self.message("format", "no target selected")));
        }
        let options = state.options.clone();

        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        if create_file_size.is_some() {
            if let crate::app::format::FormatTarget::File { path, .. } = &target {
                let exists_now = std::fs::symlink_metadata(path).is_ok()
                    || fs.path_exists(&path.display().to_string())
                    || fs.is_regular_file(&path.display().to_string());
                if exists_now {
                    return Ok(Some(self.message(
                        "format",
                        format!(
                            "{} already exists; refusing to create a new container over it",
                            path.display()
                        ),
                    )));
                }
            }
        }

        // Build preview plan
        let plan = if let Some(bytes) = &passphrase {
            actions::format_plan_with_passphrase(&options, bytes.as_slice())
        } else {
            actions::format_plan(&options)
        };

        let child_paths = match &target {
            crate::app::format::FormatTarget::Block {
                path,
                kind: crate::app::format::BlockKind::Disk,
            } => crate::app::format::disk_child_paths(path, &state.targets),
            _ => Vec::new(),
        };
        let guard_reasons =
            crate::app::format::format_target_guard_reasons(runner, fs, &target, &child_paths);

        let mut text = String::new();
        let selected_row = state.targets.iter().find(|r| r.target == target);
        let size = selected_row.and_then(|r| r.size.clone());
        let identity = selected_row.and_then(|r| r.identity.clone());
        text.push_str(&format!(
            "Target: {} ({})\n",
            target.display_path(),
            target.kind_label()
        ));
        if let Some(size) = size {
            text.push_str(&format!("Size: {size}\n"));
        }
        if let Some(identity) = identity {
            text.push_str(&format!("Identity: {identity}\n"));
        }
        if let Some(bytes) = create_file_size {
            text.push_str(&format!(
                "Will create: {} ({}, {bytes} bytes)\n",
                target.display_path(),
                actions::format_container_size(bytes)
            ));
            if let crate::app::format::FormatTarget::File { path, .. } = &target {
                for warning in actions::container_parent_warnings(path) {
                    text.push_str(&format!("⚠ {warning}\n"));
                }
            }
        }
        if let crate::app::format::FormatTarget::Block {
            kind: crate::app::format::BlockKind::Disk,
            ..
        } = &target
        {
            for child in &child_paths {
                let row = state.targets.iter().find(|r| {
                    matches!(&r.target, crate::app::format::FormatTarget::Block { path, .. } if path == child)
                });
                let child_size = row
                    .and_then(|row| row.size.clone())
                    .unwrap_or_else(|| "?".into());
                let probed = crate::backend::lsblk::fs_identity(runner, child).map(|info| {
                    let mut parts = vec![info.fstype];
                    if let Some(label) = info.label.filter(|value| !value.is_empty()) {
                        parts.push(format!("label={label}"));
                    }
                    if let Some(uuid) = info.uuid.filter(|value| !value.is_empty()) {
                        parts.push(format!("uuid={uuid}"));
                    }
                    parts.join(" ")
                });
                let child_ident = probed
                    .or_else(|| row.and_then(|row| row.identity.clone()))
                    .unwrap_or_default();
                if child_ident.is_empty() {
                    text.push_str(&format!("  contains {child}  {child_size}\n"));
                } else {
                    text.push_str(&format!(
                        "  contains {child}  {child_size}  {child_ident}\n"
                    ));
                }
            }
        }
        for reason in &guard_reasons {
            text.push_str(&format!("⚠ {reason}\n"));
        }
        // Creating a new container file overwrites nothing, so it needs
        // no destructive warning and no typed token: Enter confirms. A pending
        // creation that picked up guard reasons keeps the typed token so the
        // confirmation is never presented as a silent clean create.
        let pending_creation = create_file_size.is_some();
        let clean_creation = pending_creation && guard_reasons.is_empty();
        let expected_token = if clean_creation {
            None
        } else if guard_reasons.is_empty() {
            Some("FORMAT".to_string())
        } else {
            Some(crate::app::format::guard_confirmation_token(&target))
        };
        if !pending_creation {
            text.push_str("This DESTROYS every header and key slot on the target.\n");
        }
        text.push_str(&format!("{}\n", plan.shell_line()));
        if let Some(token) = &expected_token {
            if guard_reasons.is_empty() {
                text.push_str("Type 'FORMAT' to confirm.");
            } else {
                text.push_str(&format!("Type '{token}' to confirm (override guards)."));
            }
        }

        Ok(Some(Screen::Confirm {
            title: if pending_creation {
                "Create new container".into()
            } else {
                "Format device".into()
            },
            text,
            typed: String::new(),
            action: ConfirmAction::Format {
                options,
                passphrase,
                target,
                create_file_size,
                expected_token,
                guard_reasons,
            },
        }))
    }

    pub(in crate::app) fn sync_format_options_from_recommendation(&self, state: &mut FormatState) {
        match (&state.recommendation, state.version) {
            (
                Some(benchmark::Recommendation::Argon2id {
                    memory_kib,
                    threads,
                    estimated_secs,
                    ..
                }),
                LuksVersion::Luks2,
            ) => {
                state.options.pbkdf = FormatPbkdf::Argon2id {
                    memory_kib: *memory_kib,
                    iter_time_ms: (*estimated_secs).max(1) * 1000,
                    threads: *threads,
                };
            }
            (Some(benchmark::Recommendation::Pbkdf2 { iterations, .. }), LuksVersion::Luks1) => {
                state.options.pbkdf = FormatPbkdf::Pbkdf2 {
                    iterations: *iterations,
                };
            }
            _ => {}
        }
    }

    pub(in crate::app) fn submit_format_post(
        &mut self,
        form: Form,
        options: FormatOptions,
        target: crate::app::format::FormatTarget,
    ) -> Result<Option<Screen>> {
        let open_now = form.value_by_label("open now") == "yes";
        let add_crypttab = form.value_by_label("add to crypttab") == "yes";
        let name = form.value_by_label("name").trim().to_string();
        let key_file = form.value_by_label("key file").trim().to_string();
        let options_str = form.value_by_label("options").trim().to_string();

        if add_crypttab || open_now {
            if name.is_empty() {
                return Ok(Some(form_error(form, "name is required")));
            }
            if let Err(msg) = validate_crypttab_field("name", &name, false) {
                return Ok(Some(form_error(form, msg)));
            }
        }

        let mut parsed_options = if options_str.is_empty() {
            vec!["luks".to_string()]
        } else {
            match parse_options_strict(&options_str) {
                Ok(opts) => opts,
                Err(msg) => return Ok(Some(form_error(form, msg))),
            }
        };
        if let Some(header) = &options.header_path {
            let expected = format!("header={}", header.display());
            match parsed_options.iter().position(|o| o.starts_with("header=")) {
                Some(index) if parsed_options[index] != expected => {
                    return Ok(Some(form_error(
                        form,
                        format!(
                        "options header= does not match the header that was formatted ({expected})"
                    ),
                    )))
                }
                Some(_) => {}
                None => parsed_options.push(expected),
            }
        }

        if add_crypttab && !key_file.is_empty() {
            if let Err(msg) = validate_crypttab_field("key file", &key_file, false) {
                return Ok(Some(form_error(form, msg)));
            }
        }

        let target_path = match &target {
            crate::app::format::FormatTarget::Block { path, .. } => path.clone(),
            crate::app::format::FormatTarget::File { path, .. } => path.display().to_string(),
        };

        // Prepare crypttab entry if requested.
        let mut crypttab_screen: Option<Screen> = None;
        if add_crypttab {
            let mut doc = match self.crypttab_doc_for_edit() {
                Ok(doc) => doc,
                Err(err) => {
                    return Ok(Some(form_error(
                        form,
                        format!("cannot read crypttab: {err}"),
                    )))
                }
            };
            if doc.find(&name).is_some() {
                return Ok(Some(form_error(
                    form,
                    format!("crypttab entry '{name}' already exists; choose a different name"),
                )));
            }
            let keyfile_val = if key_file.is_empty() {
                "-".to_string()
            } else {
                key_file.clone()
            };
            let entry_name = name.clone();
            doc.upsert(crate::model::CrypttabEntry {
                name: entry_name.clone(),
                device: target_path.clone(),
                keyfile: keyfile_val,
                options: parsed_options.clone(),
            });
            let selected = doc
                .entries()
                .iter()
                .position(|e| e.name == entry_name)
                .unwrap_or(0);
            crypttab_screen = Some(Screen::Crypttab {
                doc,
                selected,
                dirty: true,
            });
        }

        if open_now {
            // Use key file when present. If the volume was formatted with a
            // passphrase, the secret was not retained; route to the unlock form.
            if key_file.is_empty() {
                let unlock = self.unlock_form(target_path.clone());
                if let Some(ct) = crypttab_screen {
                    // Show crypttab editor; user can open after saving/review.
                    self.back_stack.clear();
                    self.set_status(
                        StatusKind::Info,
                        format!("formatted; review crypttab entry for '{name}' then unlock"),
                        None,
                    );
                    return Ok(Some(ct));
                }
                self.back_stack.clear();
                self.set_status(
                    StatusKind::Info,
                    "formatted; enter passphrase to unlock".to_string(),
                    None,
                );
                return Ok(Some(unlock));
            }

            let key_path = PathBuf::from(&key_file);
            // The post-format `name` is the mapping name of the immediate
            // open, matching what the crypttab entry (if any) will use.
            let open_res = actions::plan_manual_open_with_mapping_name(
                &self.ctx,
                &target_path,
                &name,
                Some(&key_path),
                None,
            );
            match open_res {
                Ok(mut plan) => {
                    if let Some(header) = &options.header_path {
                        crate::actions::HeaderSource {
                            detached: Some(header.clone()),
                        }
                        .apply(&mut plan);
                    }
                    let out = self.run_plan("Opening...", &plan);
                    self.refresh();
                    if !out.success {
                        // Keep a useful screen; do not lose post-format context.
                        let msg = command_message_text(&plan.shell_line(), &out);
                        if let Some(ct) = crypttab_screen {
                            self.set_status(
                                StatusKind::Info,
                                format!("open failed for '{name}'"),
                                Some(msg),
                            );
                            self.back_stack.clear();
                            return Ok(Some(ct));
                        }
                        let mut retry = Form::new(
                            "Format complete — next steps",
                            FormPurpose::FormatPost {
                                options: options.clone(),
                                target: target.clone(),
                            },
                            vec![
                                FormField::choice(
                                    "add to crypttab",
                                    vec!["no".into(), "yes".into()],
                                    if add_crypttab { 1 } else { 0 },
                                ),
                                FormField::text("name", name.clone()),
                                FormField::text("key file", key_file.clone())
                                    .with_browse(crate::picker::Browse::OpenFile)
                                    .with_browse_start(self.settings.keyfile_dir.clone()),
                                FormField::text("options", options_str.clone()),
                                FormField::choice(
                                    "open now",
                                    vec!["no".into(), "yes".into()],
                                    if open_now { 1 } else { 0 },
                                ),
                            ],
                        );
                        retry.error = Some(msg);
                        return Ok(Some(Screen::Form(retry)));
                    }
                    if let Some(ct) = crypttab_screen {
                        self.back_stack.clear();
                        self.set_status(
                            StatusKind::Success,
                            format!("formatted and opened '{name}'"),
                            Some(command_message_text(&plan.shell_line(), &out)),
                        );
                        return Ok(Some(ct));
                    }
                    self.back_stack.clear();
                    self.set_status(
                        StatusKind::Success,
                        format!("formatted and opened '{name}'"),
                        Some(command_message_text(&plan.shell_line(), &out)),
                    );
                    return Ok(Some(Screen::Main));
                }
                Err(err) => {
                    if let Some(ct) = crypttab_screen {
                        self.set_status(StatusKind::Info, format!("open failed: {err}"), None);
                        self.back_stack.clear();
                        return Ok(Some(ct));
                    }
                    return Ok(Some(self.message("open failed", err.to_string())));
                }
            }
        }

        if let Some(ct) = crypttab_screen {
            self.back_stack.clear();
            self.set_status(
                StatusKind::Success,
                "formatted; crypttab entry ready to review".to_string(),
                None,
            );
            return Ok(Some(ct));
        }

        self.back_stack.clear();
        self.set_status(StatusKind::Success, "format complete".to_string(), None);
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

    pub(in crate::app) fn matching_crypttab_entry_name(&self, device: &str) -> Option<String> {
        let mut names = self.matching_crypttab_entry_names(device);
        if names.len() == 1 {
            names.pop()
        } else {
            None
        }
    }

    pub(in crate::app) fn matching_crypttab_entry_names(&self, device: &str) -> Vec<String> {
        let resolved = self.resolve_header_device(device);
        let doc = match self.crypttab_doc_for_edit() {
            Ok(doc) => doc,
            Err(_) => return Vec::new(),
        };
        let resolved_spec =
            crate::crypttab::resolve_device_spec(self.ctx.runner, self.ctx.fs, &resolved);
        let device_spec =
            crate::crypttab::resolve_device_spec(self.ctx.runner, self.ctx.fs, device);
        doc.entries()
            .iter()
            .filter(|entry| {
                if entry.name == device {
                    return true;
                }
                if entry.device == resolved || entry.device == device {
                    return true;
                }
                let entry_spec = crate::crypttab::resolve_device_spec(
                    self.ctx.runner,
                    self.ctx.fs,
                    &entry.device,
                );
                entry_spec == resolved_spec || entry_spec == device_spec || entry_spec == resolved
            })
            .map(|entry| entry.name.clone())
            .collect()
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

/// Probe a picked file for the add flow. Falls back to a direct
/// `luksDump` when the filesystem probe cannot see the path (the
/// `detect_format` gate), so test doubles with real files still classify.
pub(in crate::app) fn probe_added_file(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    path: &str,
) -> crate::model::HeaderProbe {
    let probe = crate::backend::cryptsetup::detect_format(runner, fs, path, None);
    if probe != crate::model::HeaderProbe::Na {
        return probe;
    }
    let dump = crate::backend::cryptsetup::luks_dump(runner, path);
    if dump.success {
        return match crate::backend::cryptsetup::parse_luks_dump(&dump.stdout) {
            Some(header) => crate::model::HeaderProbe::Valid(header),
            None => crate::model::HeaderProbe::Invalid,
        };
    }
    crate::model::HeaderProbe::Invalid
}

fn human_bytes(bytes: u64) -> String {
    crate::actions::format_container_size(bytes)
}

/// Copy the passphrase out of the form and zeroize its secret fields.
/// Callers invoke this only after the label and advanced validations have
/// passed, so the secret survives those errors in the live form but never
/// enters a parked or back-stack copy.
fn extract_format_passphrase(form: &mut Form, key_source: &str) -> Option<SecretBytes> {
    let passphrase = if key_source == FORMAT_KEY_SOURCE_PASSPHRASE {
        Some(SecretBytes::new(
            form.value_by_label("passphrase").as_bytes().to_vec(),
        ))
    } else {
        None
    };
    form.zeroize_secrets();
    passphrase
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

fn parse_hardware_enroll_options(
    form: &Form,
    source: &str,
) -> Result<
    (
        crate::actions::enroll::HardwareEnrollOptions,
        Option<crate::app::form::SecretBytes>,
    ),
    String,
> {
    match source {
        SOURCE_FIDO2 => {
            let device = form.value_by_label("fido2 device").trim().to_string();
            if !crate::actions::enroll::is_valid_device_path(&device) {
                return Err(
                    "fido2 device must be 'auto' or an absolute /dev path with no whitespace"
                        .into(),
                );
            }
            let with_client_pin = form.value_by_label("fido2 client pin") == "yes";
            let with_user_presence = form.value_by_label("fido2 user presence") != "no";
            let with_user_verification = form.value_by_label("fido2 user verification") == "yes";
            let pin_value = form.value_by_label("fido2 pin");
            let pin = if with_client_pin {
                if !crate::actions::enroll::is_valid_pin(pin_value) {
                    return Err(
                        "fido2 pin is required when client pin is yes (no NUL/newlines)".into(),
                    );
                }
                Some(crate::app::form::SecretBytes::new(
                    pin_value.as_bytes().to_vec(),
                ))
            } else {
                if !pin_value.is_empty() {
                    return Err("fido2 pin must be empty when client pin is no".into());
                }
                None
            };
            Ok((
                crate::actions::enroll::HardwareEnrollOptions::Fido2(
                    crate::actions::enroll::Fido2EnrollOptions {
                        device,
                        with_client_pin,
                        with_user_presence,
                        with_user_verification,
                    },
                ),
                pin,
            ))
        }
        SOURCE_TPM2 => {
            let device = form.value_by_label("tpm2 device").trim().to_string();
            if !crate::actions::enroll::is_valid_device_path(&device) {
                return Err(
                    "tpm2 device must be 'auto' or an absolute /dev path with no whitespace".into(),
                );
            }
            let pcrs = form.value_by_label("tpm2 pcrs").trim().to_string();
            if !crate::actions::enroll::is_valid_pcrs(&pcrs) {
                return Err(
                    "tpm2 pcrs must not contain whitespace/control characters or start with '-'"
                        .into(),
                );
            }
            let with_pin = form.value_by_label("tpm2 pin") == "yes";
            let pin_value = form.value_by_label("tpm2 pin secret");
            let pin = if with_pin {
                if !crate::actions::enroll::is_valid_pin(pin_value) {
                    return Err("tpm2 pin is required when pin is yes (no NUL/newlines)".into());
                }
                Some(crate::app::form::SecretBytes::new(
                    pin_value.as_bytes().to_vec(),
                ))
            } else {
                if !pin_value.is_empty() {
                    return Err("tpm2 pin must be empty when pin is no".into());
                }
                None
            };
            Ok((
                crate::actions::enroll::HardwareEnrollOptions::Tpm2(
                    crate::actions::enroll::Tpm2EnrollOptions {
                        device,
                        pcrs,
                        with_pin,
                    },
                ),
                pin,
            ))
        }
        SOURCE_PKCS11 => {
            let uri = form.value_by_label("pkcs11 uri").trim().to_string();
            if uri.is_empty() {
                return Err("pkcs11 uri is required".into());
            }
            if uri.chars().any(|ch| ch.is_whitespace() || ch == '\0') {
                return Err("pkcs11 uri must not contain whitespace or NUL".into());
            }
            Ok((
                crate::actions::enroll::HardwareEnrollOptions::Pkcs11(
                    crate::actions::enroll::Pkcs11EnrollOptions { uri },
                ),
                None,
            ))
        }
        _ => Err("unsupported new key source".into()),
    }
}

fn parse_positive_u64(raw: &str, label: &str, default: u64) -> Result<u64, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(default);
    }
    let value: u64 = raw
        .parse()
        .map_err(|_| format!("{label} must be a positive number"))?;
    if value == 0 {
        return Err(format!("{label} must be greater than zero"));
    }
    Ok(value)
}

fn parse_positive_u32(raw: &str, label: &str, default: u32) -> Result<u32, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(default);
    }
    let value: u32 = raw
        .parse()
        .map_err(|_| format!("{label} must be a positive number"))?;
    if value == 0 {
        return Err(format!("{label} must be greater than zero"));
    }
    Ok(value)
}
