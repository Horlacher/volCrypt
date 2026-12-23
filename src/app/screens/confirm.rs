use super::*;

/// Whether a mount source/target path must be refused: anything that is
/// not an absolute path, or that could be read as a flag or carry
/// control characters into the mount invocation.
fn mount_path_refused(path: &str) -> bool {
    !path.starts_with('/')
        || path.starts_with('-')
        || path.chars().any(|c| c == '\0' || c.is_control())
}

impl<'a> App<'a> {
    pub(in crate::app) fn run_confirmed(
        &mut self,
        action: ConfirmAction,
        typed: &str,
    ) -> Result<Screen> {
        match action {
            ConfirmAction::ForceClose { mapping, force } => {
                self.confirm_force_close(mapping, force, typed)
            }
            ConfirmAction::Wipe { device, header } => self.confirm_wipe(device, header, typed),
            ConfirmAction::RestoreHeader {
                device,
                input,
                header,
            } => self.confirm_restore_header(device, input, header, typed),
            ConfirmAction::RepairHeader {
                device,
                backup,
                header,
            } => self.confirm_header_repair(device, backup, header, typed),
            ConfirmAction::ConvertToLuks2 {
                device,
                backup,
                key_file,
                secrets,
                entry,
                header,
            } => self
                .confirm_convert_to_luks2(device, backup, key_file, secrets, entry, header, typed),
            ConfirmAction::ConvertKeyPbkdf {
                device,
                slot,
                backup,
                pbkdf,
                key_file,
                secrets,
                token,
                header,
            } => self.confirm_convert_key(
                device, slot, backup, pbkdf, key_file, secrets, token, header, typed,
            ),
            ConfirmAction::RemoveUnlockPath {
                device,
                slots,
                token_ids,
                backup,
                exports,
                unlock,
                secrets,
                header,
                token,
            } => self.confirm_remove_unlock_path(
                device, slots, token_ids, backup, exports, unlock, secrets, header, token, typed,
            ),
            ConfirmAction::ChangePassphrase {
                device,
                slots,
                old_key_file,
                new_passphrase,
                secrets,
                header,
            } => self.confirm_change_passphrase(
                device,
                slots,
                old_key_file,
                new_passphrase,
                secrets,
                header,
                typed,
            ),
            ConfirmAction::EnrollToken {
                device,
                probe_target,
                options,
                unlock,
                existing_key_secret,
                credential,
                crypttab_entry,
                crypttab_entry_hint,
                crypttab_token_additions,
                wipe_slot_after,
            } => self.confirm_enroll_token(
                device,
                probe_target,
                options,
                unlock,
                existing_key_secret,
                credential,
                crypttab_entry,
                crypttab_entry_hint,
                crypttab_token_additions,
                wipe_slot_after,
            ),
            ConfirmAction::WipeSlotAfterEnroll {
                device,
                probe_target,
                slot,
                unlock,
                backup,
                secrets,
                token_ids,
                exports,
                crypttab_entry_hint,
                crypttab_token_additions,
            } => self.confirm_wipe_slot_after_enroll(
                device,
                probe_target,
                slot,
                unlock,
                backup,
                secrets,
                token_ids,
                exports,
                crypttab_entry_hint,
                crypttab_token_additions,
                typed,
            ),
            ConfirmAction::RunPlan {
                title,
                plan,
                token,
                device,
                secrets,
            } => self.confirm_run_plan(title, plan, token, secrets, device.as_deref(), typed),
            ConfirmAction::RunPlanWithKeyfile {
                title,
                plan,
                token,
                device,
                secrets,
                keyfile,
            } => self.confirm_run_plan_with_keyfile(
                title,
                plan,
                token,
                secrets,
                device.as_deref(),
                typed,
                keyfile,
            ),
            ConfirmAction::CreateCrypttabKeyfile {
                name,
                device,
                keyslot_device,
                keyfile,
                options,
                original,
                authorize,
                secrets,
                header,
            } => self.confirm_create_crypttab_keyfile(
                name,
                device,
                keyslot_device,
                keyfile,
                options,
                original,
                authorize,
                secrets,
                header,
            ),
            ConfirmAction::EditLabel { plan, form } => self.confirm_edit_label(plan, form),
            ConfirmAction::Unmount { target, device_key } => {
                self.confirm_unmount(target, device_key.as_deref(), typed)
            }
            ConfirmAction::Format {
                options,
                passphrase,
                target,
                create_file_size,
                expected_token,
                guard_reasons,
            } => self.confirm_format(
                options,
                passphrase,
                target,
                create_file_size,
                expected_token,
                guard_reasons,
                typed,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_enroll_token(
        &mut self,
        device: String,
        probe_target: String,
        options: crate::actions::enroll::HardwareEnrollOptions,
        unlock: crate::actions::enroll::UnlockSource,
        existing_key_secret: Option<std::sync::Arc<crate::actions::SecretFile>>,
        credential: Option<std::sync::Arc<crate::actions::SecretCredentialDir>>,
        crypttab_entry: Option<String>,
        crypttab_entry_hint: Option<String>,
        crypttab_token_additions: Vec<String>,
        wipe_slot_after: Option<u32>,
    ) -> Result<Screen> {
        debug_assert!(crypttab_entry.is_none() || wipe_slot_after.is_none());
        if crypttab_entry.is_some() && wipe_slot_after.is_some() {
            return Ok(self.message(
                "enroll failed",
                "internal error: crypttab update and slot wipe cannot run in the same confirmation",
            ));
        }

        let existing_key_secret = existing_key_secret;
        let credential_dir = credential.as_ref().map(|cred| cred.dir().to_path_buf());
        let program = crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs)
            .unwrap_or_else(|| "systemd-cryptenroll".to_string());

        let before = crate::backend::cryptsetup::luks_tokens(self.ctx.runner, &probe_target);

        if let crate::actions::enroll::UnlockSource::KeyFile(existing_key) = &unlock {
            let verify = crate::actions::verify_key_plan(&probe_target, existing_key);
            let verify_out = self.run_plan("Verifying existing key...", &verify);
            if !verify_out.success {
                self.refresh();
                return Ok(self.message(
                    "enroll failed",
                    format!(
                        "{}\n\nNote: keyfile offset/size options from crypttab are not applied to this verification/enrollment path.",
                        command_message_text(&verify.shell_line(), &verify_out)
                    ),
                ));
            }
        }

        let enroll = crate::actions::enroll::systemd_cryptenroll_plan(
            &program,
            &probe_target,
            &options,
            &unlock,
            credential_dir.as_deref(),
        );
        let enroll_out = self.run_plan(
            "Enrolling hardware token... Touch your key if needed.",
            &enroll,
        );
        if !enroll_out.success {
            self.refresh();
            return Ok(self.message(
                "enroll failed",
                format!(
                    "{}\n\nThe header may have changed during enrollment; inspect before retrying.",
                    command_message_text(&enroll.shell_line(), &enroll_out)
                ),
            ));
        }

        let after = crate::backend::cryptsetup::luks_tokens(self.ctx.runner, &probe_target);
        let new_token = after.iter().find(|token| {
            !before.iter().any(|old| old.id == token.id)
                && token.kind.starts_with(options.kind().token_type_prefix())
        });
        let Some(new_token) = new_token else {
            self.refresh();
            return Ok(self.message(
                "enroll uncertain",
                format!(
                    "{}\n\nsystemd-cryptenroll exited successfully but no new {} token was found. A keyslot may exist; inspect the header before retrying.",
                    command_message_text(&enroll.shell_line(), &enroll_out),
                    options.kind().token_type_prefix()
                ),
            ));
        };

        let new_token_id = new_token.id;
        let new_token_kind = new_token.kind.clone();
        let new_token_slots = new_token.keyslots.clone();

        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        self.invalidate_inspect_cache(Some(&probe_target));

        let slot_text = if new_token_slots.is_empty() {
            "unknown slot".to_string()
        } else {
            format!(
                "slot {}",
                new_token_slots
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let suggested = crate::actions::enroll::crypttab_token_options(&options).join(",");
        let status = format!(
            "Enrolled {} token {} ({slot_text}) on {device}. Suggested crypttab option: {suggested}. The existing key still unlocks the volume; keep a recovery path.",
            options.kind().label(),
            new_token_id
        );

        if let Some(slot) = wipe_slot_after {
            let handler_dir = crate::backend::cryptsetup::systemd_token_handler_dir_for(
                self.ctx.fs,
                &new_token_kind,
            );
            let Some(handler_dir) = handler_dir else {
                self.discard_submitted_form();
                return Ok(self.message(
                    "not wiped",
                    format!(
                        "No systemd token handler for {new_token_kind} found; the new token cannot be verified, so the old slot was not wiped (set VOLCRYPT_CRYPTSETUP_TOKEN_PATH)."
                    ),
                ));
            };
            if new_token_slots.contains(&slot) {
                self.discard_submitted_form();
                return Ok(self.message(
                    "not wiped",
                    format!("not wiped: slot {slot} is the new token's slot"),
                ));
            }

            let authorize = crate::actions::TokenAuthorize {
                token_type: Some(new_token_kind.clone()),
                token_id: Some(new_token_id),
                handler_dir: Some(handler_dir),
            };
            let verify = crate::actions::verify_key_plan_token_only(&probe_target, &authorize);
            let verify_out = self.run_plan("Verifying the new token...", &verify);
            if !verify_out.success {
                self.discard_submitted_form();
                return Ok(self.message(
                    "not wiped",
                    format!(
                        "new token did not unlock the volume; the old slot was not wiped\n\n{}",
                        command_message_text(&verify.shell_line(), &verify_out)
                    ),
                ));
            }

            let live = match crate::backend::cryptsetup::detect_format(
                self.ctx.runner,
                self.ctx.fs,
                &probe_target,
                None,
            ) {
                crate::model::HeaderProbe::Valid(header) => header,
                _ => {
                    self.discard_submitted_form();
                    return Ok(self.message("not wiped", "could not read the LUKS header"));
                }
            };
            let enabled: Vec<u32> = live.enabled_slots().iter().map(|s| s.id).collect();
            if !enabled.contains(&slot) {
                self.discard_submitted_form();
                return Ok(self.message("not wiped", format!("slot {slot} is not active")));
            }
            if enabled.len() <= 1 {
                self.discard_submitted_form();
                return Ok(self.message(
                    "not wiped",
                    "wiping this slot would leave no usable key slot",
                ));
            }

            let removal = crate::actions::removal_from_slot(&live, slot);
            let token_ids = removal.tokens_to_remove.clone();
            let kept_tokens = removal.kept_tokens.clone();
            let exports: Vec<(u32, PathBuf)> = token_ids
                .iter()
                .map(|id| {
                    (
                        *id,
                        crate::actions::available_header_backup_path(
                            &self.token_export_base(&device, *id),
                        ),
                    )
                })
                .collect();

            let name = device.rsplit('/').next().unwrap_or(&device);
            let backup = crate::actions::available_header_backup_path(
                &crate::paths::header_backup_path_tagged(&self.ctx.backup_dir, name, "pre-wipe"),
            );
            let wipe = crate::actions::enroll::systemd_cryptenroll_wipe_slot_plan(
                &program,
                &probe_target,
                slot,
                &unlock,
            );
            let mut secrets = Vec::new();
            if let Some(secret) = existing_key_secret {
                secrets.push(secret);
            }
            let mut text = format!(
                "{status}\n\nThe new token was verified. Wiping removes the old key slot; the header backup is your recovery path.\n\nNew token: {new_token_id} ({slot_text})\nOld slot to wipe: {slot}\nBackup: {}\n",
                backup.display()
            );
            if token_ids.is_empty() {
                text.push_str("Old token objects to remove: none\n");
            } else {
                text.push_str("Old token objects to remove (exported before wipe):\n");
                for (id, export) in &exports {
                    text.push_str(&format!("  - token {id} -> {}\n", export.display()));
                }
            }
            if kept_tokens.is_empty() {
                text.push_str("Kept shared tokens: none\n");
            } else {
                text.push_str("Kept shared tokens:\n");
                for (id, other_slots) in &kept_tokens {
                    let others = other_slots
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    text.push_str(&format!("  - token {id} (also unlocks slots {others})\n"));
                }
            }
            if let Some(entry) = &crypttab_entry_hint {
                if crypttab_token_additions.is_empty() {
                    text.push_str(&format!("Crypttab entry '{entry}': update manually.\n"));
                } else {
                    text.push_str(&format!(
                        "Crypttab entry '{entry}': update manually to include: {}\n",
                        crypttab_token_additions.join(", ")
                    ));
                }
            } else {
                text.push_str("Crypttab: update manually.\n");
            }
            text.push_str(&format!(
                "\nWipe:\n  {}\n\nType 'remove' to confirm.",
                wipe.shell_line()
            ));
            self.discard_submitted_form();
            return Ok(Screen::Confirm {
                title: format!("Wipe old key slot {slot}"),
                text,
                typed: String::new(),
                action: ConfirmAction::WipeSlotAfterEnroll {
                    device: device.clone(),
                    probe_target: probe_target.clone(),
                    slot,
                    unlock,
                    backup,
                    secrets,
                    token_ids,
                    exports,
                    crypttab_entry_hint,
                    crypttab_token_additions,
                },
            });
        }

        self.discard_submitted_form();

        if let Some(entry_name) = crypttab_entry {
            match self.crypttab_doc_for_edit() {
                Ok(mut doc) => {
                    if let Some(existing) = doc
                        .entries()
                        .into_iter()
                        .find(|entry| entry.name == entry_name)
                        .cloned()
                    {
                        let mut updated = existing;
                        updated.options = crate::actions::enroll::merge_token_options(
                            &updated.options,
                            &crypttab_token_additions,
                        );
                        let entry_name_owned = updated.name.clone();
                        doc.upsert(updated);
                        let selected = doc
                            .entries()
                            .iter()
                            .position(|entry| entry.name == entry_name_owned)
                            .unwrap_or(0);
                        self.set_status(StatusKind::Success, status.clone(), None);
                        return Ok(Screen::Crypttab {
                            doc,
                            selected,
                            dirty: true,
                        });
                    }
                    self.set_status(
                        StatusKind::Success,
                        format!("{status} Crypttab entry '{entry_name}' was not found; no crypttab change was made."),
                        None,
                    );
                    return Ok(Screen::Back);
                }
                Err(err) => {
                    self.set_status(
                        StatusKind::Success,
                        format!("{status} Crypttab could not be read ({err}); no crypttab change was made."),
                        None,
                    );
                    return Ok(Screen::Back);
                }
            }
        }

        self.set_status(StatusKind::Success, status, None);
        Ok(Screen::Back)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_wipe_slot_after_enroll(
        &mut self,
        device: String,
        probe_target: String,
        slot: u32,
        unlock: crate::actions::enroll::UnlockSource,
        backup: PathBuf,
        secrets: Vec<std::sync::Arc<crate::actions::SecretFile>>,
        token_ids: Vec<u32>,
        exports: Vec<(u32, PathBuf)>,
        crypttab_entry_hint: Option<String>,
        crypttab_token_additions: Vec<String>,
        typed: &str,
    ) -> Result<Screen> {
        let _secrets = secrets;
        if typed.trim() != "remove" {
            return Ok(self.message("not wiped", "confirmation text did not match"));
        }

        let live = match crate::backend::cryptsetup::detect_format(
            self.ctx.runner,
            self.ctx.fs,
            &probe_target,
            None,
        ) {
            crate::model::HeaderProbe::Valid(header) => header,
            _ => return Ok(self.message("not wiped", "could not read the LUKS header")),
        };
        let enabled: Vec<u32> = live.enabled_slots().iter().map(|s| s.id).collect();
        if !enabled.contains(&slot) {
            return Ok(self.message("not wiped", format!("slot {slot} is not active")));
        }
        if enabled.len() <= 1 {
            return Ok(self.message(
                "not wiped",
                "wiping this slot would leave no usable key slot",
            ));
        }
        let fresh = crate::actions::removal_from_slot(&live, slot);
        if fresh.tokens_to_remove != token_ids {
            return Ok(self.message(
                "not wiped",
                "the header changed since the confirmation was shown; nothing was wiped - re-run the wipe",
            ));
        }

        let backup_out = crate::actions::run_header_backup_with_header(
            self.ctx.runner,
            &probe_target,
            &backup,
            &crate::actions::HeaderSource::default(),
        )?;
        if !backup_out.success {
            return Ok(self.message(
                "not wiped",
                format!(
                    "not wiped: header backup failed\n{}\n{}",
                    backup_out.stdout.trim(),
                    backup_out.stderr.trim()
                ),
            ));
        }
        let backup_check =
            crate::actions::verify_header_backup(self.ctx.runner, &probe_target, &backup);
        if !matches!(
            backup_check.verdict,
            crate::model::HeaderBackupVerdict::Match
        ) {
            return Ok(self.message(
                "not wiped",
                format!(
                    "not wiped: backup verification failed\n{}",
                    backup_check
                        .error
                        .unwrap_or_else(|| format!("verdict: {:?}", backup_check.verdict))
                ),
            ));
        }

        for (token_id, export) in &exports {
            if !live.tokens.iter().any(|token| token.id == *token_id) {
                continue;
            }
            let out = crate::actions::token_export_plan_with_header(
                &probe_target,
                *token_id,
                &crate::actions::HeaderSource::default(),
            )
            .run(self.ctx.runner);
            if !out.success {
                return Ok(self.message(
                    "not wiped",
                    format!(
                        "token {token_id} export failed; the slot was not wiped\nbackup: {}\n{}",
                        backup.display(),
                        out.stderr.trim()
                    ),
                ));
            }
            if let Err(err) = crate::actions::write_token_export(export, out.stdout.trim()) {
                return Ok(self.message(
                    "not wiped",
                    format!(
                        "token {token_id} export could not be written ({err}); the slot was not wiped\nbackup: {}",
                        backup.display()
                    ),
                ));
            }
        }

        let program = crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs)
            .unwrap_or_else(|| "systemd-cryptenroll".to_string());
        let wipe = crate::actions::enroll::systemd_cryptenroll_wipe_slot_plan(
            &program,
            &probe_target,
            slot,
            &unlock,
        );
        let output = self.run_plan("Wiping old key slot...", &wipe);
        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        self.invalidate_inspect_cache(Some(&probe_target));
        if !output.success {
            return Ok(self.message(
                "wipe failed",
                command_message_text(&wipe.shell_line(), &output),
            ));
        }

        for token_id in &token_ids {
            let out = crate::actions::token_remove_plan_with_header(
                &probe_target,
                *token_id,
                &crate::actions::HeaderSource::default(),
            )
            .run(self.ctx.runner);
            if !out.success {
                return Ok(self.message(
                    "wipe done, token not removed",
                    format!(
                        "slot {slot} was wiped, but token {token_id} could not be removed: {}\nremove it manually; export: {}",
                        out.stderr.trim(),
                        exports
                            .iter()
                            .find(|(id, _)| id == token_id)
                            .map(|(_, path)| path.display().to_string())
                            .unwrap_or_else(|| "-".into())
                    ),
                ));
            }
        }

        let mut text = format!("Wiped slot {slot} after verifying the new token.");
        if let Some(entry) = crypttab_entry_hint {
            if crypttab_token_additions.is_empty() {
                text.push_str(&format!("\nCrypttab entry '{entry}': update manually."));
            } else {
                text.push_str(&format!(
                    "\nCrypttab entry '{entry}': update manually to include: {}",
                    crypttab_token_additions.join(", ")
                ));
            }
        } else if !crypttab_token_additions.is_empty() {
            text.push_str(&format!(
                "\nUpdate crypttab manually to include: {}",
                crypttab_token_additions.join(", ")
            ));
        }
        self.discard_submitted_form();
        Ok(self.message("key slot wiped", text))
    }

    pub(in crate::app) fn confirm_force_close(
        &mut self,
        mapping: String,
        force: bool,
        typed: &str,
    ) -> Result<Screen> {
        if mapping == "__discard__" {
            if typed.trim() == "discard" {
                self.crypttab_tab = None;
                return Ok(Screen::Main);
            }
            return Ok(Screen::Message {
                title: "not discarded".into(),
                text: "confirmation text did not match".into(),
            });
        }
        let typed = typed.trim();
        let (force_close, lazy) = if force {
            match typed {
                "force" => (true, false),
                "lazy" => (false, true),
                _ => {
                    return Ok(Screen::Message {
                        title: "not closed".into(),
                        text: "type 'force' or 'lazy'".into(),
                    });
                }
            }
        } else {
            (false, false)
        };
        match actions::plan_close(&self.ctx, &mapping, force_close, lazy) {
            Ok((steps, _)) => Ok(self.run_steps_screen(
                "close",
                &format!("locked '{mapping}'"),
                &steps,
                &mapping,
            )),
            Err(err) => {
                self.refresh();
                Ok(self.message("lock failed", err.to_string()))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_remove_unlock_path(
        &mut self,
        device: String,
        slots: Vec<u32>,
        token_ids: Vec<u32>,
        backup: PathBuf,
        exports: Vec<(u32, PathBuf)>,
        unlock: crate::actions::enroll::UnlockSource,
        _secrets: Vec<std::sync::Arc<crate::actions::SecretFile>>,
        header: crate::actions::HeaderSource,
        token: String,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != token {
            return Ok(self.message(
                "confirmation mismatch",
                format!("type '{token}' to confirm"),
            ));
        }
        let probe = header.probe_target(&device).into_owned();
        let live = match crate::backend::cryptsetup::detect_format(
            self.ctx.runner,
            self.ctx.fs,
            &probe,
            None,
        ) {
            crate::model::HeaderProbe::Valid(h) => h,
            _ => return Ok(self.message("remove failed", "could not read a valid LUKS header")),
        };
        let enabled: std::collections::BTreeSet<u32> =
            live.enabled_slots().iter().map(|s| s.id).collect();

        let mut want_slots = slots.clone();
        want_slots.sort();
        want_slots.dedup();
        let mut want_tokens = token_ids.clone();
        want_tokens.sort();
        want_tokens.dedup();
        let confirmed_slots: std::collections::BTreeSet<u32> = want_slots.iter().copied().collect();
        let confirmed_tokens: std::collections::BTreeSet<u32> =
            want_tokens.iter().copied().collect();

        let mut got_slots: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        let mut got_tokens: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        let mut kept_tokens: Vec<(u32, Vec<u32>)> = Vec::new();
        let mut kept_slots: Vec<(u32, Vec<u32>)> = Vec::new();

        // One id can be reported as kept from several confirmed slots/tokens;
        // merge the keeping references instead of dropping all but the first.
        fn merge_kept(into: &mut Vec<(u32, Vec<u32>)>, id: u32, mut others: Vec<u32>) {
            if let Some((_, existing)) = into.iter_mut().find(|(existing, _)| *existing == id) {
                existing.append(&mut others);
                existing.sort();
                existing.dedup();
            } else {
                into.push((id, others));
            }
        }

        for &s in &want_slots {
            if enabled.contains(&s) {
                let r = crate::actions::removal_from_slot(&live, s);
                got_slots.extend(r.slots_to_remove.iter().copied());
                got_tokens.extend(r.tokens_to_remove.iter().copied());
                for (id, others) in r.kept_tokens {
                    // A token already confirmed for removal is not "kept",
                    // even when it also unlocks another slot.
                    if !confirmed_tokens.contains(&id) {
                        merge_kept(&mut kept_tokens, id, others);
                    }
                }
            }
            // slot not enabled anymore: already-gone allowance (no contribution)
        }
        for &tid in &want_tokens {
            if live.tokens.iter().any(|t| t.id == tid) {
                let r = crate::actions::removal_from_token(&live, tid);
                got_slots.extend(r.slots_to_remove.iter().copied());
                got_tokens.extend(r.tokens_to_remove.iter().copied());
                for (id, others) in r.kept_slots {
                    if !confirmed_slots.contains(&id) {
                        merge_kept(&mut kept_slots, id, others);
                    }
                }
            } else {
                // already gone: allow
                got_tokens.insert(tid);
            }
        }
        kept_tokens.sort_by_key(|(id, _)| *id);
        kept_slots.sort_by_key(|(id, _)| *id);

        if got_slots.iter().any(|s| !confirmed_slots.contains(s))
            || got_tokens.iter().any(|t| !confirmed_tokens.contains(t))
        {
            return Ok(self.message(
                "remove refused",
                "the header changed while the form was open; please retry",
            ));
        }
        for s in &want_slots {
            if enabled.contains(s) && !got_slots.contains(s) {
                return Ok(self.message(
                    "remove refused",
                    "the header changed while the form was open; please retry",
                ));
            }
        }
        for t in &want_tokens {
            if live.tokens.iter().any(|x| x.id == *t) && !got_tokens.contains(t) {
                return Ok(self.message(
                    "remove refused",
                    "the header changed while the form was open; please retry",
                ));
            }
        }

        let slots_to_actually_remove: Vec<u32> = want_slots
            .iter()
            .copied()
            .filter(|s| enabled.contains(s))
            .collect();
        let removal_for_guard = crate::actions::UnlockPathRemoval {
            slots_to_remove: slots_to_actually_remove.clone(),
            tokens_to_remove: want_tokens.clone(),
            kept_slots: kept_slots.clone(),
            kept_tokens: kept_tokens.clone(),
        };
        if crate::actions::removal_guard_refuses(&live, &removal_for_guard) {
            return Ok(self.message("remove refused", "this would leave no usable key slot"));
        }

        let backup_out = crate::actions::run_header_backup_with_header(
            self.ctx.runner,
            &device,
            &backup,
            &header,
        )?;
        if !backup_out.success {
            return Ok(self.message(
                "remove failed",
                format!(
                    "header backup failed; nothing was removed\n{}\n{}",
                    backup_out.stdout.trim(),
                    backup_out.stderr.trim()
                ),
            ));
        }
        let check = crate::actions::verify_header_backup(self.ctx.runner, &probe, &backup);
        if check.verdict != crate::model::HeaderBackupVerdict::Match {
            return Ok(self.message(
                "remove failed",
                format!(
                    "backup verification failed ({}); nothing was removed\nbackup: {}",
                    crate::actions::summarize_backup_check(&check),
                    backup.display()
                ),
            ));
        }

        let mut export_paths: Vec<(u32, PathBuf)> = Vec::new();
        let export_summary = |paths: &[(u32, PathBuf)]| -> String {
            if paths.is_empty() {
                "-".to_string()
            } else {
                paths
                    .iter()
                    .map(|(id, path)| format!("#{id}={}", path.display()))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        for (tid, export_path) in &exports {
            if !live.tokens.iter().any(|t| t.id == *tid) {
                continue;
            }
            let out = crate::actions::token_export_plan_with_header(&device, *tid, &header)
                .run(self.ctx.runner);
            if !out.success {
                return Ok(self.message(
                    "remove failed",
                    format!(
                        "token export failed ({}); nothing was removed\nbackup: {}\nexports: {}\nfailed export: #{tid}={}",
                        out.stderr.trim(),
                        backup.display(),
                        export_summary(&export_paths),
                        export_path.display()
                    ),
                ));
            }
            if let Err(err) = crate::actions::write_token_export(export_path, out.stdout.trim()) {
                return Ok(self.message(
                    "remove failed",
                    format!(
                        "token export failed ({err}); nothing was removed\nbackup: {}\nexports: {}\nfailed export: #{tid}={}",
                        backup.display(),
                        export_summary(&export_paths),
                        export_path.display()
                    ),
                ));
            }
            export_paths.push((*tid, export_path.clone()));
        }

        let mut removed_slots: Vec<u32> = Vec::new();
        for slot in &slots_to_actually_remove {
            let mut plan = match &unlock {
                crate::actions::enroll::UnlockSource::KeyFile(key_file) => {
                    crate::actions::remove_key_plan(&device, key_file, *slot)
                }
                _ => {
                    let Some(program) =
                        crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs)
                    else {
                        return Ok(self.message(
                            "remove failed",
                            "systemd-cryptenroll not found; cannot wipe slot with hardware token",
                        ));
                    };
                    crate::actions::enroll::systemd_cryptenroll_wipe_slot_plan(
                        &program, &device, *slot, &unlock,
                    )
                }
            };
            header.apply(&mut plan);
            let out = self.run_plan("Wiping key slot...", &plan);
            if !out.success {
                let stderr = out.stderr.trim();
                let already_gone = stderr.to_ascii_lowercase().contains("not active")
                    || stderr.to_ascii_lowercase().contains("inactive");
                if already_gone {
                    continue;
                }
                let stderr_display = if stderr.is_empty() && plan.interactive {
                    "the command ran in the handed-over terminal; check the output shown there"
                        .to_string()
                } else {
                    stderr.to_string()
                };
                let details = format!(
                    "failed to remove key slot {slot} ({}); tokens were not removed\nbackup: {}\nexports: {}",
                    stderr_display,
                    backup.display(),
                    export_paths
                        .iter()
                        .map(|(id, p)| format!("#{id}={}", p.display()))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                self.refresh();
                self.invalidate_inspect_cache(Some(&device));
                let probe2 = header.probe_target(&device).into_owned();
                if probe2 != device {
                    self.invalidate_inspect_cache(Some(&probe2));
                }
                if let Some(row_key) = self.inspected_device_key() {
                    let row_key = row_key.to_string();
                    if row_key != device && row_key != probe2 {
                        self.invalidate_inspect_cache(Some(&row_key));
                    }
                }
                if !removed_slots.is_empty() {
                    self.discard_submitted_form();
                }
                return Ok(self.message("remove failed", details));
            }
            removed_slots.push(*slot);
        }

        let mut removed_tokens: Vec<u32> = Vec::new();
        let mut token_errors: Vec<String> = Vec::new();
        for tid in &want_tokens {
            if !live.tokens.iter().any(|t| t.id == *tid) {
                continue;
            }
            let out = crate::actions::token_remove_plan_with_header(&device, *tid, &header)
                .run(self.ctx.runner);
            if !out.success {
                token_errors.push(format!("token {tid}: {}", out.stderr.trim()));
            } else {
                removed_tokens.push(*tid);
            }
        }

        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        let probe2 = header.probe_target(&device).into_owned();
        if probe2 != device {
            self.invalidate_inspect_cache(Some(&probe2));
        }
        if let Some(row_key) = self.inspected_device_key() {
            let row_key = row_key.to_string();
            if row_key != device && row_key != probe2 {
                self.invalidate_inspect_cache(Some(&row_key));
            }
        }

        let export_summary = export_summary(&export_paths);
        let kept_slots_line = if kept_slots.is_empty() {
            String::new()
        } else {
            let names = kept_slots
                .iter()
                .map(|(slot, toks)| {
                    let others = toks
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("slot {slot} (token {others})")
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("\nkept slots: {names}")
        };
        let kept_tokens_line = if kept_tokens.is_empty() {
            String::new()
        } else {
            let names = kept_tokens
                .iter()
                .map(|(tid, slots)| {
                    let others = slots
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("token {tid} (slot {others})")
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("\nkept tokens: {names}")
        };

        let result = if token_errors.is_empty() {
            self.message(
                "unlock path removed",
                format!(
                    "removed slots: {}\nremoved tokens: {}\nbackup: {}\nexports: {}{}{}",
                    if removed_slots.is_empty() {
                        "-".into()
                    } else {
                        removed_slots
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    if removed_tokens.is_empty() {
                        "-".into()
                    } else {
                        removed_tokens
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    backup.display(),
                    export_summary,
                    kept_slots_line,
                    kept_tokens_line,
                ),
            )
        } else {
            self.message(
                "remove partially failed",
                format!(
                    "removed slots: {}\nremoved tokens: {}\nerrors: {}\nbackup: {}\nexports: {}{}{}",
                    if removed_slots.is_empty() { "-".into() } else { removed_slots.iter().map(u32::to_string).collect::<Vec<_>>().join(", ") },
                    if removed_tokens.is_empty() { "-".into() } else { removed_tokens.iter().map(u32::to_string).collect::<Vec<_>>().join(", ") },
                    token_errors.join("; "),
                    backup.display(),
                    export_summary,
                    kept_slots_line,
                    kept_tokens_line,
                ),
            )
        };

        // Full success or partial progress (slots removed, token removal failed):
        // discard the stale submitted form. Retry is a fresh flow from Tokens.
        // If nothing was mutated (kill failure on first slot), keep the form.
        if token_errors.is_empty() || !removed_slots.is_empty() {
            self.discard_submitted_form();
        }
        Ok(result)
    }

    pub(in crate::app) fn confirm_wipe(
        &mut self,
        device: String,
        header: crate::actions::HeaderSource,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "WIPE" {
            return Ok(self.message("not wiped", "confirmation text did not match"));
        }
        let mut plan = actions::wipe_plan(&device);
        header.apply(&mut plan);
        let output = self.run_plan("Wiping keys...", &plan);
        self.refresh();
        if output.success {
            self.invalidate_inspect_cache(Some(&device));
            self.discard_submitted_form();
        }
        Ok(self.message(
            if output.success {
                "wipe ok"
            } else {
                "wipe failed"
            },
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    pub(in crate::app) fn confirm_restore_header(
        &mut self,
        device: String,
        input: PathBuf,
        header: crate::actions::HeaderSource,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "RESTORE" {
            return Ok(self.message("not restored", "confirmation text did not match"));
        }
        let mut plan = actions::header_restore_plan(&device, &input);
        header.apply(&mut plan);
        let output = self.run_plan("Restoring header...", &plan);
        self.refresh();
        if output.success {
            self.invalidate_inspect_cache(Some(&device));
            self.discard_submitted_form();
        }
        Ok(self.message(
            if output.success {
                "header restored"
            } else {
                "restore failed"
            },
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    pub(in crate::app) fn confirm_header_repair(
        &mut self,
        device: String,
        backup: PathBuf,
        header: crate::actions::HeaderSource,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "REPAIR" {
            return Ok(self.message("not repaired", "confirmation text did not match"));
        }
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let run_device = device.clone();
        let run_backup = backup.clone();
        let result = self.run_animated("Repairing header...", move || {
            actions::run_header_repair(runner, fs, &run_device, &header, &run_backup)
        });
        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        match result {
            Ok(outcome) => {
                self.discard_submitted_form();
                let mut text = format!("backup: {}\nrepair: ok", outcome.backup.display());
                if let Some(after) = &outcome.after {
                    text.push_str(&format!(
                        "\nafter  : LUKS{}, UUID {}",
                        after.version, after.uuid
                    ));
                }
                if !outcome.problems.is_empty() {
                    return Ok(self.message(
                        "repaired with problems",
                        format!(
                            "{text}\n\nproblems: {}\n\nInspect the volume before retrying or restoring the backup.",
                            outcome.problems.join("; ")
                        ),
                    ));
                }
                Ok(self.message("header repaired", text))
            }
            Err(err) => Ok(self.message(
                "repair failed",
                format!("{err}\n\nbackup: {}", backup.display()),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_convert_to_luks2(
        &mut self,
        device: String,
        backup: PathBuf,
        key_file: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        entry: Option<crate::model::CrypttabEntry>,
        header: crate::actions::HeaderSource,
        typed: &str,
    ) -> Result<Screen> {
        let _secrets = secrets;
        if typed.trim() != "CONVERT" {
            return Ok(self.message("not converted", "confirmation text did not match"));
        }
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let run_device = device.clone();
        let run_backup = backup.clone();
        let result = self.run_animated("Converting header to LUKS2...", move || {
            actions::run_luks2_conversion(
                runner,
                fs,
                &run_device,
                entry.as_ref(),
                &header,
                &run_backup,
                Some(&key_file),
            )
        });
        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        match result {
            Ok(outcome) => {
                self.discard_submitted_form();
                let (title, text) = convert_outcome_message(&outcome);
                Ok(self.message(title, text))
            }
            Err(err) => Ok(self.message(
                "conversion failed",
                format!("{err}\n\nbackup: {}", backup.display()),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_convert_key(
        &mut self,
        device: String,
        slot: u32,
        backup: PathBuf,
        pbkdf: crate::actions::KeySlotPbkdf,
        key_file: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        token: String,
        header: crate::actions::HeaderSource,
        typed: &str,
    ) -> Result<Screen> {
        let _secrets = secrets;
        if typed.trim() != token {
            return Ok(self.message("not converted", "confirmation text did not match"));
        }
        let runner = self.ctx.runner;
        let run_device = device.clone();
        let run_backup = backup.clone();
        let run_pbkdf = pbkdf.clone();
        let result = self.run_animated("Converting keyslot PBKDF...", move || {
            actions::run_key_conversion(
                runner,
                &run_device,
                &header,
                slot,
                &run_pbkdf,
                &key_file,
                &run_backup,
                true,
            )
        });
        self.refresh();
        self.invalidate_inspect_cache(Some(&device));
        match result {
            Ok(outcome) => {
                self.discard_submitted_form();
                let before = outcome
                    .before
                    .as_ref()
                    .map(actions::describe_slot)
                    .unwrap_or_else(|| "-".into());
                let after = outcome
                    .after
                    .as_ref()
                    .map(actions::describe_slot)
                    .unwrap_or_else(|| "-".into());
                let text = format!(
                    "slot   : {slot}\nbefore : {before}\nafter  : {after}\nbackup : {}",
                    outcome.backup.display()
                );
                if !outcome.problems.is_empty() {
                    return Ok(self.message(
                        "converted with problems",
                        format!(
                            "{text}\n\nproblems: {}\n\nRestore the backup with restore-header if the slot no longer opens.",
                            outcome.problems.join("; ")
                        ),
                    ));
                }
                Ok(self.message("keyslot converted", text))
            }
            Err(err) => Ok(self.message(
                "keyslot conversion failed",
                format!("{err}\n\nbackup: {}", backup.display()),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_change_passphrase(
        &mut self,
        device: String,
        slots: Vec<u32>,
        old_key_file: PathBuf,
        new_passphrase: crate::app::form::SecretBytes,
        secrets: Vec<std::sync::Arc<crate::actions::SecretFile>>,
        header: crate::actions::HeaderSource,
        _typed: &str,
    ) -> Result<Screen> {
        let _ = &secrets;
        let mut changed: Vec<u32> = Vec::new();
        for slot in &slots {
            let mut plan = actions::change_key_plan_with_new_secret(
                &device,
                &old_key_file,
                new_passphrase.as_slice(),
                Some(*slot),
            );
            header.apply(&mut plan);
            let label = format!("Changing passphrase for slot {slot}...");
            let out = self.run_plan(&label, &plan);
            if !out.success {
                self.refresh();
                let mut msg = command_message_text(&plan.shell_line(), &out);
                if !changed.is_empty() {
                    msg.push_str(&format!(
                        "\n\nUpdated before failure: slot(s) {}. Those slots now use the new password; verify before closing the volume.",
                        changed.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
                    ));
                }
                return Ok(self.message("change passphrase failed", msg));
            }
            changed.push(*slot);
        }
        self.refresh();
        let slot_list = changed
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let msg = if changed.len() == 1 {
            format!("Updated key slot {slot_list}.")
        } else {
            format!("Updated key slot(s) {slot_list}. The same old password was in multiple slots - consider removing duplicates.")
        };
        Ok(self.message("passphrase changed", msg))
    }

    pub(in crate::app) fn confirm_run_plan(
        &mut self,
        title: String,
        plan: actions::CommandPlan,
        token: Option<String>,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        device: Option<&str>,
        typed: &str,
    ) -> Result<Screen> {
        let _secrets = secrets;
        if let Some(token) = token {
            if typed.trim() != token {
                return Ok(self.message(
                    format!("{title} cancelled"),
                    "confirmation text did not match",
                ));
            }
        }
        let progress_label = match title.as_str() {
            "unlock" => "Unlocking...".into(),
            "remove key" => "Removing key...".into(),
            "edit keyslot" => "Editing keyslot...".into(),
            _ => format!("{title}..."),
        };
        let done = match title.as_str() {
            "unlock" => "unlocked volume".to_string(),
            "remove key" => "removed key slot".to_string(),
            "edit keyslot" => "edited key slot".to_string(),
            other => format!("{other} completed"),
        };
        let output = self.run_plan(progress_label.as_str(), &plan);
        self.refresh();
        if output.success {
            if let Some(device) = device {
                self.invalidate_inspect_cache(Some(device));
            }
            self.discard_submitted_form();
        }
        Ok(self.finish_command(done, format!("{title} failed"), &plan.shell_line(), &output))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_run_plan_with_keyfile(
        &mut self,
        title: String,
        plan: actions::CommandPlan,
        token: Option<String>,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        device: Option<&str>,
        typed: &str,
        keyfile: PathBuf,
    ) -> Result<Screen> {
        if let Some(token) = &token {
            if typed.trim() != token {
                return Ok(self.message(
                    format!("{title} cancelled"),
                    "confirmation text did not match",
                ));
            }
        }
        if let Err(err) = actions::create_random_keyfile(&keyfile) {
            return Ok(self.message(
                "create keyfile failed",
                format!("creating keyfile {}: {err}", keyfile.display()),
            ));
        }
        let screen = self.confirm_run_plan(title, plan, None, secrets, device, typed)?;
        Ok(match screen {
            Screen::Message { title, mut text } => {
                text.push_str(&format!(
                    "\nA random key file was created at {} and kept; remove it if no key slot was added.",
                    keyfile.display()
                ));
                Screen::Message { title, text }
            }
            screen => screen,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_create_crypttab_keyfile(
        &mut self,
        name: String,
        device: String,
        keyslot_device: String,
        keyfile: PathBuf,
        options: Vec<String>,
        original: Option<String>,
        authorize: crate::app::confirm::AddKeyAuthorize,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        header: crate::actions::HeaderSource,
    ) -> Result<Screen> {
        let _secrets = secrets;
        if let Err(err) = actions::create_random_keyfile(&keyfile) {
            return Ok(self.message(
                "create keyfile failed",
                format!("generating keyfile {}: {err}", keyfile.display()),
            ));
        }

        let mut steps = match &authorize {
            crate::app::confirm::AddKeyAuthorize::KeyFile(existing_key) => actions::add_key_steps(
                &keyslot_device,
                existing_key,
                &keyfile,
                &actions::KeySlotOptions::default(),
            ),
            crate::app::confirm::AddKeyAuthorize::Token(authorize) => vec![
                actions::PlanStep {
                    label: "verify token".into(),
                    plan: actions::verify_key_plan_token_only(&keyslot_device, authorize),
                },
                actions::PlanStep {
                    label: "add new key".into(),
                    plan: actions::add_key_plan_token_only(
                        &keyslot_device,
                        &keyfile,
                        &actions::KeySlotOptions::default(),
                        authorize,
                    ),
                },
                actions::PlanStep {
                    label: "verify new key".into(),
                    plan: actions::verify_key_plan(&keyslot_device, &keyfile),
                },
            ],
        };
        for step in &mut steps {
            header.apply(&mut step.plan);
        }
        for step in steps {
            let output = self.run_plan("Creating keyfile + key slot...", &step.plan);
            if !output.success {
                let rendered = command_message_text(&step.plan.shell_line(), &output);
                let keyfile_cleanup = match std::fs::remove_file(&keyfile) {
                    Ok(()) => format!("Generated keyfile {} was removed.", keyfile.display()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        format!("Generated keyfile {} was removed.", keyfile.display())
                    }
                    Err(err) => format!(
                        "Generated keyfile {} could not be removed: {err}.",
                        keyfile.display(),
                    ),
                };
                return Ok(self.message(
                    "create keyfile failed",
                    format!(
                        "step '{}' failed\n{rendered}\n\
                                 {keyfile_cleanup} No crypttab change was made. \
                                 Check existing LUKS key slots before retrying.",
                        step.label,
                    ),
                ));
            }
        }

        self.invalidate_inspect_cache(Some(&keyslot_device));
        let mut doc = match self.crypttab_doc_for_edit() {
            Ok(doc) => doc,
            Err(err) => {
                return Ok(self.message(
                    "create keyfile failed",
                    format!(
                        "keyfile {} and LUKS key slot were created, but crypttab cannot be read: {err}; no crypttab change was made",
                        keyfile.display(),
                    ),
                ));
            }
        };
        if let Some(original) = &original {
            doc.remove(original);
        }
        let entry_name = name.clone();
        doc.upsert(crate::model::CrypttabEntry {
            name,
            device,
            keyfile: keyfile.to_string_lossy().into_owned(),
            options,
        });
        let selected = doc
            .entries()
            .iter()
            .position(|entry| entry.name == entry_name)
            .unwrap_or(0);
        Ok(Screen::Crypttab {
            doc,
            selected,
            dirty: true,
        })
    }

    pub(in crate::app) fn confirm_mount(
        &mut self,
        target: String,
        device_key: &str,
    ) -> Result<Screen> {
        if mount_path_refused(&target) {
            return Ok(Screen::Message {
                title: "mount".into(),
                text: format!(
                    "refusing to mount unsafe target '{}'",
                    crate::render::table::sanitize_controls(&target)
                ),
            });
        }
        let plan = actions::mount_plan(&target);
        let output = self.run_plan("Mounting...", &plan);
        self.refresh();
        if output.success {
            self.invalidate_inspect_cache(Some(device_key));
        }
        Ok(self.finish_command(
            format!("mounted '{target}'"),
            format!("mount '{target}' failed"),
            &plan.shell_line(),
            &output,
        ))
    }

    /// Mount `source` at the picker-chosen `target` (no fstab entry).
    pub(in crate::app) fn run_mount_device(&mut self, source: &str, target: &str) -> Screen {
        if mount_path_refused(source) || mount_path_refused(target) {
            return Screen::Message {
                title: "mount".into(),
                text: format!(
                    "refusing to mount unsafe source '{}' at target '{}'",
                    crate::render::table::sanitize_controls(source),
                    crate::render::table::sanitize_controls(target)
                ),
            };
        }
        let plan = actions::mount_device_plan(source, target);
        let output = self.run_plan("Mounting...", &plan);
        self.refresh();
        if output.success {
            match self.inspected_device_key().map(str::to_string) {
                Some(device_key) => self.invalidate_inspect_cache(Some(&device_key)),
                None => self.invalidate_inspect_cache(None),
            }
        }
        self.finish_command(
            format!("mounted '{target}' from {source}"),
            format!("mount '{target}' failed"),
            &plan.shell_line(),
            &output,
        )
    }

    pub(in crate::app) fn confirm_unmount(
        &mut self,
        target: String,
        device_key: Option<&str>,
        typed: &str,
    ) -> Result<Screen> {
        let (lazy, force) = match typed.trim() {
            "lazy" => (true, false),
            "force" => (false, true),
            _ => {
                return Ok(self.message(
                    "not unmounted",
                    "type 'lazy' to lazy-unmount or 'force' to force-unmount",
                ));
            }
        };
        let plan = actions::plan_umount(&target, lazy, force);
        let output = self.run_plan("Unmounting...", &plan);
        self.refresh();
        if output.success {
            match device_key {
                Some(device_key) => self.invalidate_inspect_cache(Some(device_key)),
                None => self.invalidate_inspect_cache(None),
            }
        }
        Ok(self.finish_command(
            format!("unmounted '{target}'"),
            format!("unmount '{target}' failed"),
            &plan.shell_line(),
            &output,
        ))
    }

    pub(in crate::app) fn confirm_edit_label(
        &mut self,
        plan: actions::CommandPlan,
        form: Box<Form>,
    ) -> Result<Screen> {
        let device = match &form.purpose {
            FormPurpose::EditLabel { device } => Some(device.clone()),
            _ => None,
        };
        let output = self.run_plan("Editing label...", &plan);
        if !output.success {
            let mut form = *form;
            form.error = Some(if output.stderr.trim().is_empty() {
                format!("cryptsetup config failed (status {:?})", output.code)
            } else {
                output.stderr.trim().to_string()
            });
            return Ok(Screen::Form(form));
        }
        self.refresh();
        if let Some(device) = device {
            self.invalidate_inspect_cache(Some(&device));
        }
        self.discard_submitted_form();
        Ok(self.finish_command(
            "updated label",
            "label update failed",
            &plan.shell_line(),
            &output,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn confirm_format(
        &mut self,
        options: FormatOptions,
        passphrase: Option<crate::app::form::SecretBytes>,
        target: crate::app::format::FormatTarget,
        create_file_size: Option<u64>,
        expected_token: Option<String>,
        guard_reasons_at_confirm: Vec<String>,
        typed: &str,
    ) -> Result<Screen> {
        if let Some(expected_token) = &expected_token {
            if typed.trim() != expected_token {
                return Ok(self.message("not formatted", "confirmation text did not match"));
            }
        }

        // Re-check guard reasons at execution time.
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let child_paths = match &target {
            crate::app::format::FormatTarget::Block {
                path,
                kind: crate::app::format::BlockKind::Disk,
            } => crate::app::format::disk_child_paths_from_scan(runner, fs, path),
            _ => Vec::new(),
        };
        let guard_reasons_now =
            crate::app::format::format_target_guard_reasons(runner, fs, &target, &child_paths);
        if guard_reasons_now != guard_reasons_at_confirm {
            let mut msg = String::from("Target guards changed since confirmation:\n");
            for r in &guard_reasons_now {
                msg.push_str(&format!("- {r}\n"));
            }
            if guard_reasons_now.is_empty() {
                msg.push_str("Guards cleared; review the target again before formatting.\n");
            }
            return Ok(self.message("format blocked", msg));
        }

        // Pending creations are created only now, after confirmation
        // and the guard re-check. `create_container_file` uses
        // `create_new`, so a path that appeared since confirmation fails
        // instead of being truncated.
        let mut created_container_file: Option<PathBuf> = None;
        if let Some(bytes) = create_file_size {
            let crate::app::format::FormatTarget::File { path, .. } = &target else {
                return Ok(self.message(
                    "format failed",
                    "pending file creation has a non-file target".to_string(),
                ));
            };
            let exists_now = std::fs::symlink_metadata(path).is_ok()
                || fs.path_exists(&path.display().to_string())
                || fs.is_regular_file(&path.display().to_string());
            if exists_now {
                return Ok(self.message(
                    "format failed",
                    format!(
                        "{} was created since confirmation; refusing to format an existing file instead of the pending creation",
                        path.display()
                    ),
                ));
            }
            match actions::create_container_file(path, bytes) {
                Ok(created) => created_container_file = Some(created),
                Err(err) => {
                    return Ok(self.message(
                        "format failed",
                        format!("creating container file {}: {err}", path.display()),
                    ));
                }
            }
        }

        if create_file_size.is_none() {
            if let crate::app::format::FormatTarget::File { path, .. } = &target {
                let metadata = match std::fs::metadata(path) {
                    Ok(m) => m,
                    Err(err) => {
                        return Ok(self.message(
                            "format failed",
                            format!("cannot read {}: {err}", path.display()),
                        ));
                    }
                };
                if !metadata.is_file() {
                    return Ok(self.message(
                        "format failed",
                        format!("{} is not a regular file", path.display()),
                    ));
                }
            }
        }

        let mut created_keyfile: Option<PathBuf> = None;
        if options.create_key_file {
            if let Some(path) = &options.key_file {
                if let Err(err) = actions::create_random_keyfile(path) {
                    let mut msg = format!("creating key file {}: {err}", path.display());
                    if let Some(container) = &created_container_file {
                        msg.push_str(&format!(
                            "\nThe container file {} was created and left in place; \
                             remove it yourself before retrying.",
                            container.display()
                        ));
                    }
                    return Ok(self.message("format failed", msg));
                }
                created_keyfile = Some(path.clone());
            }
        }

        if let Some(header_path) = &options.header_path {
            if let Err(err) = actions::prepare_header_dir(header_path) {
                let mut msg = format!("preparing detached header {}: {err}", header_path.display());
                if let Some(container) = &created_container_file {
                    msg.push_str(&format!(
                        "\nThe container file {} was created and left in place; \
                         remove it yourself before retrying.",
                        container.display()
                    ));
                }
                if let Some(path) = &created_keyfile {
                    msg.push_str(&format!(
                        "\nThe key file {} was created and left in place; \
                         remove it yourself before retrying.",
                        path.display()
                    ));
                }
                return Ok(self.message("format failed", msg));
            }
        }

        let plan = if let Some(pass) = &passphrase {
            actions::format_plan_with_passphrase(&options, pass.as_slice())
        } else {
            actions::format_plan(&options)
        };
        let output = self.run_plan("Formatting...", &plan);
        self.refresh();
        if !output.success {
            let mut msg = command_message_text(&plan.shell_line(), &output);
            if let Some(path) = &created_keyfile {
                msg.push_str(&format!(
                    "\nA random key file was created at {} and kept: a partial \
                     format may have made it the only key for the target. \
                     Remove it yourself before retrying with the same path.",
                    path.display()
                ));
            }
            if let Some(path) = &options.header_path {
                if path.exists() {
                    msg.push_str(&format!(
                        "\nThe detached header file {} was created and left in place; \
                         remove it yourself before retrying.",
                        path.display()
                    ));
                }
            }
            if let Some(path) = &created_container_file {
                msg.push_str(&format!(
                    "\nThe container file {} was created and left in place; \
                     remove it yourself before retrying.",
                    path.display()
                ));
            }
            return Ok(self.message("format failed", msg));
        }
        // A format rewrites the device's identity, so no cached report keyed
        // by the old one is trustworthy.
        self.invalidate_inspect_cache(None);
        if let crate::app::format::FormatTarget::File { path, .. } = &target {
            self.ensure_file_listed(path, options.header_path.as_deref());
        }

        // Post-format form
        let default_name = options
            .label
            .as_deref()
            .and_then(crate::app::form::crypttab_name_from_label)
            .unwrap_or_else(|| match &target {
                crate::app::format::FormatTarget::Block { path, .. } => {
                    path.rsplit('/').next().unwrap_or("volume").to_string()
                }
                crate::app::format::FormatTarget::File { path, .. } => path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("container")
                    .to_string(),
            });
        let mut used_names: Vec<String> = self
            .ctx
            .entries()
            .map(|entries| entries.into_iter().map(|entry| entry.name).collect())
            .unwrap_or_default();
        used_names.extend(crate::backend::dmsetup::open_mappings(runner));
        let default_name = crate::app::form::unique_crypttab_name(&default_name, |candidate| {
            used_names.iter().any(|used| used == candidate)
        });
        let mut default_options = if matches!(target, crate::app::format::FormatTarget::File { .. })
        {
            "luks,noauto".to_string()
        } else {
            "luks".to_string()
        };
        if let Some(header) = &options.header_path {
            // Keep the entry paired with the header that was actually written.
            default_options.push_str(&format!(",header={}", header.display()));
        }
        let keyfile_value = options
            .key_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let form = Form::new(
            "Format complete — next steps",
            FormPurpose::FormatPost {
                options: options.clone(),
                target: target.clone(),
            },
            vec![
                FormField::choice("add to crypttab", vec!["no".into(), "yes".into()], 1),
                FormField::text("name", default_name),
                FormField::text("key file", keyfile_value)
                    .with_browse(crate::picker::Browse::OpenFile)
                    .with_browse_start(self.settings.keyfile_dir.clone()),
                FormField::text("options", default_options),
                FormField::choice("open now", vec!["no".into(), "yes".into()], 0),
            ],
        );
        Ok(Screen::Form(form))
    }
}

fn convert_outcome_message(outcome: &actions::ConvertOutcome) -> (String, String) {
    let after = &outcome.verification;
    let mut text = format!(
        "backup : {}\nafter  : LUKS{}, UUID {}\nslots  : {}\nkey    : {}",
        outcome.backup.display(),
        after.version.unwrap_or(0),
        after.uuid.as_deref().unwrap_or("-"),
        if after.keyslots_after.is_empty() {
            "-".to_string()
        } else {
            after
                .keyslots_after
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        },
        match after.key_test {
            Some(true) => "unlocks the converted volume",
            Some(false) => "FAILED to unlock the converted volume",
            None => "not tested",
        }
    );
    if let (Some(before), Some(after_offset)) =
        (after.payload_offset_before, after.payload_offset_after)
    {
        text.push_str(&format!("\npayload: {before} -> {after_offset} sectors"));
    }
    if outcome.problems.is_empty() {
        ("header converted to LUKS2".to_string(), text)
    } else {
        (
            "converted with problems".to_string(),
            format!(
                "{text}\n\nproblems: {}\n\nRestore the backup with restore-header if the volume no longer opens.",
                outcome.problems.join("; ")
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::{ConvertOutcome, ConvertVerification};

    fn outcome(key_test: Option<bool>, problems: &[&str]) -> ConvertOutcome {
        ConvertOutcome {
            backup: "/tmp/header.bak".into(),
            verification: ConvertVerification {
                version: Some(2),
                uuid: Some("uuid-2".into()),
                keyslots_after: vec![0, 1],
                key_test,
                ..Default::default()
            },
            problems: problems.iter().map(|p| p.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn convert_message_reports_a_successful_key_test() {
        let (title, text) = convert_outcome_message(&outcome(Some(true), &[]));
        assert_eq!(title, "header converted to LUKS2");
        assert!(
            text.contains("key    : unlocks the converted volume"),
            "{text}"
        );
        assert!(!text.contains("problems:"), "{text}");
    }

    #[test]
    fn convert_message_keeps_a_failed_key_test_visible() {
        let (title, text) = convert_outcome_message(&outcome(
            Some(false),
            &["the supplied key no longer unlocks the volume: no key"],
        ));
        assert_eq!(title, "converted with problems");
        assert!(
            text.contains("key    : FAILED to unlock the converted volume"),
            "{text}"
        );
        assert!(
            text.contains("problems: the supplied key no longer unlocks"),
            "{text}"
        );
        assert!(text.contains("restore-header"), "{text}");
    }

    #[test]
    fn convert_message_marks_an_untested_key() {
        let (title, text) = convert_outcome_message(&outcome(None, &[]));
        assert_eq!(title, "header converted to LUKS2");
        assert!(text.contains("key    : not tested"), "{text}");
    }
}
