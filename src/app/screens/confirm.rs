use super::*;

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
            ConfirmAction::Wipe { device } => self.confirm_wipe(device, typed),
            ConfirmAction::RestoreHeader { device, input } => {
                self.confirm_restore_header(device, input, typed)
            }
            ConfirmAction::RunPlan {
                title,
                plan,
                token,
                secrets,
            } => self.confirm_run_plan(title, plan, token, secrets, typed),
            ConfirmAction::CreateCrypttabKeyfile {
                name,
                device,
                keyslot_device,
                keyfile,
                options,
                original,
                existing_key,
                secrets,
            } => self.confirm_create_crypttab_keyfile(
                name,
                device,
                keyslot_device,
                keyfile,
                options,
                original,
                existing_key,
                secrets,
            ),
            ConfirmAction::EditLabel { plan, form } => self.confirm_edit_label(plan, form),
            ConfirmAction::Format {
                options,
                passphrase,
                target,
            } => self.confirm_format(options, passphrase, target, typed),
        }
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
            Ok((steps, _)) => {
                Ok(self.run_steps_screen("close", &format!("locked '{mapping}'"), &steps))
            }
            Err(err) => {
                self.refresh();
                Ok(self.message("lock failed", err.to_string()))
            }
        }
    }

    pub(in crate::app) fn confirm_wipe(&mut self, device: String, typed: &str) -> Result<Screen> {
        if typed.trim() != "WIPE" {
            return Ok(self.message("not wiped", "confirmation text did not match"));
        }
        let plan = actions::wipe_plan(&device);
        let output = self.run_plan("Wiping keys...", &plan);
        self.refresh();
        if output.success {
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
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "RESTORE" {
            return Ok(self.message("not restored", "confirmation text did not match"));
        }
        let plan = actions::header_restore_plan(&device, &input);
        let output = self.run_plan("Restoring header...", &plan);
        self.refresh();
        if output.success {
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

    pub(in crate::app) fn confirm_run_plan(
        &mut self,
        title: String,
        plan: actions::CommandPlan,
        token: Option<String>,
        secrets: Vec<std::sync::Arc<SecretFile>>,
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
            "test key" => "Testing key...".into(),
            "edit keyslot" => "Editing keyslot...".into(),
            _ => format!("{title}..."),
        };
        let done = match title.as_str() {
            "unlock" => "unlocked volume".to_string(),
            "remove key" => "removed key slot".to_string(),
            "test key" => "tested key".to_string(),
            "edit keyslot" => "edited key slot".to_string(),
            other => format!("{other} completed"),
        };
        let output = self.run_plan(progress_label.as_str(), &plan);
        self.refresh();
        if output.success {
            self.discard_submitted_form();
        }
        Ok(self.finish_command(done, format!("{title} failed"), &plan.shell_line(), &output))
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
        existing_key: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
    ) -> Result<Screen> {
        let _secrets = secrets;
        if let Err(err) = actions::create_random_keyfile(&keyfile) {
            return Ok(self.message(
                "create keyfile failed",
                format!("generating keyfile {}: {err}", keyfile.display()),
            ));
        }

        let steps = actions::add_key_steps(
            &keyslot_device,
            &existing_key,
            &keyfile,
            &actions::KeySlotOptions::default(),
        );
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

    pub(in crate::app) fn confirm_mount(&mut self, target: String) -> Result<Screen> {
        if !target.starts_with('/')
            || target.starts_with('-')
            || target.chars().any(|c| c == '\0' || c.is_control())
        {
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
        Ok(self.finish_command(
            format!("mounted '{target}'"),
            format!("mount '{target}' failed"),
            &plan.shell_line(),
            &output,
        ))
    }

    pub(in crate::app) fn confirm_edit_label(
        &mut self,
        plan: actions::CommandPlan,
        form: Box<Form>,
    ) -> Result<Screen> {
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
        self.discard_submitted_form();
        Ok(self.finish_command(
            "updated label",
            "label update failed",
            &plan.shell_line(),
            &output,
        ))
    }

    pub(in crate::app) fn confirm_format(
        &mut self,
        options: FormatOptions,
        passphrase: Option<Vec<u8>>,
        target: crate::app::format::FormatTarget,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "FORMAT" {
            return Ok(self.message("not formatted", "confirmation text did not match"));
        }
        if options.key_file.is_none() && passphrase.is_none() {
            return Ok(self.message(
                "format failed",
                "a key source is required (key file or passphrase)",
            ));
        }

        // Guards (block devices).
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let mut guard_reasons = Vec::new();
        match &target {
            crate::app::format::FormatTarget::Block { path, kind } => {
                guard_reasons.extend(actions::format_device_guard_reasons(runner, fs, path));
                if matches!(kind, crate::app::format::BlockKind::Disk) {
                    let disk_name = path.rsplit('/').next().unwrap_or(path).to_string();
                    // best-effort: check common child names via lsblk scan
                    let blocks = crate::backend::lsblk::list_format_targets(runner, fs);
                    for b in blocks {
                        if matches!(b.kind, crate::backend::lsblk::BlockTargetKind::Partition)
                            && b.pkname.as_deref() == Some(disk_name.as_str())
                        {
                            for reason in actions::format_device_guard_reasons(runner, fs, &b.path) {
                                guard_reasons.push(format!("{}: {reason}", b.path));
                            }
                        }
                    }
                }
            }
            crate::app::format::FormatTarget::File { path, exists, .. } => {
                if !*exists {
                    return Ok(self.message("format failed", "file does not exist; creation not available yet"));
                }
                let path_str = path.display().to_string();
                let out = runner.run("losetup", &["-j", &path_str]);
                if out.success {
                    for line in out.stdout.lines() {
                        if let Some(dev) = line.split(':').next().map(str::trim).filter(|s| !s.is_empty()) {
                            guard_reasons.push(format!("attached to loop device {dev}"));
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
            return Ok(self.message("format blocked", msg));
        }

        if options.create_key_file {
            if let Some(path) = &options.key_file {
                actions::create_random_keyfile(path)?;
            }
        }
        let plan = if let Some(pass) = &passphrase {
            actions::format_plan_with_passphrase(&options, pass)
        } else {
            actions::format_plan(&options)
        };
        let output = self.run_plan("Formatting...", &plan);
        self.refresh();
        if !output.success {
            return Ok(self.message(
                "format failed",
                command_message_text(&plan.shell_line(), &output),
            ));
        }

        let default_name = match &target {
            crate::app::format::FormatTarget::Block { path, .. } => {
                path.rsplit('/').next().unwrap_or("volume").to_string()
            }
            crate::app::format::FormatTarget::File { path, .. } => path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("container")
                .to_string(),
        };
        let default_name = crate::app::crypttab_name_from_label(&default_name).unwrap_or(default_name);
        let keyfile_val = options
            .key_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let opts_default = if matches!(target, crate::app::format::FormatTarget::File { .. }) {
            "luks,noauto"
        } else {
            "luks"
        };
        Ok(Screen::Form(
            Form::new(
                "Format complete",
                FormPurpose::FormatPost { options, target },
                vec![
                    FormField::choice("open now", vec!["no".into(), "yes".into()], 0),
                    FormField::text("name", default_name),
                    FormField::choice("add to crypttab", vec!["yes".into(), "no".into()], 0),
                    FormField::text("key file", keyfile_val).with_browse(Browse::OpenFile),
                    FormField::text("options", opts_default),
                ],
            )
            .with_note("Volume formatted. You can open it now and/or add a crypttab entry."),
        ))
    }
}
