use super::*;

impl<'a> App<'a> {
    pub(in crate::app) fn handle_format_screen(
        &mut self,
        state: &mut FormatState,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        self.handle_format_key(state, key)
    }

    pub(in crate::app) fn handle_format_key(
        &mut self,
        state: &mut FormatState,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(Some(Screen::Back)),
            KeyCode::Down | KeyCode::Char('j') if !state.partitions.is_empty() => {
                state.selected = (state.selected + 1).min(state.partitions.len() - 1);
                state.error = None;
                self.sync_format_device(state);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                state.selected = state.selected.saturating_sub(1);
                state.error = None;
                self.sync_format_device(state);
            }
            KeyCode::Char('1') => {
                state.version = LuksVersion::Luks1;
                state.recommendation = None;
                state.error = None;
                self.sync_format_options(state);
            }
            KeyCode::Char('2') => {
                state.version = LuksVersion::Luks2;
                state.recommendation = None;
                state.error = None;
                self.sync_format_options(state);
            }
            KeyCode::Char('K') => {
                let name = state.options.device.rsplit('/').next().unwrap_or("volume");
                state.error = None;
                return Ok(Some(Screen::Form(Form::new(
                    "Create keyfile",
                    FormPurpose::FormatKeyfile {
                        state: Box::new(state.clone()),
                    },
                    vec![
                        FormField::text("keyfile path", format!("/etc/volume-keys/{name}.key"))
                            .with_browse(Browse::SaveFile),
                    ],
                ))));
            }
            KeyCode::Char('L') => {
                if state.version != LuksVersion::Luks2 {
                    state.error = Some("label is only supported on LUKS2".into());
                } else {
                    state.error = None;
                    return Ok(Some(Screen::Form(Form::new(
                        "LUKS2 label",
                        FormPurpose::FormatLabels {
                            state: Box::new(state.clone()),
                        },
                        vec![FormField::text(
                            "label",
                            state.options.label.clone().unwrap_or_default(),
                        )
                        .with_placeholder("(no label)")],
                    ))));
                }
            }
            KeyCode::Char('m') => {
                if let FormatPbkdf::Argon2id { memory_kib, .. } = &mut state.options.pbkdf {
                    *memory_kib = match *memory_kib {
                        262_144 => 524_288,
                        524_288 => 1_048_576,
                        1_048_576 => 2_097_152,
                        _ => 262_144,
                    };
                    state.error = None;
                } else {
                    state.error = Some("memory is only applicable to LUKS2 (argon2id)".into());
                }
            }
            KeyCode::Char('t') => {
                if let FormatPbkdf::Argon2id { iter_time_ms, .. } = &mut state.options.pbkdf {
                    *iter_time_ms = if *iter_time_ms >= 5000 {
                        500
                    } else {
                        *iter_time_ms + 500
                    };
                    state.error = None;
                } else {
                    state.error = Some("time cost is only applicable to LUKS2 (argon2id)".into());
                }
            }
            KeyCode::Char('i') => {
                if let FormatPbkdf::Pbkdf2 { iterations } = &mut state.options.pbkdf {
                    *iterations = if *iterations >= 1_000_000 {
                        50_000
                    } else {
                        *iterations * 2
                    };
                    state.error = None;
                } else {
                    state.error = Some("iterations are only applicable to LUKS1 (PBKDF2)".into());
                }
            }
            KeyCode::Char('b') => {
                let runner = self.ctx.runner;
                let out = self.run_animated("Benchmarking...", move || {
                    runner.run("cryptsetup", &["benchmark"])
                });
                if out.success {
                    let bench = benchmark::parse(&out.stdout);
                    let rec = match state.version {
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
                    apply_recommendation(state, rec.clone());
                    state.benchmark = Some(bench);
                    state.recommendation = rec;
                    state.error = None;
                } else {
                    state.error = Some("cryptsetup benchmark failed".into());
                }
            }
            KeyCode::Enter => {
                if state.options.device.is_empty() {
                    state.error = Some("select a partition first".into());
                } else if state.options.key_file.is_none() {
                    state.error =
                        Some("a key source is required: press K to create a key file".into());
                } else {
                    state.error = None;
                    return Ok(Some(Screen::Confirm {
                        title: "Format device".into(),
                        text: format!(
                            "{}\nType 'FORMAT' to confirm.",
                            actions::format_plan(&state.options).shell_line()
                        ),
                        typed: String::new(),
                        action: ConfirmAction::Format {
                            options: state.options.clone(),
                        },
                    }));
                }
            }
            _ => {}
        }
        Ok(None)
    }

    pub(in crate::app) fn sync_format_device(&mut self, state: &mut FormatState) {
        let device = match state.partitions.get(state.selected).cloned() {
            Some(device) => device,
            None => return,
        };
        state.options.device = device.clone();
        let runner = self.ctx.runner;
        let identity_device = device.clone();
        state.warning = self
            .run_animated("Inspecting partition...", move || {
                crate::backend::lsblk::fs_identity(runner, &identity_device)
            })
            .map(|fs| {
                format!(
                    "{device} looks used ({}) - formatting destroys it",
                    fs.fstype
                )
            });
    }

    pub(in crate::app) fn sync_format_options(&self, state: &mut FormatState) {
        let mut options = state.options.clone();
        let reset = FormatOptions::defaults(state.options.device.clone(), state.version);
        options.version = state.version;
        options.pbkdf = reset.pbkdf.clone();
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
                options.pbkdf = FormatPbkdf::Argon2id {
                    memory_kib: *memory_kib,
                    iter_time_ms: (*estimated_secs).max(1) * 1000,
                    threads: *threads,
                };
            }
            (Some(benchmark::Recommendation::Pbkdf2 { iterations, .. }), LuksVersion::Luks1) => {
                options.pbkdf = FormatPbkdf::Pbkdf2 {
                    iterations: *iterations,
                };
            }
            _ => {}
        }
        state.options = options;
    }
}
