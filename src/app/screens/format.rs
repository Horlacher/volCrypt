use super::*;
use crate::app::format::{BlockKind, FormatTarget};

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
            KeyCode::Down | KeyCode::Char('j') => {
                if !state.targets.is_empty() {
                    state.selected = (state.selected + 1).min(state.targets.len() - 1);
                    state.error = None;
                    self.sync_format_target(state);
                    self.probe_format_target(state);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                state.selected = state.selected.saturating_sub(1);
                state.error = None;
                self.sync_format_target(state);
                self.probe_format_target(state);
            }
            KeyCode::Char('r') => {
                return self.format_screen();
            }
            KeyCode::Char('f') => {
                return Ok(Some(self.format_file_picker(state)));
            }
            KeyCode::Char('v') => {
                state.version = match state.version {
                    LuksVersion::Luks1 => LuksVersion::Luks2,
                    LuksVersion::Luks2 => LuksVersion::Luks1,
                };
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
                let Some(row) = state.targets.get(state.selected).cloned() else {
                    state.error = Some("select a target first".into());
                    return Ok(None);
                };
                if row.is_file_picker() {
                    return Ok(Some(self.format_file_picker(state)));
                }
                match &row.target {
                    FormatTarget::File { exists: false, path, .. } => {
                        state.error = Some(format!(
                            "file {} does not exist; create-file is not available yet",
                            path.display()
                        ));
                        return Ok(None);
                    }
                    FormatTarget::File { path, .. } if path.as_os_str().is_empty() => {
                        return Ok(Some(self.format_file_picker(state)));
                    }
                    _ => {}
                }
                self.sync_format_target(state);
                self.probe_format_target(state);
                if state.options.device.is_empty() {
                    state.error = Some("select a target first".into());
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

    pub(in crate::app) fn format_file_picker(&self, state: &FormatState) -> Screen {
        Screen::Form(
            Form::new(
                "Select file container",
                FormPurpose::FormatPickFile {
                    state: Box::new(state.clone()),
                },
                vec![FormField::text("file path", "").with_browse(Browse::OpenFile)],
            )
            .with_note("Select an existing file to format as a LUKS container."),
        )
    }


    pub(in crate::app) fn sync_format_target(&mut self, state: &mut FormatState) {
        let Some(row) = state.targets.get(state.selected) else {
            state.target = None;
            state.options.device.clear();
            return;
        };
        if row.is_file_picker() {
            state.target = None;
            state.options.device.clear();
            return;
        }
        state.target = Some(row.target.clone());
        match &row.target {
            FormatTarget::Block { path, .. } => {
                state.options.device = path.clone();
            }
            FormatTarget::File { path, .. } => {
                state.options.device = path.display().to_string();
            }
        }
    }

    pub(in crate::app) fn probe_format_target(&mut self, state: &mut FormatState) {
        let Some(idx) = state.targets.get(state.selected).map(|_| state.selected) else {
            return;
        };
        if state.targets[idx].probed || state.targets[idx].is_file_picker() {
            return;
        }
        let target = state.targets[idx].target.clone();
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let (identity, warnings) = match &target {
            FormatTarget::Block { path, kind } => {
                let path_for_id = path.clone();
                let identity = self
                    .run_animated("Inspecting target...", move || {
                        crate::backend::lsblk::fs_identity(runner, &path_for_id)
                    })
                    .map(|info| {
                        let mut parts = vec![info.fstype];
                        if let Some(label) = info.label.filter(|v| !v.is_empty()) {
                            parts.push(format!("label={label}"));
                        }
                        if let Some(uuid) = info.uuid.filter(|v| !v.is_empty()) {
                            parts.push(format!("uuid={uuid}"));
                        }
                        parts.join(" ")
                    });
                let mut warnings = self
                    .run_animated("Checking guards...", move || {
                        actions::format_device_guard_reasons(runner, fs, path)
                    });
                if matches!(kind, BlockKind::Disk) {
                    let disk_name = path.rsplit('/').next().unwrap_or(path).to_string();
                    let children: Vec<String> = state
                        .targets
                        .iter()
                        .filter_map(|row| match &row.target {
                            FormatTarget::Block {
                                path: child_path,
                                kind: BlockKind::Partition,
                            } => {
                                let child_name =
                                    child_path.rsplit('/').next().unwrap_or(child_path);
                                let by_pkname = row
                                    .pkname
                                    .as_deref()
                                    .is_some_and(|pk| pk == disk_name);
                                let by_name = child_name.starts_with(&disk_name)
                                    && child_name.len() > disk_name.len();
                                (by_pkname || by_name).then(|| child_path.clone())
                            }
                            _ => None,
                        })
                        .collect();
                    for child in children {
                        let child_reasons = self.run_animated("Checking guards...", {
                            let child = child.clone();
                            move || actions::format_device_guard_reasons(runner, fs, &child)
                        });
                        for reason in child_reasons {
                            warnings.push(format!("{child}: {reason}"));
                        }
                    }
                }
                warnings.sort();
                warnings.dedup();
                (identity, warnings)
            }
            FormatTarget::File { path, exists, .. } => {
                let mut warnings = Vec::new();
                let identity = if *exists {
                    let path_str = path.display().to_string();
                    let id = self
                        .run_animated("Inspecting file...", move || {
                            crate::backend::lsblk::fs_identity(runner, &path_str)
                        })
                        .map(|info| info.fstype);
                    // attached-loop warning
                    let path_buf = path.clone();
                    let attached = self.run_animated("Checking mounts...", move || {
                        find_attached_loop(runner, fs, &path_buf)
                    });
                    if let Some(loop_dev) = attached {
                        warnings.push(format!("attached to loop device {loop_dev}"));
                        let loop_reasons = self.run_animated("Checking guards...", move || {
                            actions::format_device_guard_reasons(runner, fs, &loop_dev)
                        });
                        warnings.extend(loop_reasons);
                    }
                    id
                } else {
                    warnings.push("file does not exist (creation not available yet)".into());
                    None
                };
                (identity, warnings)
            }
        };
        if let Some(row) = state.targets.get_mut(idx) {
            row.identity = identity;
            row.warnings = warnings;
            row.probed = true;
        }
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

fn find_attached_loop(
    runner: &dyn crate::backend::CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    path: &std::path::Path,
) -> Option<String> {
    let target = fs
        .resolve_link(&path.display().to_string())
        .unwrap_or_else(|| path.display().to_string());
    let out = runner.run("losetup", &["-j", &target]);
    if !out.success {
        return None;
    }
    out.stdout
        .lines()
        .next()
        .and_then(|line| line.split(':').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
