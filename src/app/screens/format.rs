use super::*;
use crate::app::format::{FormatTarget, TargetRow, FORMAT_PAGE_ROWS};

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
            KeyCode::Down | KeyCode::Char('j') if !state.targets.is_empty() => {
                let index = state.selected + 1;
                self.move_format_selection(state, index);
                return Ok(Some(Screen::Format(state.clone())));
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let index = state.selected.saturating_sub(1);
                self.move_format_selection(state, index);
                return Ok(Some(Screen::Format(state.clone())));
            }
            KeyCode::PageDown => {
                let index = state.selected + FORMAT_PAGE_ROWS;
                self.move_format_selection(state, index);
                return Ok(Some(Screen::Format(state.clone())));
            }
            KeyCode::PageUp => {
                let index = state.selected.saturating_sub(FORMAT_PAGE_ROWS);
                self.move_format_selection(state, index);
                return Ok(Some(Screen::Format(state.clone())));
            }
            KeyCode::Home => {
                self.move_format_selection(state, 0);
                return Ok(Some(Screen::Format(state.clone())));
            }
            KeyCode::End => {
                let index = state.targets.len().saturating_sub(1);
                self.move_format_selection(state, index);
                return Ok(Some(Screen::Format(state.clone())));
            }
            KeyCode::Char('r') => {
                // Rescan rebuilds the target list from lsblk alone; carry
                // picked file rows over so they do not vanish.
                let preserved: Vec<TargetRow> = state
                    .targets
                    .iter()
                    .filter(|row| {
                        matches!(&row.target, FormatTarget::File { path, .. }
                            if !path.as_os_str().is_empty())
                    })
                    .cloned()
                    .collect();
                return match self.format_screen()? {
                    Some(Screen::Format(mut new_state)) => {
                        let mut first_preserved = None;
                        for mut row in preserved {
                            let already = new_state
                                .targets
                                .iter()
                                .any(|r| r.target.display_path() == row.target.display_path());
                            if already {
                                continue;
                            }
                            row.identity = None;
                            row.warnings.clear();
                            row.probed = false;
                            let insert_at = new_state.targets.len().saturating_sub(1);
                            new_state.targets.insert(insert_at, row);
                            if first_preserved.is_none() {
                                first_preserved = Some(insert_at);
                            }
                        }
                        if let Some(index) = first_preserved {
                            new_state.selected = index;
                            self.sync_format_target(&mut new_state);
                        }
                        Ok(Some(Screen::Format(new_state)))
                    }
                    other => Ok(other),
                };
            }
            KeyCode::Char('f') => {
                return Ok(Some(self.format_file_picker(state)));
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
                    FormatTarget::File { path, .. } if path.as_os_str().is_empty() => {
                        return Ok(Some(self.format_file_picker(state)));
                    }
                    // `File { exists: false }` rows are pending creations:
                    // the options form carries the size field for them and
                    // the file is created only after confirmation.
                    _ => {}
                }
                self.sync_format_target(state);
                self.queue_format_probe(state);
                state.error = None;
                return Ok(Some(self.format_options_form(state)));
            }
            _ => {}
        }
        Ok(None)
    }

    fn move_format_selection(&mut self, state: &mut FormatState, index: usize) {
        if state.targets.is_empty() {
            return;
        }
        state.selected = index.min(state.targets.len() - 1);
        state.error = None;
        self.sync_format_target(state);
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
            .with_note(
                "Select an existing file to format, or type a new path to create a file container.",
            ),
        )
    }

    pub(in crate::app) fn format_options_form(&self, state: &FormatState) -> Screen {
        let target = state.target.clone();
        let mut form = Form::new(
            "Format options",
            FormPurpose::FormatOptions {
                state: Box::new(state.clone()),
                parked: Vec::new(),
            },
            Vec::new(),
        );
        form.note = target
            .as_ref()
            .map(|t| format!("Target: {} ({})", t.display_path(), t.kind_label()));
        sync_format_form_with_backup_dir(
            &mut form,
            &self.settings.keyfile_dir,
            &self.ctx.backup_dir,
        );
        let target_name = target.as_ref().map(FormatTarget::keyfile_name);
        self.fill_format_keyfile_default(&mut form, target_name.as_deref());
        Screen::Form(form)
    }

    /// Rebuild the format options fields after a choice changed, keeping the
    /// generated keyfile proposal in sync with the key source.
    pub(in crate::app) fn sync_format_choices(&self, form: &mut Form) {
        sync_format_form_with_backup_dir(form, &self.settings.keyfile_dir, &self.ctx.backup_dir);
        let target_name = match &form.purpose {
            FormPurpose::FormatOptions { state, .. } => {
                state.target.as_ref().map(FormatTarget::keyfile_name)
            }
            _ => None,
        };
        self.fill_format_keyfile_default(form, target_name.as_deref());
    }

    fn fill_format_keyfile_default(&self, form: &mut Form, target_name: Option<&str>) {
        if form.value_by_label("key source") != FORMAT_KEY_SOURCE_CREATE {
            return;
        }
        let Some(name) = target_name else {
            return;
        };
        let Some(field) = form
            .fields
            .iter_mut()
            .find(|field| field.label == "new keyfile")
        else {
            return;
        };
        if field.value.is_empty() {
            field.value = crate::app::form::available_generated_keyfile_path_in(
                &self.settings.keyfile_dir,
                name,
            )
            .to_string_lossy()
            .into_owned();
            form.cursor = field.value.chars().count();
        }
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

    #[cfg(test)]
    pub(in crate::app) fn probe_format_target(&mut self, state: &mut FormatState) {
        let Some(idx) = state.targets.get(state.selected).map(|_| state.selected) else {
            return;
        };
        if state.targets[idx].probed || state.targets[idx].is_file_picker() {
            return;
        }
        let target = state.targets[idx].target.clone();
        let child_paths = match &target {
            FormatTarget::Block {
                path,
                kind: crate::app::format::BlockKind::Disk,
            } => crate::app::format::disk_child_paths(path, &state.targets),
            _ => Vec::new(),
        };
        let (identity, warnings) =
            crate::app::format::probe_format_target_work(&self.ctx, &target, &child_paths);
        if let Some(row) = state.targets.get_mut(idx) {
            row.identity = identity;
            row.warnings = warnings;
            row.probed = true;
        }
    }
}
