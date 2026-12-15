use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;

use crate::actions::{self, FormatPbkdf, LuksVersion, PlanStep, SecretFile};
use crate::benchmark;
use crate::crypttab::CrypttabDocument;
use crate::gather;
use crate::model::{Device, OpenState};
use crate::picker::{Browse, Picker, PickerOutcome};

use super::*;

fn metadata_display(value: &str) -> &str {
    if value.is_empty() {
        "(none)"
    } else {
        value
    }
}

mod confirm;
mod format;
mod forms;
pub(in crate::app) mod submit;

impl<'a> App<'a> {
    pub(super) fn handle_screen(
        &mut self,
        mut screen: Screen,
        key: KeyEvent,
    ) -> Result<(Screen, Flow)> {
        match &mut screen {
            Screen::Main => {
                if key.code == KeyCode::Char('q') && self.filter_input.is_none() {
                    return Ok((Screen::Main, Flow::Quit));
                }
                if let Some(new_screen) = self.handle_main_screen(key)? {
                    screen = new_screen;
                }
            }
            Screen::Inspect {
                report,
                device_key,
                selected,
                collapsed,
                loading,
            } => {
                if let Some(new_screen) =
                    self.handle_inspect(report, device_key, selected, collapsed, loading, key)?
                {
                    screen = new_screen;
                }
            }
            Screen::Actions { selected } => {
                if let Some(new_screen) = self.handle_actions(selected, key)? {
                    screen = new_screen;
                }
            }
            Screen::Form(form) => {
                if let Some(new_screen) = self.handle_form_screen(form, key)? {
                    screen = new_screen;
                }
            }
            Screen::Confirm {
                title: _,
                text: _,
                typed,
                action,
            } => {
                if let Some(new_screen) = self.handle_confirm(typed, action, key)? {
                    screen = new_screen;
                }
            }
            Screen::Keys {
                device,
                header,
                selected,
                ..
            } => {
                if let Some(new_screen) = self.handle_keys(device, header, selected, key)? {
                    screen = new_screen;
                }
            }
            Screen::Crypttab {
                doc,
                selected,
                dirty,
            } => {
                if let Some(new_screen) = self.handle_crypttab(doc, selected, dirty, key)? {
                    screen = new_screen;
                }
            }
            Screen::Format(state) => {
                if let Some(new_screen) = self.handle_format_screen(state, key)? {
                    screen = new_screen;
                }
            }
            Screen::Settings { selected, picker } => {
                if let Some(new_screen) = self.handle_settings(selected, picker, key)? {
                    screen = new_screen;
                }
            }
            Screen::Help { scroll, .. } => {
                if let Some(new_screen) = self.handle_help(scroll, key) {
                    screen = new_screen;
                }
            }
            Screen::Message { .. } => {
                // Messages are transient overlays: dismissing one returns to
                // the screen it was raised from.
                screen = Screen::Back;
            }
            Screen::Back | Screen::Replace(_) => {} // resolved by App::navigate
        }
        Ok((screen, Flow::Continue))
    }

    pub(super) fn handle_main_screen(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        self.handle_main_key(key)
    }

    pub(super) fn handle_inspect(
        &mut self,
        report: &mut Box<crate::model::InspectReport>,
        device_key: &str,
        selected: &mut crate::inspect_view::RowKey,
        collapsed: &mut std::collections::BTreeSet<crate::inspect_view::SectionId>,
        loading: &mut bool,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        let _ = loading;
        use crate::inspect_view::{RowKey, SectionId};
        let volume_actions = crate::app::action_items_for(&report.device);
        let sections = crate::inspect_view::build_sections(report, &volume_actions);
        *selected = crate::inspect_view::normalize_selection(&sections, collapsed, selected);
        let visible = crate::inspect_view::visible_rows(&sections, collapsed);
        let pos = visible
            .iter()
            .position(|row| &row.key == selected)
            .unwrap_or(0);
        let mut next = None;
        let toggle = |collapsed: &mut std::collections::BTreeSet<SectionId>, id: SectionId| {
            if !collapsed.remove(&id) {
                collapsed.insert(id);
            }
        };
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => next = Some(Screen::Back),
            KeyCode::Down | KeyCode::Char('j') if !visible.is_empty() => {
                *selected = visible[(pos + 1).min(visible.len() - 1)].key.clone();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                *selected = visible[pos.saturating_sub(1)].key.clone();
            }
            KeyCode::Home => {
                if let Some(first) = visible.first() {
                    *selected = first.key.clone();
                }
            }
            KeyCode::End => {
                if let Some(last) = visible.last() {
                    *selected = last.key.clone();
                }
            }
            KeyCode::PageDown if !visible.is_empty() => {
                *selected = visible[(pos + 10).min(visible.len() - 1)].key.clone();
            }
            KeyCode::PageUp => {
                *selected = visible[pos.saturating_sub(10)].key.clone();
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let headers: Vec<RowKey> = sections.iter().map(|s| RowKey::Section(s.id)).collect();
                if !headers.is_empty() {
                    let current = selected.section_id();
                    let index = headers
                        .iter()
                        .position(|h| *h == RowKey::Section(current))
                        .unwrap_or(0);
                    let next_index = if key.code == KeyCode::Tab {
                        (index + 1) % headers.len()
                    } else {
                        (index + headers.len() - 1) % headers.len()
                    };
                    *selected = headers[next_index].clone();
                }
            }
            KeyCode::Char(' ') => {
                if let RowKey::Section(id) = *selected {
                    toggle(collapsed, id);
                }
            }
            KeyCode::Enter => {
                if let RowKey::Section(id) = *selected {
                    toggle(collapsed, id);
                }
            }
            KeyCode::Char('E') => collapsed.clear(),
            KeyCode::Char('C') => {
                *collapsed = sections.iter().map(|s| s.id).collect();
            }
            KeyCode::Char('r') => {
                return Ok(Some(self.reprobe_inspect(
                    device_key.to_string(),
                    selected.clone(),
                    collapsed.clone(),
                )));
            }
            // Legacy inspect shortcuts, replaced by row actions in the
            // actions-hub task; kept working while that lands.
            KeyCode::Char('m') => {
                let entry = match &*selected {
                    RowKey::Fstab { target } => {
                        report.fstab.iter().find(|entry| &entry.target == target)
                    }
                    _ => report.fstab.first(),
                };
                if let Some(entry) = entry {
                    next = Some(self.confirm_mount(entry.target.clone())?);
                } else {
                    next = Some(Screen::Message {
                        title: "nothing to mount".into(),
                        text: "No matching fstab entry for this volume.".into(),
                    });
                }
            }
            KeyCode::Char('o') | KeyCode::Char('u') if report.device.open != OpenState::Opened => {
                let target_key = device_key.to_string();
                if let Some(new_screen) = self.unlock_default(target_key)? {
                    next = Some(new_screen);
                }
            }
            KeyCode::Char('O') | KeyCode::Char('U') if report.device.open != OpenState::Opened => {
                let target_key = device_key.to_string();
                next = Some(self.unlock_form(target_key));
            }
            KeyCode::Char('l') if report.device.open == OpenState::Opened => {
                let target_key = device_key.to_string();
                let mapping = report
                    .device
                    .mapper
                    .clone()
                    .unwrap_or_else(|| target_key.clone());
                next = Some(self.lock_volume(mapping)?);
            }
            _ => {}
        }
        *selected = crate::inspect_view::normalize_selection(
            &crate::inspect_view::build_sections(report, &volume_actions),
            collapsed,
            selected,
        );
        Ok(next)
    }

    /// Synchronous re-probe preserving folds and selection (pre-lazy-refresh).
    pub(super) fn reprobe_inspect(
        &mut self,
        device_key: String,
        selected: crate::inspect_view::RowKey,
        collapsed: std::collections::BTreeSet<crate::inspect_view::SectionId>,
    ) -> Screen {
        let ctx = self.ctx.clone();
        let target = device_key.clone();
        match self.run_animated("Inspecting...", move || {
            gather::inspect_target(&ctx, &target)
        }) {
            Ok(report) => {
                let volume_actions = crate::app::action_items_for(&report.device);
                let sections = crate::inspect_view::build_sections(&report, &volume_actions);
                let selected =
                    crate::inspect_view::normalize_selection(&sections, &collapsed, &selected);
                Screen::Inspect {
                    report: Box::new(report),
                    device_key,
                    selected,
                    collapsed,
                    loading: false,
                }
            }
            Err(err) => self.message("inspect failed", err.to_string()),
        }
    }

    pub(super) fn handle_actions(
        &mut self,
        selected: &mut usize,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        let items = self.action_items();
        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => next = Some(Screen::Back),
            KeyCode::Down | KeyCode::Char('j') => {
                *selected = (*selected + 1).min(items.len().saturating_sub(1))
            }
            KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
            KeyCode::Enter => {
                if let Some(item) = items.get(*selected).copied() {
                    if let Some(new_screen) = self.activate(item)? {
                        next = Some(new_screen);
                    }
                }
            }
            KeyCode::Char(c) if c.is_ascii_digit() => {
                let index = c.to_digit(10).unwrap_or(0) as usize;
                if index > 0 && index <= items.len() {
                    if let Some(new_screen) = self.activate(items[index - 1])? {
                        next = Some(new_screen);
                    }
                }
            }
            _ => {}
        }
        Ok(next)
    }

    pub(super) fn handle_form_screen(
        &mut self,
        form: &mut Form,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        match self.handle_form_key(form, key) {
            Ok(Some(new_screen)) => Ok(Some(new_screen)),
            Ok(None) => Ok(None),
            Err(err) => {
                form.error = Some(err.to_string());
                Ok(None)
            }
        }
    }

    pub(super) fn handle_confirm(
        &mut self,
        typed: &mut String,
        action: &ConfirmAction,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        // Tokenless confirmations need no typed input: Enter runs, Esc cancels.
        let tokenless = !action.requires_token();
        let mut next = None;
        match key.code {
            KeyCode::Esc => next = Some(Screen::Back),
            KeyCode::Backspace if !tokenless => {
                typed.pop();
            }
            KeyCode::Char(c) if !tokenless => {
                typed.push(c);
            }
            KeyCode::Enter => {
                let action = action.clone();
                let typed = typed.clone();
                next = Some(match self.run_confirmed(action, &typed) {
                    Ok(next) => next,
                    Err(err) => self.message("action failed", err.to_string()),
                });
            }
            _ => {}
        }
        Ok(next)
    }

    pub(super) fn handle_keys(
        &mut self,
        device: &str,
        header: &mut Option<crate::model::LuksHeader>,
        selected: &mut usize,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('q') => next = Some(Screen::Back),
            KeyCode::Down | KeyCode::Char('j') => {
                let len = header.as_ref().map(|h| h.keyslots.len()).unwrap_or(0);
                *selected = (*selected + 1).min(len.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
            KeyCode::Char('c') => {
                next = Some(self.add_key_form(device.to_string()));
            }
            KeyCode::Char('e') | KeyCode::Enter => {
                next = Some(self.change_key_form(device.to_string()));
            }
            KeyCode::Char('t') => {
                let slot = header
                    .as_ref()
                    .and_then(|h| h.keyslots.get(*selected))
                    .map(|slot| slot.id);
                next = Some(self.test_key_form(device.to_string(), slot));
            }
            KeyCode::Char('r') | KeyCode::Delete => {
                let enabled = header
                    .as_ref()
                    .map(|header| header.enabled_slots().len())
                    .unwrap_or(0);
                let slot = header
                    .as_ref()
                    .and_then(|h| h.keyslots.get(*selected))
                    .map(|slot| slot.id);
                if enabled <= 1 {
                    next = Some(Screen::Message {
                        title: "refusing to remove the last key".into(),
                        text: "This is the only usable key slot. Create another key first.".into(),
                    });
                } else if let Some(slot) = slot {
                    next = Some(self.remove_key_form(device.to_string(), slot));
                }
            }
            KeyCode::Char('b') => {
                next = Some(self.header_backup_form(device.to_string()));
            }
            KeyCode::Char('w') => {
                next = Some(self.wipe_form(device.to_string()));
            }
            _ => {}
        }
        Ok(next)
    }

    pub(super) fn handle_crypttab(
        &mut self,
        doc: &mut CrypttabDocument,
        selected: &mut usize,
        dirty: &mut bool,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                if *dirty {
                    next = Some(Screen::Confirm {
                        title: "Discard changes?".into(),
                        text: "Crypttab has unsaved changes. Type 'discard' to leave.".into(),
                        typed: String::new(),
                        action: ConfirmAction::ForceClose {
                            mapping: "__discard__".into(),
                            force: false,
                        },
                    });
                } else {
                    next = Some(Screen::Back);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let len = doc.entries().len();
                *selected = (*selected + 1).min(len.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
            KeyCode::Char('c') => {
                next = Some(self.crypttab_form_from_doc(doc, None));
            }
            KeyCode::Char('e') | KeyCode::Enter => {
                let name = doc.entries().get(*selected).map(|entry| entry.name.clone());
                if let Some(name) = name {
                    next = Some(self.crypttab_form_from_doc(doc, Some(name)));
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                let name = doc.entries().get(*selected).map(|entry| entry.name.clone());
                if let Some(name) = name {
                    doc.remove(&name);
                    *dirty = true;
                    let len = doc.entries().len();
                    *selected = if len == 0 {
                        0
                    } else {
                        (*selected).min(len - 1)
                    };
                }
            }
            KeyCode::Char('s') => {
                let warnings = crypttab_warnings(&self.ctx, doc);
                match doc.save_with_backup(&self.ctx.crypttab_path) {
                    Ok(backup) => {
                        *dirty = false;
                        let mut text = match backup {
                            Some(path) => format!(
                                "Saved {}. Backup: {}",
                                self.ctx.crypttab_path.display(),
                                path.display()
                            ),
                            None => format!("Saved {}", self.ctx.crypttab_path.display()),
                        };
                        self.refresh();
                        if warnings.is_empty() {
                            self.set_status(StatusKind::Success, "saved crypttab", Some(text));
                        } else {
                            text.push_str("\nWarnings:\n");
                            text.push_str(&warnings.join("\n"));
                            next = Some(self.message("crypttab saved", text));
                        }
                    }
                    Err(err) => {
                        next = Some(Screen::Message {
                            title: "save failed".into(),
                            text: err.to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
        Ok(next)
    }

    pub(super) fn handle_settings(
        &mut self,
        selected: &mut usize,
        picker: &mut Option<Picker>,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        if let Some(active) = picker.as_mut() {
            match active.handle_key(key, self.ctx.fs) {
                PickerOutcome::None => return Ok(None),
                PickerOutcome::Cancel => {
                    *picker = None;
                    return Ok(None);
                }
                PickerOutcome::Selected(path) => {
                    *picker = None;
                    let value = path.to_string_lossy().into_owned();
                    match *selected {
                        4 => match crate::app::settings::normalize_keyfile_dir(&value) {
                            Ok(normalized) => {
                                match crate::app::settings::keyfile_dir_check(
                                    &normalized,
                                    self.ctx.fs,
                                ) {
                                    Ok(warnings) if warnings.is_empty() => {
                                        self.settings.keyfile_dir = normalized;
                                    }
                                    Ok(warnings) => {
                                        let mut form = Form::new(
                                            "key directory",
                                            FormPurpose::SettingsKeyDir,
                                            vec![FormField::text(
                                                "path",
                                                normalized.to_string_lossy(),
                                            )
                                            .with_browse(Browse::SelectDir)],
                                        );
                                        form.warning_confirmed = true;
                                        form.error = Some(format!(
                                            "warning: {}. Press Enter again to accept.",
                                            warnings.join("; ")
                                        ));
                                        return Ok(Some(Screen::Form(form)));
                                    }
                                    Err(err) => {
                                        return Ok(Some(
                                            self.message("invalid key directory", err),
                                        ));
                                    }
                                }
                            }
                            Err(err) => {
                                return Ok(Some(self.message("invalid key directory", err)));
                            }
                        },
                        5 => match crate::app::settings::normalize_absolute_path(&value) {
                            Ok(normalized) => {
                                self.ctx.crypttab_path = normalized;
                                // A parked editor document belongs to the previous path.
                                self.crypttab_tab = None;
                                self.refresh();
                            }
                            Err(err) => {
                                return Ok(Some(self.message("invalid crypttab path", err)));
                            }
                        },
                        _ => {}
                    }
                    return Ok(None);
                }
            }
        }

        let open_picker = key.code == KeyCode::F(2)
            || (key.code == KeyCode::Char('o') && key.modifiers.contains(KeyModifiers::CONTROL));
        if open_picker {
            match *selected {
                4 => {
                    *picker = Some(Picker::open(
                        &self.settings.keyfile_dir.to_string_lossy(),
                        Browse::SelectDir,
                        None,
                        self.ctx.fs,
                    ));
                    return Ok(None);
                }
                5 => {
                    *picker = Some(Picker::open(
                        &self.ctx.crypttab_path.to_string_lossy(),
                        Browse::OpenFile,
                        None,
                        self.ctx.fs,
                    ));
                    return Ok(None);
                }
                _ => {}
            }
        }

        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => next = Some(Screen::Back),
            KeyCode::Down | KeyCode::Char('j') => {
                *selected = (*selected + 1).min(SETTINGS_ROWS - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('+') | KeyCode::Enter => match *selected {
                0 => {
                    self.settings.target_unlock_secs += 1.0;
                }
                1 => self.ctx.workers = next_workers(self.ctx.workers),
                2 => self.settings.color = !self.settings.color,
                3 => self.ctx.df_human = !self.ctx.df_human,
                4 => {
                    next = Some(Screen::Form(Form::new(
                        "key directory",
                        FormPurpose::SettingsKeyDir,
                        vec![
                            FormField::text("path", self.settings.keyfile_dir.to_string_lossy())
                                .with_browse(Browse::SelectDir),
                        ],
                    )));
                }
                5 => {
                    next = Some(Screen::Form(Form::new(
                        "crypttab path",
                        FormPurpose::SettingsCrypttab,
                        vec![
                            FormField::text("path", self.ctx.crypttab_path.to_string_lossy())
                                .with_browse(Browse::OpenFile),
                        ],
                    )));
                }
                _ => {}
            },
            KeyCode::Left | KeyCode::Char('-') => match *selected {
                0 => {
                    self.settings.target_unlock_secs =
                        (self.settings.target_unlock_secs - 1.0).max(1.0);
                }
                1 => self.ctx.workers = next_workers(self.ctx.workers),
                2 => self.settings.color = !self.settings.color,
                3 => self.ctx.df_human = !self.ctx.df_human,
                _ => {}
            },
            _ => {}
        }
        Ok(next)
    }

    pub(super) fn handle_help(&mut self, scroll: &mut u16, key: KeyEvent) -> Option<Screen> {
        let mut next = None;
        match key.code {
            KeyCode::Esc
            | KeyCode::Char('q')
            | KeyCode::Char('h')
            | KeyCode::Char('?')
            | KeyCode::F(1) => next = Some(Screen::Back),
            KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
            KeyCode::PageDown => *scroll = scroll.saturating_add(10),
            KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
            _ => {}
        }
        next
    }

    pub(super) fn handle_main_key(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        if self.filter_input.is_some() {
            match key.code {
                KeyCode::Esc => {
                    self.filter = self.filter_before_input.clone();
                    self.filter_input = None;
                    self.clamp_selection();
                }
                KeyCode::Enter => {
                    self.filter_input = None;
                    self.selected = 0;
                }
                KeyCode::Backspace => {
                    if let Some(input) = &mut self.filter_input {
                        input.pop();
                        self.filter = input.clone();
                    }
                    self.selected = 0;
                    self.clamp_selection();
                }
                KeyCode::Char(c) => {
                    if let Some(input) = &mut self.filter_input {
                        input.push(c);
                        self.filter = input.clone();
                    }
                    self.selected = 0;
                    self.clamp_selection();
                }
                _ => {}
            }
            return Ok(None);
        }
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                let len = self.visible_indices().len();
                if len > 0 {
                    self.selected = (self.selected + 1).min(len - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => {
                self.selected = self.visible_indices().len().saturating_sub(1);
            }
            KeyCode::Char('/') => {
                self.filter_before_input = self.filter.clone();
                self.filter_input = Some(self.filter.clone());
            }
            KeyCode::Char('S') => self.sort = self.sort.next(),
            KeyCode::Char('R') => self.sort_desc = !self.sort_desc,
            KeyCode::Char('r') | KeyCode::F(5) => self.refresh(),
            KeyCode::Enter => {
                return Ok(Some(Screen::Actions { selected: 0 }));
            }
            KeyCode::Char('i') => return self.open_inspect(),
            KeyCode::Char('o') | KeyCode::Char('u') => {
                if let Some(device) = self.selected_device() {
                    if device.open != OpenState::Opened {
                        return self.unlock_default(device.key.clone());
                    }
                }
            }
            KeyCode::Char('O') | KeyCode::Char('U') => {
                if let Some(device) = self.selected_device() {
                    if device.open != OpenState::Opened {
                        return Ok(Some(self.unlock_form(device.key.clone())));
                    }
                }
            }
            KeyCode::Char('l') => {
                if let Some(device) = self.selected_device() {
                    if device.open == OpenState::Opened {
                        let mapping = device.mapper.clone().unwrap_or_else(|| device.key.clone());
                        return Ok(Some(self.lock_volume(mapping)?));
                    }
                }
            }
            KeyCode::Char('K') => {
                if let Some(device) = self.selected_device() {
                    if device.luks_capable() {
                        let key = device.key.clone();
                        return Ok(Some(self.keys_screen(key)));
                    }
                }
            }
            KeyCode::Char('p') => {
                if let Some(device) = self.selected_device() {
                    if device.luks_capable() {
                        let key = device.key.clone();
                        return Ok(Some(self.change_key_form(key)));
                    }
                }
            }
            KeyCode::Char('b') => {
                if let Some(device) = self.selected_device() {
                    if device.luks_capable() {
                        let key = device.key.clone();
                        return Ok(Some(self.header_backup_form(key)));
                    }
                }
            }
            KeyCode::Char('L') | KeyCode::F(2) => {
                if let Some(device) = self.selected_device() {
                    if device.editable_labels() {
                        let key = device.key.clone();
                        return Ok(Some(self.edit_label_form(key)));
                    }
                }
            }
            KeyCode::Char('a') => {
                return Ok(Some(Screen::Form(
                    Form::new(
                        "Add file container",
                        FormPurpose::AddFilePick,
                        vec![FormField::text("file path", "").with_browse(Browse::OpenFile)],
                    )
                    .with_note("Select an existing file container to add to the list."),
                )));
            }
            KeyCode::Char('f') => return self.format_screen(),
            KeyCode::Char(',') => {
                return Ok(Some(Screen::Settings {
                    selected: 0,
                    picker: None,
                }))
            }
            _ => {}
        }
        Ok(None)
    }

    pub(super) fn open_inspect(&mut self) -> Result<Option<Screen>> {
        let Some(device) = self.selected_device() else {
            return Ok(None);
        };
        let key = device.key.clone();
        let ctx = self.ctx.clone();
        let device_key = key.clone();
        match self.run_animated("Inspecting...", move || gather::inspect_target(&ctx, &key)) {
            Ok(report) => {
                let volume_actions = crate::app::action_items_for(&report.device);
                let sections = crate::inspect_view::build_sections(&report, &volume_actions);
                Ok(Some(Screen::Inspect {
                    collapsed: crate::inspect_view::default_collapsed(&sections),
                    report: Box::new(report),
                    device_key,
                    selected: crate::inspect_view::RowKey::Section(
                        crate::inspect_view::SectionId::Overview,
                    ),
                    loading: false,
                }))
            }
            Err(err) => Ok(Some(self.message("inspect failed", err.to_string()))),
        }
    }

    pub(super) fn message(&self, title: impl Into<String>, text: impl Into<String>) -> Screen {
        Screen::Message {
            title: title.into(),
            text: text.into(),
        }
    }

    /// Report a command result. Success becomes a non-blocking status line and
    /// returns to the previous screen; failure stays a modal message that has
    /// to be acknowledged.
    ///
    /// `success` and `failure` are past-tense and name their target, so a
    /// status that stays up while idle reads as the last completed action,
    /// never as a claim about the current state.
    pub(super) fn finish_command(
        &mut self,
        success: impl Into<String>,
        failure: impl Into<String>,
        command: &str,
        output: &crate::backend::CommandOutput,
    ) -> Screen {
        let text = command_message_text(command, output);
        if output.success {
            self.set_status(StatusKind::Success, success, Some(text));
            Screen::Back
        } else {
            self.message(failure, text)
        }
    }

    pub(super) fn activate(&mut self, item: ActionItem) -> Result<Option<Screen>> {
        Ok(match item {
            ActionItem::EditCrypttab => match self.edit_crypttab() {
                Ok(screen) => screen,
                Err(err) => Some(self.message("crypttab read failed", err.to_string())),
            },
            _ => {
                let Some(key) = self.selected_key() else {
                    return Ok(None);
                };
                match item {
                    ActionItem::Inspect => self.open_inspect()?,
                    ActionItem::Unlock => self.unlock_default(key)?,
                    ActionItem::UnlockDialog => Some(self.unlock_form(key)),
                    ActionItem::Lock => Some(
                        self.lock_volume(
                            self.selected_device()
                                .and_then(|device| device.mapper.clone())
                                .unwrap_or(key),
                        )?,
                    ),
                    ActionItem::Keys => Some(self.keys_screen(key)),
                    ActionItem::ChangePassphrase => Some(self.change_key_form(key)),
                    ActionItem::BackupHeader => Some(self.header_backup_form(key)),
                    ActionItem::EditLabel => Some(self.edit_label_form(key)),
                    ActionItem::RestoreHeader => Some(self.header_restore_form(key)),
                    ActionItem::Wipe => Some(self.wipe_form(key)),
                    _ => None,
                }
            }
        })
    }

    /// Unlock with the default action: crypttab entries with a key file open
    /// directly, everything else falls back to the key/passphrase dialog.
    pub(super) fn unlock_default(&mut self, target: String) -> Result<Option<Screen>> {
        let entries = match self.ctx.entries() {
            Ok(entries) => entries,
            Err(err) => return Ok(Some(self.message("unlock failed", err.to_string()))),
        };
        let has_keyfile = crate::crypttab::find_by_name(&entries, &target)
            .is_some_and(|entry| entry.has_keyfile());
        if has_keyfile {
            self.quick_unlock(target)
        } else {
            Ok(Some(self.unlock_form(target)))
        }
    }

    /// Open a crypttab volume using its configured key file and options,
    /// without asking for anything.
    pub(super) fn quick_unlock(&mut self, target: String) -> Result<Option<Screen>> {
        let plan = actions::plan_open(&self.ctx, &target, None);
        let plan = match plan {
            Ok(plan) => plan,
            Err(err) => return Ok(Some(self.message("unlock failed", err.to_string()))),
        };
        let output = self.run_plan("Unlocking...", &plan);
        self.refresh();
        Ok(Some(self.finish_command(
            format!("unlocked '{target}'"),
            format!("unlock '{target}' failed"),
            &plan.shell_line(),
            &output,
        )))
    }

    /// Lock a volume. An unmounted volume is closed right away; an active
    /// mount still needs an explicit `lazy` or `force` choice.
    pub(super) fn lock_volume(&mut self, mapping: String) -> Result<Screen> {
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let mapping_for_mounts = mapping.clone();
        let mounts = self.run_animated("Checking mounts...", move || {
            mapping_mounts(runner, fs, &mapping_for_mounts)
        });
        if mounts.is_empty() {
            return self.confirm_force_close(mapping, false, "");
        }
        Ok(Screen::Confirm {
            title: format!("Lock {mapping}"),
            text: format!(
                "Active mounts:\n  {}\n\nType 'lazy' to lazy-unmount first, or 'force' to close anyway.",
                mounts.join(", ")
            ),
            typed: String::new(),
            action: ConfirmAction::ForceClose {
                mapping,
                force: true,
            },
        })
    }

    pub(super) fn run_steps_screen(
        &mut self,
        title: &str,
        done: &str,
        steps: &[PlanStep],
    ) -> Screen {
        let runner = self.ctx.runner;
        let progress_label = match title {
            "close" => "Locking...".into(),
            "create key" => "Creating key...".into(),
            _ => format!("{title}..."),
        };
        let result = self.run_animated(progress_label.as_str(), move || {
            actions::run_steps(runner, steps)
        });
        self.refresh();
        match result {
            Ok(results) => {
                let text = results
                    .iter()
                    .map(|(label, output)| {
                        let stdout = output.stdout.trim();
                        if stdout.is_empty() {
                            format!("{label}: ok")
                        } else {
                            format!("{label}: ok ({stdout})")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                self.set_status(StatusKind::Success, done, Some(text));
                Screen::Back
            }
            Err(err) => self.message("action failed", err.to_string()),
        }
    }

    pub(super) fn keys_screen(&mut self, device: String) -> Screen {
        let ctx = self.ctx.clone();
        let device_for_probe = device.clone();
        let header = match self.run_animated("Reading keys...", move || {
            gather::inspect_target(&ctx, &device_for_probe)
        }) {
            Ok(report) => report.device.header.header().cloned(),
            Err(err) => return self.message("key probe failed", err.to_string()),
        };
        let name = device.rsplit('/').next().unwrap_or(&device);
        let backup_exists = actions::default_header_backup_path(name).exists();
        Screen::Keys {
            device,
            header,
            selected: 0,
            backup_exists,
        }
    }
}
