use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;

use crate::actions::{self, FormatPbkdf, LuksVersion, PlanStep, SecretFile};
use crate::benchmark;
use crate::crypttab::CrypttabDocument;
use crate::gather;
use crate::model::{Device, OpenState};
use crate::picker::{Browse, Picker, PickerOutcome};

use super::form::*;
use super::*;

fn metadata_display(value: &str) -> &str {
    if value.is_empty() {
        "(none)"
    } else {
        value
    }
}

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
                scroll,
                fstab_selected,
            } => {
                if let Some(new_screen) =
                    self.handle_inspect(report, scroll, fstab_selected, key)?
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
            Screen::Settings { selected } => {
                if let Some(new_screen) = self.handle_settings(selected, key) {
                    screen = new_screen;
                }
            }
            Screen::Help { scroll } => {
                if let Some(new_screen) = self.handle_help(scroll, key) {
                    screen = new_screen;
                }
            }
            Screen::Message { next, .. } => {
                if let Some(new_screen) = self.handle_message(next) {
                    screen = new_screen;
                }
            }
            Screen::Back => {} // resolved by App::navigate
        }
        Ok((screen, Flow::Continue))
    }

    pub(super) fn handle_main_screen(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        self.handle_main_key(key)
    }

    pub(super) fn handle_inspect(
        &mut self,
        report: &mut Box<crate::model::InspectReport>,
        scroll: &mut u16,
        fstab_selected: &mut usize,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        let report = report.as_ref();
        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => next = Some(Screen::Back),
            KeyCode::Char('m') => {
                let entry = report
                    .fstab
                    .get(*fstab_selected)
                    .or_else(|| report.fstab.first());
                if let Some(entry) = entry {
                    let target = entry.target.clone();
                    let spec = entry.spec.clone();
                    let fstype = entry.fstype.clone();
                    let options = entry.options.clone();
                    next = Some(Screen::Confirm {
                        title: "Mount".into(),
                        text: format!(
                            "mount {target} ({spec} {fstype}, options {options})\nType 'mount' to confirm."
                        ),
                        typed: String::new(),
                        action: ConfirmAction::Mount { target },
                    });
                } else {
                    next = Some(Screen::Message {
                        title: "nothing to mount".into(),
                        text: "No matching fstab entry for this volume.".into(),
                        next: Some(Box::new(Screen::Main)),
                    });
                }
            }
            KeyCode::Tab if !report.fstab.is_empty() => {
                *fstab_selected = (*fstab_selected + 1) % report.fstab.len();
            }
            KeyCode::BackTab if !report.fstab.is_empty() => {
                *fstab_selected = (*fstab_selected + report.fstab.len() - 1) % report.fstab.len();
            }
            KeyCode::Char('o') | KeyCode::Char('u') if report.device.open != OpenState::Opened => {
                let key = report.device.key.clone();
                if let Some(new_screen) = self.unlock_default(key)? {
                    next = Some(new_screen);
                }
            }
            KeyCode::Char('O') | KeyCode::Char('U') if report.device.open != OpenState::Opened => {
                let key = report.device.key.clone();
                next = Some(self.unlock_form(key));
            }
            KeyCode::Char('l') if report.device.open == OpenState::Opened => {
                let key = report.device.key.clone();
                let mapping = report.device.mapper.clone().unwrap_or(key);
                next = Some(self.lock_screen(mapping));
            }
            KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
            KeyCode::PageDown => *scroll = scroll.saturating_add(15),
            KeyCode::PageUp => *scroll = scroll.saturating_sub(15),
            _ => {}
        }
        Ok(next)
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
            KeyCode::Char('a') => {
                next = Some(self.add_key_form(device.to_string()));
            }
            KeyCode::Char('e') => {
                next = Some(self.change_key_form(device.to_string()));
            }
            KeyCode::Char('t') => {
                let slot = header
                    .as_ref()
                    .and_then(|h| h.keyslots.get(*selected))
                    .map(|slot| slot.id);
                next = Some(self.test_key_form(device.to_string(), slot));
            }
            KeyCode::Char('r') => {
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
                        text: "This is the only usable key slot. Add another key first.".into(),
                        next: Some(Box::new(Screen::Main)),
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
            KeyCode::Char('a') => {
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
                        if !warnings.is_empty() {
                            text.push_str("\nWarnings:\n");
                            text.push_str(&warnings.join("\n"));
                        }
                        self.refresh();
                        next = Some(Screen::Message {
                            title: "crypttab saved".into(),
                            text,
                            next: Some(Box::new(Screen::Main)),
                        });
                    }
                    Err(err) => {
                        next = Some(Screen::Message {
                            title: "save failed".into(),
                            text: err.to_string(),
                            next: Some(Box::new(Screen::Crypttab {
                                doc: doc.clone(),
                                selected: *selected,
                                dirty: *dirty,
                            })),
                        });
                    }
                }
            }
            _ => {}
        }
        Ok(next)
    }

    pub(super) fn handle_format_screen(
        &mut self,
        state: &mut FormatState,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        self.handle_format_key(state, key)
    }

    pub(super) fn handle_settings(
        &mut self,
        selected: &mut usize,
        key: KeyEvent,
    ) -> Option<Screen> {
        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => next = Some(Screen::Back),
            KeyCode::Down | KeyCode::Char('j') => {
                *selected = (*selected + 1).min(SETTINGS_ROWS - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('+') | KeyCode::Enter => match *selected {
                0 => {
                    next = Some(Screen::Form(Form::new(
                        "crypttab path",
                        FormPurpose::SettingsCrypttab,
                        vec![
                            FormField::text("path", self.ctx.crypttab_path.to_string_lossy())
                                .with_browse(Browse::OpenFile),
                        ],
                    )));
                }
                1 => self.settings.color = !self.settings.color,
                2 => self.ctx.df_human = !self.ctx.df_human,
                3 => self.settings.target_unlock_secs += 1.0,
                4 => self.ctx.workers = next_workers(self.ctx.workers),
                _ => {}
            },
            KeyCode::Left | KeyCode::Char('-') => match *selected {
                1 => self.settings.color = !self.settings.color,
                2 => self.ctx.df_human = !self.ctx.df_human,
                3 => {
                    self.settings.target_unlock_secs =
                        (self.settings.target_unlock_secs - 1.0).max(1.0);
                }
                4 => self.ctx.workers = next_workers(self.ctx.workers),
                _ => {}
            },
            KeyCode::Char('p') => {
                *selected = 0;
                next = Some(Screen::Form(Form::new(
                    "crypttab path",
                    FormPurpose::SettingsCrypttab,
                    vec![
                        FormField::text("path", self.ctx.crypttab_path.to_string_lossy())
                            .with_browse(Browse::OpenFile),
                    ],
                )));
            }
            KeyCode::Char('c') => {
                *selected = 1;
                self.settings.color = !self.settings.color;
            }
            KeyCode::Char('w') => {
                *selected = 4;
                self.ctx.workers = next_workers(self.ctx.workers);
            }
            KeyCode::Char('d') => {
                *selected = 2;
                self.ctx.df_human = !self.ctx.df_human;
            }
            _ => {}
        }
        next
    }

    pub(super) fn handle_help(&mut self, scroll: &mut u16, key: KeyEvent) -> Option<Screen> {
        let mut next = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::F(1) => {
                next = Some(Screen::Back)
            }
            KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
            KeyCode::PageDown => *scroll = scroll.saturating_add(10),
            KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
            _ => {}
        }
        next
    }

    pub(super) fn handle_message(&mut self, next: &mut Option<Box<Screen>>) -> Option<Screen> {
        let next_screen = next.take().map(|screen| *screen).unwrap_or(Screen::Main);
        Some(next_screen)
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
            KeyCode::Char('r') => self.refresh(),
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
                        return Ok(Some(self.lock_screen(
                            device.mapper.clone().unwrap_or_else(|| device.key.clone()),
                        )));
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
            KeyCode::Char('L') => {
                if let Some(device) = self.selected_device() {
                    if device.editable_labels() {
                        let key = device.key.clone();
                        return Ok(Some(self.edit_label_form(key)));
                    }
                }
            }
            KeyCode::Char('c') => {
                return match self.crypttab_screen() {
                    Ok(screen) => Ok(screen),
                    Err(err) => Ok(Some(self.message("crypttab read failed", err.to_string()))),
                };
            }
            KeyCode::Char('f') => return self.format_screen(),
            KeyCode::Char(',') => return Ok(Some(Screen::Settings { selected: 0 })),
            KeyCode::F(1) | KeyCode::Char('h') | KeyCode::Char('?') => {
                return Ok(Some(Screen::Help { scroll: 0 }));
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
        match self.run_animated("Inspecting...", move || gather::inspect_target(&ctx, &key)) {
            Ok(report) => Ok(Some(Screen::Inspect {
                report: Box::new(report),
                scroll: 0,
                fstab_selected: 0,
            })),
            Err(err) => Ok(Some(self.message("inspect failed", err.to_string()))),
        }
    }

    pub(super) fn message(&self, title: impl Into<String>, text: impl Into<String>) -> Screen {
        Screen::Message {
            title: title.into(),
            text: text.into(),
            next: Some(Box::new(Screen::Main)),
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
                        self.lock_screen(
                            self.selected_device()
                                .and_then(|device| device.mapper.clone())
                                .unwrap_or(key),
                        ),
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
        Ok(Some(self.message(
            if output.success {
                "unlock ok"
            } else {
                "unlock failed"
            },
            format!("{}\n{}", plan.shell_line(), output.stderr.trim()),
        )))
    }

    pub(super) fn unlock_form(&self, target: String) -> Screen {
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
        sync_key_form(&mut form);
        form.note = match format {
            crate::model::VolumeFormat::Bitlk => {
                Some("BitLocker: enter the passphrase or the 48-digit recovery key.".into())
            }
            crate::model::VolumeFormat::Tcrypt => Some(
                "TrueCrypt/VeraCrypt: a passphrase is required; hidden/system/VeraCrypt flags come from crypttab."
                    .into(),
            ),
            crate::model::VolumeFormat::Plain => {
                Some("Plain volume: a passphrase or key file is required.".into())
            }
            _ => None,
        };
        Screen::Form(form)
    }

    pub(super) fn lock_screen(&mut self, mapping: String) -> Screen {
        let runner = self.ctx.runner;
        let mapping_for_mounts = mapping.clone();
        let mounts = self.run_animated("Checking mounts...", move || {
            mapping_mounts(runner, &mapping_for_mounts)
        });
        let force = !mounts.is_empty();
        let text = if force {
            format!(
                "Active mounts:\n  {}\n\nType 'lazy' to lazy-unmount first, or 'force' to close anyway.",
                mounts.join(", ")
            )
        } else {
            format!("Close {mapping}?")
        };
        Screen::Confirm {
            title: format!("Lock {mapping}"),
            text,
            typed: String::new(),
            action: ConfirmAction::ForceClose { mapping, force },
        }
    }

    pub(super) fn run_steps_screen(&mut self, title: &str, steps: &[PlanStep]) -> Screen {
        let runner = self.ctx.runner;
        let progress_label = match title {
            "close" => "Locking...".into(),
            "add key" => "Adding key...".into(),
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
                Screen::Message {
                    title: title.into(),
                    text,
                    next: Some(Box::new(Screen::Main)),
                }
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

    pub(super) fn add_key_form(&self, device: String) -> Screen {
        let mut form = Form::new(
            format!("Add key to {device}"),
            FormPurpose::AddKey { device },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    pub(super) fn remove_key_form(&self, device: String, slot: u32) -> Screen {
        let mut form = Form::new(
            format!("Remove slot {slot} from {device}"),
            FormPurpose::RemoveKey { device, slot },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    pub(super) fn change_key_form(&self, device: String) -> Screen {
        let mut form = Form::new(
            format!("Edit keyslot in {device}"),
            FormPurpose::ChangeKey { device },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    pub(super) fn test_key_form(&self, device: String, slot: Option<u32>) -> Screen {
        let mut form = Form::new(
            format!("Test key for {device}"),
            FormPurpose::TestKey { device, slot },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    pub(super) fn header_backup_form(&self, device: String) -> Screen {
        let name = device.rsplit('/').next().unwrap_or(&device);
        Screen::Form(Form::new(
            format!("Backup header of {device}"),
            FormPurpose::HeaderBackup {
                device: device.clone(),
            },
            vec![FormField::text(
                "output path",
                actions::default_header_backup_path(name).to_string_lossy(),
            )
            .with_browse(Browse::SaveFile)],
        ))
    }

    pub(super) fn edit_label_form(&self, device: String) -> Screen {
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
        Screen::Form(
            Form::new(
                format!("Edit label of {device}"),
                FormPurpose::EditLabel {
                    device: device.clone(),
                },
                vec![
                    FormField::text("label", label),
                    FormField::text("subsystem", subsystem),
                ],
            )
            .with_note(
                "Empty fields clear the value. Changing a label can break crypttab/fstab \
                 LABEL= references, initramfs and /dev/disk/by-label symlinks.",
            ),
        )
    }

    pub(super) fn header_restore_form(&self, device: String) -> Screen {
        Screen::Form(
            Form::new(
                format!("Restore header of {device}"),
                FormPurpose::HeaderRestore {
                    device: device.clone(),
                },
                vec![
                    FormField::text("backup path", "").with_browse(Browse::OpenFile),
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

    pub(super) fn wipe_form(&self, device: String) -> Screen {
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

    pub(super) fn crypttab_form(&self, name: Option<String>) -> Result<Screen> {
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

    pub(super) fn crypttab_form_from_doc(
        &self,
        doc: &CrypttabDocument,
        name: Option<String>,
    ) -> Screen {
        let existing = name.as_deref().and_then(|name| doc.find(name).cloned());
        Screen::Form(
            Form::new(
                match &existing {
                    Some(entry) => format!("Edit {}", entry.name),
                    None => "Add crypttab entry".into(),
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
                    .with_browse(Browse::OpenFile),
                    FormField::text(
                        "options",
                        existing
                            .as_ref()
                            .map(|e| e.options.join(","))
                            .unwrap_or_default(),
                    ),
                ],
            )
            .with_note(CRYPTTAB_COMMON_OPTIONS_NOTE),
        )
    }

    /// Edit the crypttab entry of the selected volume, or create one prefilled
    /// from the volume when it is not in crypttab yet.
    pub(super) fn crypttab_form_for_device(&self, device: &Device) -> Result<Screen> {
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
            .or_else(|| {
                (!device.name.is_empty() && device.name != "-").then(|| device.name.clone())
            })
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
            Some(label) => format!("Add crypttab entry for {label}"),
            None => {
                let identity = device.display_name();
                let identity = if identity == "-" {
                    device.device_path.as_deref().unwrap_or(&device.key)
                } else {
                    identity
                };
                format!("Add crypttab entry for {identity}")
            }
        };
        Ok(Screen::Form(
            Form::new(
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
                    FormField::text("key file", "-").with_browse(Browse::OpenFile),
                    FormField::text("options", default_options),
                ],
            )
            .with_note(CRYPTTAB_COMMON_OPTIONS_NOTE),
        ))
    }

    pub(super) fn edit_crypttab(&self) -> Result<Option<Screen>> {
        match self.selected_device() {
            Some(device) => Ok(Some(self.crypttab_form_for_device(device)?)),
            None => self.crypttab_screen(),
        }
    }

    pub(super) fn crypttab_screen(&self) -> Result<Option<Screen>> {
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

    pub(super) fn format_screen(&mut self) -> Result<Option<Screen>> {
        let runner = self.ctx.runner;
        let fs = self.ctx.fs;
        let partitions = self.run_animated("Scanning partitions...", move || {
            format_partitions(runner, fs)
        });
        let selected = 0;
        let version = LuksVersion::Luks2;
        let options =
            FormatOptions::defaults(partitions.first().cloned().unwrap_or_default(), version);
        let warning = match partitions.first().cloned() {
            Some(device) => {
                let identity_device = device.clone();
                self.run_animated("Inspecting partition...", move || {
                    crate::backend::lsblk::fs_identity(runner, &identity_device)
                })
                .map(|fs| {
                    format!(
                        "{device} looks used ({}) - formatting destroys it",
                        fs.fstype
                    )
                })
            }
            None => None,
        };
        Ok(Some(Screen::Format(FormatState {
            partitions,
            selected,
            version,
            options,
            recommendation: None,
            benchmark: None,
            warning,
            error: None,
        })))
    }

    pub(super) fn handle_format_key(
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
                    state.error = Some("label/subsystem are only supported on LUKS2".into());
                } else {
                    state.error = None;
                    return Ok(Some(Screen::Form(
                        Form::new(
                            "LUKS2 label/subsystem",
                            FormPurpose::FormatLabels {
                                state: Box::new(state.clone()),
                            },
                            vec![
                                FormField::text(
                                    "label",
                                    state.options.label.clone().unwrap_or_default(),
                                ),
                                FormField::text(
                                    "subsystem",
                                    state.options.subsystem.clone().unwrap_or_default(),
                                ),
                            ],
                        )
                        .with_note(
                            "Both fields are optional and limited to 48 bytes. \
                             Empty fields leave the header value unset.",
                        ),
                    )));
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

    pub(super) fn sync_format_device(&mut self, state: &mut FormatState) {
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

    pub(super) fn sync_format_options(&self, state: &mut FormatState) {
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

    pub(super) fn handle_form_key(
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
            KeyCode::Left if focused_is_choice => cycle_form_choice(form, false),
            KeyCode::Right if focused_is_choice => cycle_form_choice(form, true),
            KeyCode::Char(' ') if focused_is_choice => cycle_form_choice(form, true),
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
        Ok(None)
    }

    pub(super) fn open_picker(&self, form: &mut Form) {
        let Some(field) = form.fields.get(form.focus) else {
            return;
        };
        if field.browse == Browse::None {
            return;
        }
        form.picker = Some(Picker::open(&field.value, field.browse, self.ctx.fs));
    }

    pub(super) fn handle_picker_key(&self, form: &mut Form, key: KeyEvent) -> Option<Screen> {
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
                }
                form.picker = None;
            }
            PickerOutcome::None => {}
        }
        None
    }

    pub(super) fn submit_form(&mut self, form: Form) -> Result<Option<Screen>> {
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
            FormPurpose::FormatKeyfile { state } => self.submit_format_keyfile(form, state),
            FormPurpose::FormatLabels { state } => self.submit_format_labels(form, state),
        }
    }

    pub(super) fn submit_unlock(&mut self, form: Form, target: String) -> Result<Option<Screen>> {
        let source = form.value_by_label("source");
        let key_file = form.value_by_label("key file path").trim().to_string();
        let passphrase = form.value_by_label("passphrase").to_string();
        if (source == SOURCE_PASSPHRASE && !key_file.is_empty())
            || (source == SOURCE_KEY_FILE && !passphrase.is_empty())
        {
            return Ok(Some(Screen::Form(Form {
                error: Some("provide either a passphrase or a key file, not both".into()),
                ..form
            })));
        }
        let in_crypttab = crate::crypttab::find_by_name(&self.ctx.entries()?, &target).is_some();
        let plan = if source == SOURCE_KEY_FILE {
            if key_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("key file path is required".into()),
                    ..form
                })));
            }
            if in_crypttab {
                actions::plan_open(&self.ctx, &target, Some(std::path::Path::new(&key_file)))?
            } else {
                actions::plan_manual_open(
                    &self.ctx,
                    &target,
                    Some(std::path::Path::new(&key_file)),
                    None,
                )?
            }
        } else {
            if passphrase.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("passphrase is required".into()),
                    ..form
                })));
            }
            let passphrase = passphrase.as_bytes().to_vec();
            if in_crypttab {
                actions::plan_open_with_secret(&self.ctx, &target, None, Some(&passphrase))?
            } else {
                actions::plan_manual_open(&self.ctx, &target, None, Some(&passphrase))?
            }
        };
        Ok(Some(self.confirm_run_plan(
            "unlock".into(),
            plan,
            None,
            Vec::new(),
            "",
        )?))
    }

    pub(super) fn submit_add_key(&mut self, form: Form, device: String) -> Result<Option<Screen>> {
        let existing_source = form.value_by_label("existing source");
        let new_source = form.value_by_label("new source");
        let existing_file = form
            .value_by_label("existing key file path")
            .trim()
            .to_string();
        let existing_pass = form.value_by_label("existing passphrase").to_string();
        let new_file = form.value_by_label("new key file path").trim().to_string();
        let new_pass = form.value_by_label("new passphrase").to_string();
        let repeat = form.value_by_label("repeat new passphrase").to_string();
        let slot = form
            .value_by_label("slot (empty = next)")
            .trim()
            .parse()
            .ok();

        if (existing_source == SOURCE_PASSPHRASE && !existing_file.is_empty())
            || (existing_source == SOURCE_KEY_FILE && !existing_pass.is_empty())
            || (new_source == SOURCE_PASSPHRASE && !new_file.is_empty())
            || (new_source == SOURCE_KEY_FILE && !new_pass.is_empty())
        {
            return Ok(Some(Screen::Form(Form {
                error: Some("provide either a passphrase or a key file, not both".into()),
                ..form
            })));
        }

        let mut existing_secret = None;
        let existing = if existing_source == SOURCE_KEY_FILE {
            if existing_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("existing key file path is required".into()),
                    ..form
                })));
            }
            PathBuf::from(existing_file)
        } else {
            if existing_pass.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("existing passphrase is required".into()),
                    ..form
                })));
            }
            let secret = SecretFile::create(existing_pass.as_bytes())?;
            let path = secret.path().to_path_buf();
            existing_secret = Some(secret);
            path
        };

        let screen = if new_source == SOURCE_KEY_FILE {
            if new_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("new key file path is required".into()),
                    ..form
                })));
            }
            let new_key = PathBuf::from(new_file);
            let steps = actions::add_key_steps(&device, &existing, &new_key, slot);
            self.run_steps_screen("add key", &steps)
        } else {
            if let Err(error) = validate_new_passphrase(&new_pass, &repeat) {
                return Ok(Some(Screen::Form(Form {
                    error: Some(error.into()),
                    ..form
                })));
            }
            let steps = actions::add_key_steps_with_new_secret(
                &device,
                &existing,
                new_pass.as_bytes(),
                slot,
            );
            self.run_steps_screen("add key", &steps)
        };
        drop(existing_secret);
        Ok(Some(screen))
    }

    pub(super) fn submit_remove_key(
        &mut self,
        form: Form,
        device: String,
        slot: u32,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source");
        let key_file = form.value_by_label("key file path").trim().to_string();
        let passphrase = form.value_by_label("passphrase").to_string();
        if (source == SOURCE_PASSPHRASE && !key_file.is_empty())
            || (source == SOURCE_KEY_FILE && !passphrase.is_empty())
        {
            return Ok(Some(Screen::Form(Form {
                error: Some("provide either a passphrase or a key file, not both".into()),
                ..form
            })));
        }
        let mut secrets = Vec::new();
        let key = if source == SOURCE_KEY_FILE {
            if key_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("key file path is required".into()),
                    ..form
                })));
            }
            PathBuf::from(key_file)
        } else {
            if passphrase.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("passphrase is required".into()),
                    ..form
                })));
            }
            let secret = std::sync::Arc::new(SecretFile::create(passphrase.as_bytes())?);
            let path = secret.path().to_path_buf();
            secrets.push(secret);
            path
        };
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

    pub(super) fn submit_test_key(
        &mut self,
        form: Form,
        device: String,
        slot: Option<u32>,
    ) -> Result<Option<Screen>> {
        let source = form.value_by_label("source");
        let key_file = form.value_by_label("key file path").trim().to_string();
        let passphrase = form.value_by_label("passphrase").to_string();
        if (source == SOURCE_PASSPHRASE && !key_file.is_empty())
            || (source == SOURCE_KEY_FILE && !passphrase.is_empty())
        {
            return Ok(Some(Screen::Form(Form {
                error: Some("provide either a passphrase or a key file, not both".into()),
                ..form
            })));
        }
        let mut secrets = Vec::new();
        let key = if source == SOURCE_KEY_FILE {
            if key_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("key file path is required".into()),
                    ..form
                })));
            }
            PathBuf::from(key_file)
        } else {
            if passphrase.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("passphrase is required".into()),
                    ..form
                })));
            }
            let secret = std::sync::Arc::new(SecretFile::create(passphrase.as_bytes())?);
            let path = secret.path().to_path_buf();
            secrets.push(secret);
            path
        };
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
        Ok(Some(Screen::Confirm {
            title: "Test key".into(),
            text: format!("{}\nType 'test' to confirm.", plan.shell_line()),
            typed: String::new(),
            action: ConfirmAction::RunPlan {
                title: "test key".into(),
                plan,
                token: Some("test".into()),
                secrets,
            },
        }))
    }

    pub(super) fn submit_change_key(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let current_source = form.value_by_label("current source");
        let new_source = form.value_by_label("new source");
        let current_file = form
            .value_by_label("current key file path")
            .trim()
            .to_string();
        let current_pass = form.value_by_label("current passphrase").to_string();
        let new_file = form.value_by_label("new key file path").trim().to_string();
        let new_pass = form.value_by_label("new passphrase").to_string();
        let repeat = form.value_by_label("repeat new passphrase").to_string();
        let slot = form
            .value_by_label("slot (empty = auto)")
            .trim()
            .parse()
            .ok();

        if (current_source == SOURCE_PASSPHRASE && !current_file.is_empty())
            || (current_source == SOURCE_KEY_FILE && !current_pass.is_empty())
            || (new_source == SOURCE_PASSPHRASE && !new_file.is_empty())
            || (new_source == SOURCE_KEY_FILE && !new_pass.is_empty())
        {
            return Ok(Some(Screen::Form(Form {
                error: Some("provide either a passphrase or a key file, not both".into()),
                ..form
            })));
        }

        let mut secrets = Vec::new();
        let current_key = if current_source == SOURCE_KEY_FILE {
            if current_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("current key file path is required".into()),
                    ..form
                })));
            }
            PathBuf::from(current_file)
        } else {
            if current_pass.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("current passphrase is required".into()),
                    ..form
                })));
            }
            let secret = std::sync::Arc::new(SecretFile::create(current_pass.as_bytes())?);
            let path = secret.path().to_path_buf();
            secrets.push(secret);
            path
        };
        let plan = if new_source == SOURCE_KEY_FILE {
            if new_file.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("new key file path is required".into()),
                    ..form
                })));
            }
            let new_key = PathBuf::from(new_file);
            actions::change_key_plan(&device, &current_key, &new_key, slot)
        } else {
            if let Err(error) = validate_new_passphrase(&new_pass, &repeat) {
                return Ok(Some(Screen::Form(Form {
                    error: Some(error.into()),
                    ..form
                })));
            }
            actions::change_key_plan_with_new_secret(
                &device,
                &current_key,
                new_pass.as_bytes(),
                slot,
            )
        };
        Ok(Some(Screen::Confirm {
            title: "Edit keyslot".into(),
            text: format!("{}\nType 'change' to confirm.", plan.shell_line()),
            typed: String::new(),
            action: ConfirmAction::RunPlan {
                title: "edit keyslot".into(),
                plan,
                token: Some("change".into()),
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

    pub(super) fn submit_header_backup(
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
        self.after_command("backup header", &plan.shell_line(), &result)
    }

    pub(super) fn submit_header_restore(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let input = PathBuf::from(form.value(0));
        let typed = form.value(1).trim();
        let mut accepted = vec![device.clone()];
        if let Some(row) = self.devices.iter().find(|row| row.key == device) {
            if let Some(container) = &row.container {
                accepted.push(container.clone());
            }
            if let Some(device_path) = &row.device_path {
                accepted.push(device_path.clone());
            }
        }
        if !accepted.iter().any(|accepted| accepted == typed) {
            return Ok(Some(Screen::Form(Form {
                error: Some("device path read-back did not match".into()),
                ..form
            })));
        }
        let target_device = self.resolve_header_device(&device);
        Ok(Some(Screen::Confirm {
            title: "Restore header".into(),
            text: format!(
                "Restore {} into {target_device}?\nType 'RESTORE' to confirm.",
                input.display()
            ),
            typed: String::new(),
            action: ConfirmAction::RestoreHeader {
                device: target_device,
                input,
            },
        }))
    }

    pub(super) fn submit_wipe(&mut self, form: Form, device: String) -> Result<Option<Screen>> {
        let typed = form.value(0).trim();
        let mut accepted = vec![device.clone()];
        if let Some(row) = self.devices.iter().find(|row| row.key == device) {
            if let Some(container) = &row.container {
                accepted.push(container.clone());
            }
            if let Some(device_path) = &row.device_path {
                accepted.push(device_path.clone());
            }
        }
        if !accepted.iter().any(|accepted| accepted == typed) {
            return Ok(Some(Screen::Form(Form {
                error: Some("confirmation text did not match".into()),
                ..form
            })));
        }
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

    pub(super) fn submit_edit_label(
        &mut self,
        form: Form,
        device: String,
    ) -> Result<Option<Screen>> {
        let label = form.value_by_label("label").to_string();
        let subsystem = form.value_by_label("subsystem").to_string();
        for (kind, value) in [("label", label.as_str()), ("subsystem", subsystem.as_str())] {
            if let Err(err) = actions::validate_label_value(kind, value) {
                return Ok(Some(Screen::Form(Form {
                    error: Some(err),
                    ..form
                })));
            }
        }
        let Some(row) = self.devices.iter().find(|row| row.key == device) else {
            return Ok(Some(Screen::Form(Form {
                error: Some("volume is no longer listed".into()),
                ..form
            })));
        };
        let Some(container) = row.container.clone() else {
            return Ok(Some(Screen::Form(Form {
                error: Some("no header device is known for this volume".into()),
                ..form
            })));
        };
        let current_label = row.luks_label().unwrap_or("").to_string();
        let current_subsystem = row.luks_subsystem().unwrap_or("").to_string();
        let change = actions::LabelChange::new(
            (label != current_label).then_some(label.as_str()),
            (subsystem != current_subsystem).then_some(subsystem.as_str()),
        );
        if change.is_empty() {
            return Ok(Some(Screen::Form(Form {
                error: Some("label and subsystem are unchanged".into()),
                ..form
            })));
        }
        let plan = match actions::label_plan(&container, &change) {
            Ok(plan) => plan,
            Err(err) => {
                return Ok(Some(Screen::Form(Form {
                    error: Some(err.to_string()),
                    ..form
                })));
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
        if change.subsystem.is_some() {
            text.push_str(&format!(
                "subsystem: {} -> {}\n",
                metadata_display(&current_subsystem),
                metadata_display(&subsystem)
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
        text.push_str("Type 'label' to confirm.");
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

    fn current_crypttab_doc(&self) -> Option<CrypttabDocument> {
        self.back_stack
            .iter()
            .rev()
            .find_map(|screen| match screen {
                Screen::Crypttab { doc, .. } => Some(doc.clone()),
                _ => None,
            })
    }

    pub(super) fn submit_crypttab_entry(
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
            return Ok(Some(Screen::Form(Form {
                error: Some(msg),
                ..form
            })));
        }
        if let Err(msg) = validate_crypttab_field("device", &device, false) {
            return Ok(Some(Screen::Form(Form {
                error: Some(msg),
                ..form
            })));
        }
        if let Err(msg) = validate_crypttab_field("key file", &keyfile_raw, false) {
            return Ok(Some(Screen::Form(Form {
                error: Some(msg),
                ..form
            })));
        }
        let options = match parse_options_strict(&options_raw) {
            Ok(options) => options,
            Err(msg) => {
                return Ok(Some(Screen::Form(Form {
                    error: Some(msg),
                    ..form
                })));
            }
        };

        if create_keyfile {
            if name.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("name is required".into()),
                    ..form
                })));
            }
            if device.is_empty() {
                return Ok(Some(Screen::Form(Form {
                    error: Some("device is required".into()),
                    ..form
                })));
            }

            let keyfile = if keyfile_disabled(&keyfile_raw) {
                available_generated_keyfile_path(&name)
            } else {
                PathBuf::from(keyfile_raw)
            };
            let existing_source = form.value_by_label("existing source");
            let existing_file = form
                .value_by_label("existing key file path")
                .trim()
                .to_string();
            let existing_pass = form.value_by_label("existing passphrase").to_string();

            if (existing_source == SOURCE_PASSPHRASE && !existing_file.is_empty())
                || (existing_source == SOURCE_KEY_FILE && !existing_pass.is_empty())
            {
                return Ok(Some(Screen::Form(Form {
                    error: Some("provide either a passphrase or a key file, not both".into()),
                    ..form
                })));
            }

            let mut secrets = Vec::new();
            let existing_key = if is_key_file_source(existing_source) {
                if existing_file.is_empty() {
                    return Ok(Some(Screen::Form(Form {
                        error: Some("existing key file path is required".into()),
                        ..form
                    })));
                }
                PathBuf::from(existing_file)
            } else {
                if existing_pass.is_empty() {
                    return Ok(Some(Screen::Form(Form {
                        error: Some("existing passphrase is required".into()),
                        ..form
                    })));
                }
                let secret = std::sync::Arc::new(SecretFile::create(existing_pass.as_bytes())?);
                let path = secret.path().to_path_buf();
                secrets.push(secret);
                path
            };

            let keyslot_device =
                crate::crypttab::resolve_device_spec(self.ctx.runner, self.ctx.fs, &device);
            let source_description = if is_key_file_source(existing_source) {
                "existing key file"
            } else {
                "existing passphrase"
            };
            let confirmation_text = format!(
                "Generate random keyfile: {}\n\
                         Add new LUKS key slot on: {}\n\
                         Link crypttab key file for '{name}': {}\n\
                         Authorize with: {source_description}\n\
                         Type 'create keyfile' to confirm.",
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

        let mut doc = match self.current_crypttab_doc() {
            Some(doc) => doc,
            None => match CrypttabDocument::read(&self.ctx.crypttab_path) {
                Ok(doc) => doc,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    CrypttabDocument::default()
                }
                Err(err) => {
                    return Ok(Some(Screen::Form(Form {
                        error: Some(format!(
                            "cannot read {}: {err}",
                            self.ctx.crypttab_path.display()
                        )),
                        ..form
                    })));
                }
            },
        };
        if let Some(original) = &original {
            doc.remove(original);
        }
        doc.upsert(crate::model::CrypttabEntry {
            name,
            device,
            keyfile: keyfile_raw,
            options,
        });
        Ok(Some(Screen::Crypttab {
            doc,
            selected: 0,
            dirty: true,
        }))
    }

    pub(super) fn submit_settings_crypttab(&mut self, form: Form) -> Result<Option<Screen>> {
        let path = form.value(0).trim();
        if path.is_empty() {
            return Ok(Some(Screen::Form(Form {
                error: Some("crypttab path must not be empty".into()),
                ..form
            })));
        }
        self.ctx.crypttab_path = PathBuf::from(path);
        self.refresh();
        Ok(Some(Screen::Back))
    }

    pub(super) fn submit_format_keyfile(
        &mut self,
        form: Form,
        state: Box<FormatState>,
    ) -> Result<Option<Screen>> {
        let path = PathBuf::from(form.value(0).trim());
        if path.as_os_str().is_empty() {
            return Ok(Some(Screen::Form(Form {
                error: Some("keyfile path must not be empty".into()),
                ..form
            })));
        }
        let mut state = *state;
        state.options.key_file = Some(path);
        state.options.create_key_file = true;
        Ok(Some(Screen::Format(state)))
    }

    pub(super) fn submit_format_labels(
        &mut self,
        form: Form,
        state: Box<FormatState>,
    ) -> Result<Option<Screen>> {
        if state.version != LuksVersion::Luks2 {
            return Ok(Some(Screen::Form(Form {
                error: Some("labels are only supported on LUKS2".into()),
                ..form
            })));
        }
        let label = form.value_by_label("label").to_string();
        let subsystem = form.value_by_label("subsystem").to_string();
        for (kind, value) in [("label", label.as_str()), ("subsystem", subsystem.as_str())] {
            if let Err(err) = actions::validate_label_value(kind, value) {
                return Ok(Some(Screen::Form(Form {
                    error: Some(err),
                    ..form
                })));
            }
        }
        let mut state = *state;
        state.options.label = (!label.is_empty()).then_some(label);
        state.options.subsystem = (!subsystem.is_empty()).then_some(subsystem);
        Ok(Some(Screen::Format(state)))
    }

    pub(super) fn after_command(
        &mut self,
        title: &str,
        command: &str,
        output: &crate::backend::CommandOutput,
    ) -> Result<Option<Screen>> {
        self.refresh();
        let text = command_message_text(command, output);
        let label = if output.success {
            format!("{title} ok")
        } else {
            format!("{title} failed")
        };
        Ok(Some(self.message(label, text)))
    }

    pub(super) fn run_confirmed(&mut self, action: ConfirmAction, typed: &str) -> Result<Screen> {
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
                typed,
            ),
            ConfirmAction::Mount { target } => self.confirm_mount(target, typed),
            ConfirmAction::EditLabel { plan, form } => self.confirm_edit_label(plan, form, typed),
            ConfirmAction::Format { options } => self.confirm_format(options, typed),
        }
    }

    pub(super) fn confirm_force_close(
        &mut self,
        mapping: String,
        force: bool,
        typed: &str,
    ) -> Result<Screen> {
        if mapping == "__discard__" {
            if typed.trim() == "discard" {
                return Ok(Screen::Main);
            }
            return Ok(Screen::Message {
                title: "not discarded".into(),
                text: "confirmation text did not match".into(),
                next: Some(Box::new(Screen::Main)),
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
                        next: Some(Box::new(Screen::Main)),
                    });
                }
            }
        } else {
            (false, false)
        };
        match actions::plan_close(&self.ctx, &mapping, force_close, lazy) {
            Ok((steps, _)) => Ok(self.run_steps_screen("close", &steps)),
            Err(err) => {
                self.refresh();
                Ok(self.message("lock failed", err.to_string()))
            }
        }
    }

    pub(super) fn confirm_wipe(&mut self, device: String, typed: &str) -> Result<Screen> {
        if typed.trim() != "WIPE" {
            return Ok(self.message("not wiped", "confirmation text did not match"));
        }
        let plan = actions::wipe_plan(&device);
        let output = self.run_plan("Wiping keys...", &plan);
        self.refresh();
        Ok(self.message(
            if output.success {
                "wipe ok"
            } else {
                "wipe failed"
            },
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    pub(super) fn confirm_restore_header(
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
        Ok(self.message(
            if output.success {
                "header restored"
            } else {
                "restore failed"
            },
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    pub(super) fn confirm_run_plan(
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
        let output = self.run_plan(progress_label.as_str(), &plan);
        self.refresh();
        Ok(self.message(
            if output.success {
                format!("{title} ok")
            } else {
                format!("{title} failed")
            },
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn confirm_create_crypttab_keyfile(
        &mut self,
        name: String,
        device: String,
        keyslot_device: String,
        keyfile: PathBuf,
        options: Vec<String>,
        original: Option<String>,
        existing_key: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "create keyfile" {
            return Ok(self.message(
                "create keyfile cancelled",
                "confirmation text did not match",
            ));
        }
        let _secrets = secrets;
        if let Err(err) = actions::create_random_keyfile(&keyfile) {
            return Ok(self.message(
                "create keyfile failed",
                format!("generating keyfile {}: {err}", keyfile.display()),
            ));
        }

        let steps = actions::add_key_steps(&keyslot_device, &existing_key, &keyfile, None);
        for step in steps {
            let output = self.run_plan("Creating keyfile + key slot...", &step.plan);
            if !output.success {
                let rendered = command_message_text(&step.plan.shell_line(), &output);
                return Ok(self.message(
                    "create keyfile failed",
                    format!(
                        "step '{}' failed\n{rendered}\n\
                                 Generated keyfile {} remains; no crypttab change was made. \
                                 Check existing LUKS key slots before retrying.",
                        step.label,
                        keyfile.display(),
                    ),
                ));
            }
        }

        let mut doc = match self.current_crypttab_doc() {
            Some(doc) => doc,
            None => match CrypttabDocument::read(&self.ctx.crypttab_path) {
                Ok(doc) => doc,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    CrypttabDocument::default()
                }
                Err(err) => {
                    return Ok(self.message(
                        "create keyfile failed",
                        format!(
                            "keyfile {} and LUKS key slot were created, but crypttab cannot be read: {err}; no crypttab change was made",
                            keyfile.display(),
                        ),
                    ));
                }
            },
        };
        if let Some(original) = &original {
            doc.remove(original);
        }
        doc.upsert(crate::model::CrypttabEntry {
            name,
            device,
            keyfile: keyfile.to_string_lossy().into_owned(),
            options,
        });
        Ok(Screen::Crypttab {
            doc,
            selected: 0,
            dirty: true,
        })
    }

    pub(super) fn confirm_mount(&mut self, target: String, typed: &str) -> Result<Screen> {
        if typed.trim() != "mount" {
            return Ok(self.message("not mounted", "confirmation text did not match"));
        }
        let plan = actions::mount_plan(&target);
        let output = self.run_plan("Mounting...", &plan);
        self.refresh();
        Ok(self.message(
            if output.success {
                "mount ok"
            } else {
                "mount failed"
            },
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    pub(super) fn confirm_edit_label(
        &mut self,
        plan: actions::CommandPlan,
        form: Box<Form>,
        typed: &str,
    ) -> Result<Screen> {
        if typed.trim() != "label" {
            return Ok(self.message("label change cancelled", "confirmation text did not match"));
        }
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
        Ok(self.message(
            "label updated",
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    pub(super) fn confirm_format(&mut self, options: FormatOptions, typed: &str) -> Result<Screen> {
        if typed.trim() != "FORMAT" {
            return Ok(self.message("not formatted", "confirmation text did not match"));
        }
        if options.key_file.is_none() {
            return Ok(self.message(
                "format failed",
                "a key source is required (select or create a key file)",
            ));
        }
        if options.create_key_file {
            if let Some(path) = &options.key_file {
                actions::create_random_keyfile(path)?;
            }
        }
        let plan = actions::format_plan(&options);
        let output = self.run_plan("Formatting...", &plan);
        self.refresh();
        if !output.success {
            return Ok(self.message(
                "format failed",
                command_message_text(&plan.shell_line(), &output),
            ));
        }
        let name = options
            .device
            .rsplit('/')
            .next()
            .unwrap_or("volume")
            .to_string();
        Ok(Screen::Form(Form::new(
            "Write crypttab entry?",
            FormPurpose::CrypttabEntry { original: None },
            vec![
                FormField::text("name", name),
                FormField::text("device", options.device.clone()),
                FormField::text(
                    "key file",
                    options
                        .key_file
                        .as_ref()
                        .map(|path| path.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "-".into()),
                )
                .with_browse(Browse::OpenFile),
                FormField::text("options", "luks"),
            ],
        )))
    }
}
