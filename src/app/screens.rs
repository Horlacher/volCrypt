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
                backup_exists,
                backup_check,
                ..
            } => {
                if let Some(new_screen) =
                    self.handle_keys(device, header, selected, backup_exists, backup_check, key)?
                {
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
            Screen::Browse {
                picker,
                mount_source,
                ..
            } => match picker.handle_key(key, self.ctx.fs) {
                PickerOutcome::Cancel => screen = Screen::Back,
                PickerOutcome::Selected(path) => {
                    if let Some(source) = mount_source.clone() {
                        let target = path.to_string_lossy().into_owned();
                        let result = self.run_mount_device(&source, &target);
                        // Success is Screen::Back (handled by navigate);
                        // a failure message replaces the picker so that
                        // dismissing it lands on Inspect, not the picker.
                        screen = match result {
                            Screen::Message { .. } => Screen::Replace(Box::new(result)),
                            other => other,
                        };
                    }
                }
                PickerOutcome::None => {}
            },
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
        use crate::inspect_view::{RowKey, SectionId};
        let volume_actions = crate::app::action_items_for(&report.device);
        let sections = crate::inspect_view::build_sections(report, &volume_actions);
        *selected = crate::inspect_view::normalize_selection(&sections, collapsed, selected);
        let visible = crate::inspect_view::visible_rows(&sections, collapsed);
        let pos = visible
            .iter()
            .position(|row| &row.key == selected)
            .unwrap_or(0);
        let plain = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        let toggle = |collapsed: &mut std::collections::BTreeSet<SectionId>, id: SectionId| {
            if !collapsed.remove(&id) {
                collapsed.insert(id);
            }
        };
        // Enter: primary row action (never destructive), else fold a header.
        if plain && key.code == KeyCode::Enter {
            let actions = crate::inspect_view::actions_for_key(&sections, selected);
            if let Some(primary) = crate::inspect_view::primary_action(&actions)
                .filter(|action| !action.destructive)
                .cloned()
            {
                return self.dispatch_inspect_action(
                    primary.action,
                    report,
                    device_key,
                    selected,
                    collapsed,
                );
            }
            if let RowKey::Section(id) = *selected {
                toggle(collapsed, id);
            }
            return Ok(None);
        }
        // Navigation keys.
        match key.code {
            KeyCode::Down | KeyCode::Char('j') if !visible.is_empty() => {
                *selected = visible[(pos + 1).min(visible.len() - 1)].key.clone();
                return Ok(None);
            }
            KeyCode::Up | KeyCode::Char('k') if !visible.is_empty() => {
                *selected = visible[pos.saturating_sub(1)].key.clone();
                return Ok(None);
            }
            KeyCode::Home => {
                if let Some(first) = visible.first() {
                    *selected = first.key.clone();
                }
                return Ok(None);
            }
            KeyCode::End => {
                if let Some(last) = visible.last() {
                    *selected = last.key.clone();
                }
                return Ok(None);
            }
            KeyCode::PageDown if !visible.is_empty() => {
                let step = crate::inspect_view::INSPECT_PAGE_ROWS;
                *selected = visible[(pos + step).min(visible.len() - 1)].key.clone();
                return Ok(None);
            }
            KeyCode::PageUp => {
                let step = crate::inspect_view::INSPECT_PAGE_ROWS;
                *selected = visible[pos.saturating_sub(step)].key.clone();
                return Ok(None);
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
                return Ok(None);
            }
            KeyCode::Char(' ') => {
                if let RowKey::Section(id) = *selected {
                    toggle(collapsed, id);
                }
                return Ok(None);
            }
            KeyCode::Char('E') => {
                collapsed.clear();
                return Ok(None);
            }
            KeyCode::Char('C') => {
                *collapsed = sections.iter().map(|s| s.id).collect();
                *selected =
                    crate::inspect_view::normalize_selection(&sections, collapsed, selected);
                return Ok(None);
            }
            _ => {}
        }
        // Row action keys win over global keys with the same code.
        if plain {
            let actions = crate::inspect_view::actions_for_key(&sections, selected);
            if let Some(action) = actions
                .iter()
                .find(|a| a.key == key.code || a.alias == Some(key.code))
                .cloned()
            {
                return self.dispatch_inspect_action(
                    action.action,
                    report,
                    device_key,
                    selected,
                    collapsed,
                );
            }
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => {
                return Ok(Some(Screen::Back));
            }
            KeyCode::Char('r') => {
                if self.inspect_probe.is_some() {
                    *loading = true;
                    self.queue_inspect_probe(device_key);
                    return Ok(None);
                }
                return Ok(Some(self.reprobe_inspect(
                    device_key.to_string(),
                    selected.clone(),
                    collapsed.clone(),
                    report,
                )));
            }
            _ => {}
        }
        Ok(None)
    }

    fn dispatch_inspect_action(
        &mut self,
        action: crate::inspect_view::InspectAction,
        report: &crate::model::InspectReport,
        device_key: &str,
        selected: &crate::inspect_view::RowKey,
        collapsed: &mut std::collections::BTreeSet<crate::inspect_view::SectionId>,
    ) -> Result<Option<Screen>> {
        use crate::inspect_view::InspectAction;
        Ok(Some(match action {
            InspectAction::Volume(item) => {
                let device = report.device.clone();
                let result = self.activate_volume(item, &device)?;
                match result {
                    Some(Screen::Back) | None => self.inspect_after_action(
                        device_key.to_string(),
                        selected.clone(),
                        collapsed.clone(),
                        report,
                    ),
                    Some(screen) => screen,
                }
            }
            InspectAction::Mount { target } => match self.confirm_mount(target, device_key)? {
                Screen::Back => self.inspect_after_action(
                    device_key.to_string(),
                    selected.clone(),
                    collapsed.clone(),
                    report,
                ),
                screen => screen,
            },
            InspectAction::Unmount { target } => {
                self.run_unmount(&target, device_key, selected, collapsed, report)?
            }
            InspectAction::MountPicker { source } => Screen::Browse {
                picker: Picker::open("/mnt", Browse::SelectDir, None, self.ctx.fs),
                title: format!("Mount {source}"),
                mount_source: Some(source),
            },
            InspectAction::Browse { target } => Screen::Browse {
                picker: Picker::open(&target, Browse::ReadOnly, None, self.ctx.fs),
                title: format!("Browse {target}"),
                mount_source: None,
            },
            InspectAction::EditKey { device, slot } => {
                let bound = report
                    .device
                    .header
                    .header()
                    .map(|h| h.tokens_for_slot(slot))
                    .unwrap_or_default();
                if !bound.is_empty() {
                    let names = bound
                        .iter()
                        .map(|t| format!("{} (#{})", t.kind, t.id))
                        .collect::<Vec<_>>()
                        .join(", ");
                    self.message(
                        "Token-bound keyslot",
                        format!(
                            "Slot {slot} is bound to {names}.\n\
                             Token-bound keyslots are managed from Inspect → Tokens.\n\
                             Press r to remove the slot and its exclusive token(s)."
                        ),
                    )
                } else {
                    self.change_key_form(device, Some(slot))
                }
            }
            InspectAction::CreateKey { device } => self.add_key_form(device),
            InspectAction::ConvertKey { device, slot } => {
                let bound = report
                    .device
                    .header
                    .header()
                    .map(|h| h.tokens_for_slot(slot))
                    .unwrap_or_default();
                let current = report
                    .device
                    .header
                    .header()
                    .and_then(|h| h.keyslots.iter().find(|s| s.id == slot).cloned());
                if !bound.is_empty() {
                    let names = bound
                        .iter()
                        .map(|t| format!("{} (#{})", t.kind, t.id))
                        .collect::<Vec<_>>()
                        .join(", ");
                    self.message(
                        "Token-bound keyslot",
                        format!(
                            "Slot {slot} is bound to {names}.\n\
                             Re-derive is not available for a token-bound keyslot.",
                        ),
                    )
                } else if report
                    .device
                    .header
                    .header()
                    .is_some_and(|header| header.version != 2)
                {
                    self.message(
                        "LUKS2 required",
                        "keyslot PBKDF conversion needs a LUKS2 header; convert the header first.",
                    )
                } else {
                    self.convert_key_form(device, slot, current)
                }
            }
            InspectAction::ShowToken { device, token_id } => {
                let target = self.resolve_header_device(&device);
                let probe = match self.header_source_for(&device) {
                    Ok(header) => header.probe_target(&target).into_owned(),
                    Err(err) => {
                        return Ok(Some(self.message("token", err.to_string())));
                    }
                };
                let tokens = crate::backend::cryptsetup::luks_tokens(self.ctx.runner, &probe);
                let detail = match tokens.iter().find(|token| token.id == token_id) {
                    Some(token) => {
                        let mut lines = Vec::new();
                        lines.push(format!("type    : {}", token.kind));
                        let keyslots = if token.keyslots.is_empty() {
                            "-".to_string()
                        } else {
                            token
                                .keyslots
                                .iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        lines.push(format!("keyslots: {}", keyslots));
                        if token.metadata.is_empty() {
                            lines.push(String::new());
                            lines.push(
                                "metadata: unavailable (no handler metadata in the dump)".into(),
                            );
                        } else {
                            lines.push(String::new());
                            let label = |k: &str| -> String {
                                match k {
                                    "fido2-rp" => "RP ID".into(),
                                    "fido2-credential" => "Credential ID".into(),
                                    "fido2-salt" | "fido2-hmac-salt" => "Salt".into(),
                                    "fido2-clientPin-required" => "Client PIN required".into(),
                                    "fido2-up-required" => "User presence required".into(),
                                    "fido2-uv-required" => "User verification required".into(),
                                    "tpm2-pcrs" => "TPM2 PCRs".into(),
                                    "tpm2-pcr-bank" => "TPM2 PCR bank".into(),
                                    "tpm2-pubkey" | "tpm2-pubkey-pcrs" | "tpm2_pubkey"
                                    | "tpm2_pubkey_pcrs" => "TPM2 public key".into(),
                                    "tpm2-pin" => "TPM2 PIN".into(),
                                    "tpm2-pcrlock" | "tpm2_pcrlock" => "TPM2 PCR lock".into(),
                                    "tpm2-policy-hash" => "TPM2 policy hash".into(),
                                    "tpm2-salt" | "tpm2_salt" => "TPM2 salt".into(),
                                    "tpm2-srk" | "tpm2_srk" => "TPM2 SRK".into(),
                                    "tpm2-blob" => "TPM2 blob".into(),
                                    "tpm2-primary-alg" => "TPM2 primary alg".into(),
                                    "pkcs11-uri" => "PKCS#11 URI".into(),
                                    "pkcs11-key" => "PKCS#11 key".into(),
                                    _ => k.to_string(),
                                }
                            };
                            for (k, v) in &token.metadata {
                                // Parse time already masks secret strings; the
                                // dialog only re-checks them. Bool/number/null
                                // renderings (e.g. boolean tpm2-pin) are policy,
                                // never secrets.
                                let is_policy =
                                    crate::backend::cryptsetup::metadata_value_is_policy(v);
                                let display =
                                    if crate::backend::cryptsetup::is_secret_metadata_key(k)
                                        && !is_policy
                                    {
                                        "<redacted>".to_string()
                                    } else {
                                        crate::backend::cryptsetup::truncate_metadata_string(v)
                                    };
                                lines.push(format!("{}: {}", label(k), display));
                            }
                        }
                        lines.join("\n")
                    }
                    None => "the token is no longer present on the device".into(),
                };
                self.message(format!("Token {token_id}"), detail)
            }
            InspectAction::ExportToken { device, token_id } => {
                self.token_export_form(device, token_id)
            }
            InspectAction::RemoveToken { device, token_id } => {
                let (slots, kept_slots) = report
                    .device
                    .header
                    .header()
                    .map(|h| {
                        let r = crate::actions::removal_from_token(h, token_id);
                        (r.slots_to_remove, r.kept_slots)
                    })
                    .unwrap_or_default();
                self.token_remove_form(device, token_id, slots, kept_slots)
            }
            InspectAction::ImportToken { device } => self.token_import_form(device),
            InspectAction::VerifyHeaderBackup { device } => {
                let header_source = self.header_source_for(&device);
                let target = self.resolve_header_device(&device);
                let probe = header_source?.probe_target(&target).into_owned();
                let name = device
                    .rsplit('/')
                    .next()
                    .unwrap_or(device.as_str())
                    .to_string();
                let path = crate::paths::header_backup_path(&self.ctx.backup_dir, &name);
                let runner = self.ctx.runner;
                let _check = self.run_animated("Checking header backup...", move || {
                    actions::verify_header_backup(runner, &probe, &path)
                });
                self.invalidate_inspect_cache(Some(&device));
                self.inspect_after_action(
                    device_key.to_string(),
                    selected.clone(),
                    collapsed.clone(),
                    report,
                )
            }
            InspectAction::RemoveKey { device, slot } => {
                let Some(luks) = report.device.header.header().cloned() else {
                    return Ok(Some(self.message("no header", "not a LUKS device")));
                };
                let removal = crate::actions::removal_from_slot(&luks, slot);
                if crate::actions::removal_guard_refuses(&luks, &removal) {
                    self.message(
                        "refusing to remove the last key",
                        "This is the only usable key slot. Create another key first.",
                    )
                } else {
                    self.remove_key_form(device, slot, &removal, &luks)
                }
            }
        }))
    }

    /// Re-probe after an action; fall back to the main screen when the
    /// target no longer resolves (the action's status stays visible).
    pub(super) fn inspect_after_action(
        &mut self,
        device_key: String,
        mut selected: crate::inspect_view::RowKey,
        mut collapsed: std::collections::BTreeSet<crate::inspect_view::SectionId>,
        old_report: &crate::model::InspectReport,
    ) -> Screen {
        if self.inspect_probe.is_some() {
            if let Some(entry) = self.inspect_cache.get(&device_key).cloned() {
                self.cache_invalidate(&device_key);
                let report = entry.report;
                Self::replace_inspect_report(old_report, &report, &mut collapsed, &mut selected);
                let screen = Screen::Inspect {
                    report: Box::new(report),
                    device_key: device_key.clone(),
                    selected,
                    collapsed,
                    loading: true,
                };
                self.queue_inspect_probe(&device_key);
                return screen;
            }
        }
        self.clear_pending_inspect_probe();
        let ctx = self.ctx.clone();
        let target = device_key.clone();
        match self.run_animated("Inspecting...", move || {
            gather::inspect_target(&ctx, &target)
        }) {
            Ok(report) => {
                let generation = self.fresh_generation();
                self.cache_insert(device_key.clone(), report.clone(), generation);
                Self::replace_inspect_report(old_report, &report, &mut collapsed, &mut selected);
                Screen::Inspect {
                    report: Box::new(report),
                    device_key,
                    selected,
                    collapsed,
                    loading: false,
                }
            }
            Err(_) => Screen::Main,
        }
    }

    pub(super) fn run_unmount(
        &mut self,
        target: &str,
        device_key: &str,
        selected: &crate::inspect_view::RowKey,
        collapsed: &std::collections::BTreeSet<crate::inspect_view::SectionId>,
        old_report: &crate::model::InspectReport,
    ) -> Result<Screen> {
        if !target.starts_with('/')
            || target.starts_with('-')
            || target.chars().any(|c| c == '\0' || c.is_control())
        {
            return Ok(self.message(
                "unmount",
                format!(
                    "refusing to unmount unsafe target '{}'",
                    crate::render::table::sanitize_controls(target)
                ),
            ));
        }
        let plan = actions::plan_umount(target, false, false);
        let output = self.run_plan("Unmounting...", &plan);
        self.refresh();
        if output.success {
            self.set_status(
                StatusKind::Success,
                format!("unmounted '{target}'"),
                Some(command_message_text(&plan.shell_line(), &output)),
            );
            return Ok(self.inspect_after_action(
                device_key.to_string(),
                selected.clone(),
                collapsed.clone(),
                old_report,
            ));
        }
        let combined = format!("{} {}", output.stdout, output.stderr).to_lowercase();
        if combined.contains("busy") {
            return Ok(Screen::Confirm {
                title: format!("Unmount {target}"),
                text: format!(
                    "'{target}' is busy.\n\n{}\n\nType 'lazy' to lazy-unmount, or 'force' to force-unmount.",
                    command_message_text(&plan.shell_line(), &output)
                ),
                typed: String::new(),
                action: ConfirmAction::Unmount {
                    target: target.to_string(),
                    device_key: Some(device_key.to_string()),
                },
            });
        }
        Ok(self.message(
            format!("unmount '{target}' failed"),
            command_message_text(&plan.shell_line(), &output),
        ))
    }

    /// Refresh a popped inspect snapshot after a child action flow.
    pub(in crate::app) fn refresh_inspect_screen(&mut self, screen: &mut Screen) {
        let Screen::Inspect {
            report,
            device_key,
            selected,
            collapsed,
            loading,
        } = screen
        else {
            return;
        };
        if self.inspect_probe.is_some() {
            let key = device_key.clone();
            self.cache_invalidate(&key);
            *loading = true;
            self.queue_inspect_probe(&key);
            return;
        }
        let ctx = self.ctx.clone();
        let target = device_key.clone();
        if let Ok(fresh) = self.run_animated("Inspecting...", move || {
            gather::inspect_target(&ctx, &target)
        }) {
            let generation = self.fresh_generation();
            self.cache_insert(device_key.clone(), fresh.clone(), generation);
            let old_report = std::mem::replace(report.as_mut(), fresh);
            *loading = false;
            Self::replace_inspect_report(&old_report, report, collapsed, selected);
        }
    }

    /// Synchronous re-probe preserving folds and selection (no worker).
    pub(super) fn reprobe_inspect(
        &mut self,
        device_key: String,
        mut selected: crate::inspect_view::RowKey,
        mut collapsed: std::collections::BTreeSet<crate::inspect_view::SectionId>,
        old_report: &crate::model::InspectReport,
    ) -> Screen {
        self.clear_pending_inspect_probe();
        let ctx = self.ctx.clone();
        let target = device_key.clone();
        match self.run_animated("Inspecting...", move || {
            gather::inspect_target(&ctx, &target)
        }) {
            Ok(report) => {
                let generation = self.fresh_generation();
                self.cache_insert(device_key.clone(), report.clone(), generation);
                Self::replace_inspect_report(old_report, &report, &mut collapsed, &mut selected);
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
        backup_exists: &mut bool,
        backup_check: &mut Option<Box<crate::model::HeaderBackupCheck>>,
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
                let Some(luks) = header.as_ref() else {
                    return Ok(next);
                };
                let Some(slot) = luks.keyslots.get(*selected) else {
                    return Ok(next);
                };
                let bound = luks.tokens_for_slot(slot.id);
                if !bound.is_empty() {
                    let names = bound
                        .iter()
                        .map(|t| format!("{} (#{})", t.kind, t.id))
                        .collect::<Vec<_>>()
                        .join(", ");
                    next = Some(self.message(
                        "Token-bound keyslot",
                        format!(
                            "Slot {} is bound to {names}.\n\
                             Token-bound keyslots are managed from Inspect → Tokens.\n\
                             Press r to remove the slot and its exclusive token(s).",
                            slot.id
                        ),
                    ));
                } else {
                    next = Some(self.change_key_form(device.to_string(), Some(slot.id)));
                }
            }
            KeyCode::Char('t') => {
                let Some(luks) = header.as_ref() else {
                    return Ok(next);
                };
                let Some(slot) = luks.keyslots.get(*selected) else {
                    return Ok(next);
                };
                let bound = luks.tokens_for_slot(slot.id);
                if !bound.is_empty() {
                    let names = bound
                        .iter()
                        .map(|t| format!("{} (#{})", t.kind, t.id))
                        .collect::<Vec<_>>()
                        .join(", ");
                    next = Some(self.message(
                        "Token-bound keyslot",
                        format!(
                            "Slot {} is bound to {names}.\n\
                             Testing a key is not available for a token-bound keyslot.",
                            slot.id
                        ),
                    ));
                } else {
                    next = Some(self.test_key_form(device.to_string(), Some(slot.id)));
                }
            }
            KeyCode::Char('d') => {
                let Some(luks) = header.as_ref() else {
                    return Ok(next);
                };
                if luks.version != 2 {
                    next = Some(self.message(
                        "LUKS2 required",
                        "keyslot PBKDF conversion needs a LUKS2 header; convert the header first.",
                    ));
                } else if let Some(slot) = luks.keyslots.get(*selected).cloned() {
                    let bound = luks.tokens_for_slot(slot.id);
                    if !bound.is_empty() {
                        let names = bound
                            .iter()
                            .map(|t| format!("{} (#{})", t.kind, t.id))
                            .collect::<Vec<_>>()
                            .join(", ");
                        next = Some(self.message(
                            "Token-bound keyslot",
                            format!(
                                "Slot {} is bound to {names}.\n\
                                 Re-derive is not available for a token-bound keyslot.",
                                slot.id
                            ),
                        ));
                    } else {
                        next = Some(self.convert_key_form(device.to_string(), slot.id, Some(slot)));
                    }
                }
            }
            KeyCode::Char('r') | KeyCode::Delete => {
                let Some(luks) = header.as_ref() else {
                    return Ok(next);
                };
                if luks.keyslots.is_empty() {
                    return Ok(next);
                }
                let Some(slot) = luks.keyslots.get(*selected).map(|slot| slot.id) else {
                    return Ok(next);
                };
                let removal = crate::actions::removal_from_slot(luks, slot);
                if crate::actions::removal_guard_refuses(luks, &removal) {
                    next = Some(Screen::Message {
                        title: "refusing to remove the last key".into(),
                        text: "This is the only usable key slot. Create another key first.".into(),
                    });
                } else {
                    next = Some(self.remove_key_form(device.to_string(), slot, &removal, luks));
                }
            }
            KeyCode::Char('b') => {
                next = Some(self.header_backup_form(device.to_string()));
            }
            KeyCode::Char('R') => {
                if self
                    .devices
                    .iter()
                    .find(|row| row.key == device)
                    .is_some_and(|row| row.reencrypting())
                {
                    next = Some(self.message(
                        "reencryption in progress",
                        "Resume it before restoring a header.",
                    ));
                } else {
                    next = Some(self.header_restore_form(device.to_string()));
                }
            }
            KeyCode::Char('v') => {
                let header_source = self.header_source_for(device);
                let target = self.resolve_header_device(device);
                let probe = header_source?.probe_target(&target).into_owned();
                let name = device.rsplit('/').next().unwrap_or(device);
                let path = crate::paths::header_backup_path(&self.ctx.backup_dir, name);
                let runner = self.ctx.runner;
                let check = self.run_animated("Checking header backup...", move || {
                    actions::verify_header_backup(runner, &probe, &path)
                });
                *backup_exists = check.exists;
                *backup_check = Some(Box::new(check));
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
                match doc.save_with_backup(&self.ctx.crypttab_path, &self.ctx.backup_dir) {
                    Ok(backup) => {
                        *dirty = false;
                        self.invalidate_inspect_cache(None);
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
                        3 | 4 => match crate::app::settings::normalize_private_dir(&value) {
                            Ok(normalized) => {
                                match crate::app::settings::private_dir_check(
                                    &normalized,
                                    self.ctx.fs,
                                ) {
                                    Ok(warnings) if warnings.is_empty() => {
                                        if *selected == 3 {
                                            self.settings.keyfile_dir = normalized;
                                        } else {
                                            self.settings.backup_dir = normalized.clone();
                                            self.ctx.backup_dir = normalized;
                                            self.invalidate_inspect_cache(None);
                                        }
                                    }
                                    Ok(warnings) => {
                                        let (title, purpose) = if *selected == 3 {
                                            ("key directory", FormPurpose::SettingsKeyDir)
                                        } else {
                                            ("backup directory", FormPurpose::SettingsBackupDir)
                                        };
                                        let mut form = Form::new(
                                            title,
                                            purpose,
                                            vec![FormField::text(
                                                "path",
                                                normalized.to_string_lossy(),
                                            )
                                            .with_browse(Browse::SelectDir)],
                                        );
                                        // The picker already surfaced the warning in this
                                        // form, so the next Enter is the confirmation.
                                        form.warning_confirmed = true;
                                        form.error = Some(format!(
                                            "warning: {}. Press Enter to accept.",
                                            warnings.join("; ")
                                        ));
                                        return Ok(Some(Screen::Form(form)));
                                    }
                                    Err(err) => {
                                        let title = if *selected == 3 {
                                            "invalid key directory"
                                        } else {
                                            "invalid backup directory"
                                        };
                                        return Ok(Some(self.message(title, err)));
                                    }
                                }
                            }
                            Err(err) => {
                                let title = if *selected == 3 {
                                    "invalid key directory"
                                } else {
                                    "invalid backup directory"
                                };
                                return Ok(Some(self.message(title, err)));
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
                3 => {
                    *picker = Some(Picker::open(
                        &self.settings.keyfile_dir.to_string_lossy(),
                        Browse::SelectDir,
                        None,
                        self.ctx.fs,
                    ));
                    return Ok(None);
                }
                4 => {
                    *picker = Some(Picker::open(
                        &self.settings.backup_dir.to_string_lossy(),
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
                3 => {
                    next = Some(Screen::Form(Form::new(
                        "key directory",
                        FormPurpose::SettingsKeyDir,
                        vec![
                            FormField::text("path", self.settings.keyfile_dir.to_string_lossy())
                                .with_browse(Browse::SelectDir),
                        ],
                    )));
                }
                4 => {
                    next = Some(Screen::Form(Form::new(
                        "backup directory",
                        FormPurpose::SettingsBackupDir,
                        vec![
                            FormField::text("path", self.settings.backup_dir.to_string_lossy())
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
        // Ctrl/Alt chords are not list shortcuts; Ctrl+O is the one exception
        // (an alias for `a`), and without this guard Ctrl+U would match the
        // plain `u` unlock action.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o') {
            return Ok(Some(self.add_file_pick_screen()));
        }
        let plain = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if !plain && matches!(key.code, KeyCode::Char(_)) {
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
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.selected = 0;
                self.clamp_selection();
            }
            KeyCode::Char('/') => {
                self.filter_before_input = self.filter.clone();
                self.filter_input = Some(self.filter.clone());
            }
            KeyCode::Char('S') => self.sort = self.sort.next(),
            KeyCode::Char('R') => self.sort_desc = !self.sort_desc,
            KeyCode::Char('r') | KeyCode::F(5) => self.refresh(),
            KeyCode::Enter => {
                return self.open_inspect();
            }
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
                        return Ok(Some(self.change_passphrase_form(key)));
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
            KeyCode::Char('a') => return Ok(Some(self.add_file_pick_screen())),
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

    fn add_file_pick_screen(&self) -> Screen {
        Screen::Form(
            Form::new(
                "Add file container",
                FormPurpose::AddFilePick,
                vec![FormField::text("file path", "").with_browse(Browse::OpenFile)],
            )
            .with_note("Select an existing file container to add to the list."),
        )
    }

    pub(super) fn open_inspect(&mut self) -> Result<Option<Screen>> {
        // S2: a synchronous probe must not be overwritten by an older worker result.
        self.clear_pending_inspect_probe();
        let Some(device) = self.selected_device() else {
            return Ok(None);
        };
        let key = device.key.clone();
        // Cache hit: show immediately and always re-probe in the background.
        if let Some(entry) = self.inspect_cache.get(&key).cloned() {
            self.cache_touch(&key);
            let volume_actions = crate::app::action_items_for(&entry.report.device);
            let sections = crate::inspect_view::build_sections(&entry.report, &volume_actions);
            let generation = self.fresh_generation();
            let screen = Screen::Inspect {
                collapsed: crate::inspect_view::default_collapsed(&sections),
                report: Box::new(entry.report),
                device_key: key.clone(),
                selected: crate::inspect_view::RowKey::Section(
                    crate::inspect_view::SectionId::Overview,
                ),
                loading: true,
            };
            self.queue_inspect_probe_with_generation(&key, generation);
            return Ok(Some(screen));
        }
        // Cache miss: one synchronous animated probe, then cache the result.
        let ctx = self.ctx.clone();
        let device_key = key.clone();
        match self.run_animated("Inspecting...", move || gather::inspect_target(&ctx, &key)) {
            Ok(report) => {
                let generation = self.fresh_generation();
                self.cache_insert(device_key.clone(), report.clone(), generation);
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

    /// Activate a volume action for an explicit device (inspect row dispatch).
    pub(super) fn activate_volume(
        &mut self,
        item: ActionItem,
        device: &Device,
    ) -> Result<Option<Screen>> {
        Ok(match item {
            ActionItem::EditCrypttab => match self.edit_crypttab_for(device) {
                Ok(screen) => screen,
                Err(err) => Some(self.message("crypttab read failed", err.to_string())),
            },
            ActionItem::Unlock => self.unlock_default(device.key.clone())?,
            ActionItem::UnlockDialog => Some(self.unlock_form(device.key.clone())),
            ActionItem::Lock => {
                Some(self.lock_volume(device.mapper.clone().unwrap_or_else(|| device.key.clone()))?)
            }
            ActionItem::Keys => Some(self.keys_screen(device.key.clone())),
            ActionItem::ChangePassphrase => Some(self.change_passphrase_form(device.key.clone())),
            ActionItem::BackupHeader => Some(self.header_backup_form(device.key.clone())),
            ActionItem::ConvertToLuks2 => Some(self.header_convert_form(device.key.clone())),
            ActionItem::EditLabel => Some(self.edit_label_form(device.key.clone())),
            ActionItem::RestoreHeader => Some(self.header_restore_form(device.key.clone())),
            ActionItem::RepairHeader => Some(self.header_repair_form(device.key.clone())),
            ActionItem::Wipe => Some(self.wipe_form(device.key.clone())),
            ActionItem::ResumeReencrypt => {
                let target = device.key.clone();
                Some(self.message(
                    "Resume reencryption",
                    format!(
                        "Reencryption is in progress on this volume. volCrypt cannot resume it safely inside the TUI yet.\n\nRun in a terminal:\n  volcrypt reencrypt --resume {} --yes\n\nThe command will require the device path read-back and the RESUME token.\nDo not restore an old header over an interrupted reencryption.",
                        target
                    ),
                ))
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
        if output.success {
            self.invalidate_inspect_cache(Some(&target));
        }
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

    /// Run steps one by one through `run_plan` so interactive plans get the
    /// terminal handoff. Stops at the first failure like `actions::run_steps`.
    pub(super) fn run_steps_with_handoff(
        &mut self,
        steps: &[PlanStep],
    ) -> anyhow::Result<Vec<(String, crate::backend::CommandOutput)>> {
        let mut completed: Vec<String> = Vec::new();
        let mut results = Vec::new();
        for step in steps {
            let output = self.run_plan(&step.label, &step.plan);
            let ok = output.success;
            let code = output.code;
            let stderr = output.stderr.trim().to_string();
            results.push((step.label.clone(), output));
            if !ok {
                let mut msg = if stderr.is_empty() {
                    format!(
                        "step '{}' failed (status {code:?})\nThe command ran in the handed-over terminal; check the output shown there.",
                        step.label
                    )
                } else {
                    format!("step '{}' failed (status {code:?}): {stderr}", step.label)
                };
                if !completed.is_empty() {
                    msg.push_str(&format!(
                        "\ncompleted steps before failure: {}",
                        completed.join(", ")
                    ));
                    msg.push_str(
                        "\nwarning: earlier steps may have changed the device; inspect before retrying",
                    );
                }
                return Err(anyhow::anyhow!(msg));
            }
            completed.push(step.label.clone());
        }
        Ok(results)
    }

    pub(super) fn run_steps_screen(
        &mut self,
        title: &str,
        done: &str,
        steps: &[PlanStep],
        device_key: &str,
    ) -> Screen {
        let runner = self.ctx.runner;
        let progress_label = match title {
            "close" => "Locking...".into(),
            "create key" => "Creating key...".into(),
            _ => format!("{title}..."),
        };
        let interactive = steps.iter().any(|step| step.plan.interactive);
        let result = if interactive {
            self.run_steps_with_handoff(steps)
        } else {
            self.run_animated(progress_label.as_str(), move || {
                actions::run_steps(runner, steps)
            })
        };
        self.refresh();
        match result {
            Ok(results) => {
                self.invalidate_inspect_cache(Some(device_key));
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
        let backup_exists = crate::paths::header_backup_path(&self.ctx.backup_dir, name).exists();
        let legacy_hint =
            crate::actions::legacy_backup_hint(self.ctx.fs, &self.ctx.backup_dir, name);
        Screen::Keys {
            device,
            header,
            selected: 0,
            backup_exists,
            backup_check: None,
            legacy_hint,
        }
    }
}
