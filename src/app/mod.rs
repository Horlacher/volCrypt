//! TUI application: screen state, key handling and action workflows.

use std::path::PathBuf;

use anyhow::{bail, Result};
use crossterm::event::{self, KeyCode, KeyEvent, KeyModifiers};
use crossterm::{cursor, execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::actions::{self, FormatOptions, FormatPbkdf, LuksVersion, PlanStep, SecretFile};
use crate::benchmark;
use crate::cli::{format_partitions, mapping_mounts};
use crate::crypttab::CrypttabDocument;
use crate::gather::{self, Context};
use crate::model::{Device, HeaderProbe, InspectReport, LuksHeader, OpenState};
use crate::picker::{Browse, Picker, PickerOutcome};

#[derive(Debug, Clone, Default)]
pub struct AppOptions {
    pub no_color: bool,
    pub explicit_crypttab: bool,
}

/// Run the interactive TUI until the user quits.
fn settings_config_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("volcrypt").join("settings.json"))
}

fn load_persisted_settings(app: &mut App<'_>, explicit_crypttab: bool) {
    let Some(path) = settings_config_path() else {
        return;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    if !explicit_crypttab {
        if let Some(v) = value.get("crypttab_path").and_then(|v| v.as_str()) {
            app.ctx.crypttab_path = PathBuf::from(v);
        }
    }
    if let Some(v) = value.get("target_unlock_secs").and_then(|v| v.as_f64()) {
        app.settings.target_unlock_secs = v;
    }
    if let Some(v) = value.get("worker_count").and_then(|v| v.as_u64()) {
        app.ctx.workers = (v as usize).max(1);
    }
    if let Some(v) = value.get("df_units").and_then(|v| v.as_str()) {
        app.ctx.df_human = v == "human";
    }
    if let Some(v) = value.get("color").and_then(|v| v.as_bool()) {
        app.settings.color = v;
    }
}

fn save_persisted_settings(app: &App<'_>) {
    let Some(path) = settings_config_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let value = serde_json::json!({
        "crypttab_path": app.ctx.crypttab_path.to_string_lossy(),
        "target_unlock_secs": app.settings.target_unlock_secs,
        "worker_count": app.ctx.workers,
        "df_units": if app.ctx.df_human { "human" } else { "bytes" },
        "color": app.settings.color,
    });
    let _ = std::fs::write(path, value.to_string());
}

pub fn run(ctx: &Context<'_>, options: AppOptions) -> Result<()> {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            terminal::LeaveAlternateScreen,
            cursor::Show
        );
        original_hook(info);
    }));

    let guard = TerminalGuard::enter()?;
    let mut app = App::new(ctx);
    load_persisted_settings(&mut app, options.explicit_crypttab);
    if options.no_color {
        app.settings.color = false;
    }
    let progress_terminal = guard.terminal.clone();
    let progress_color = app.settings.color;
    app.progress = Some(Box::new(move |label: &str| {
        if label.is_empty() {
            return;
        }
        let _ = progress_terminal
            .borrow_mut()
            .draw(|frame| crate::render::render_busy(frame, progress_color, label));
    }));
    app.refresh();
    maybe_show_unprivileged_empty_warning(&mut app, current_user_is_root());
    loop {
        guard
            .terminal
            .borrow_mut()
            .draw(|frame| crate::render::render(frame, &app))?;
        if let event::Event::Key(key) = event::read()? {
            if app.handle_key(key)? == Flow::Quit {
                break;
            }
        }
    }
    save_persisted_settings(&app);
    Ok(())
}

/// Whether the current effective user is root.
fn current_user_is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() == 0 }
}

/// Show startup guidance when an unprivileged session has no visible data.
fn maybe_show_unprivileged_empty_warning(app: &mut App<'_>, running_as_root: bool) {
    if running_as_root || !app.devices.is_empty() || !matches!(app.screen, Screen::Main) {
        return;
    }

    app.screen = Screen::Message {
        title: "not running as root".into(),
        text: concat!(
            "No volumes or readable encryption information could be found.\n\n",
            "If you expected encrypted volumes or crypttab entries, you may need root or ",
            "equivalent permissions.\nRe-run with `sudo volcrypt`, or check `--crypttab`."
        )
        .into(),
        next: Some(Box::new(Screen::Main)),
    };
}

struct TerminalGuard {
    terminal: std::rc::Rc<std::cell::RefCell<Terminal<CrosstermBackend<std::io::Stdout>>>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        terminal::enable_raw_mode()?;
        execute!(
            std::io::stdout(),
            terminal::EnterAlternateScreen,
            cursor::Hide
        )?;
        let backend = CrosstermBackend::new(std::io::stdout());
        Ok(Self {
            terminal: std::rc::Rc::new(std::cell::RefCell::new(Terminal::new(backend)?)),
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            terminal::LeaveAlternateScreen,
            cursor::Show
        );
        if let Ok(mut terminal) = self.terminal.try_borrow_mut() {
            let _ = terminal.show_cursor();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Quit,
}

/// Screens drawn as popups over the previous screen.
pub fn is_modal(screen: &Screen) -> bool {
    matches!(
        screen,
        Screen::Actions { .. }
            | Screen::Form(_)
            | Screen::Confirm { .. }
            | Screen::Message { .. }
            | Screen::Help { .. }
            | Screen::Settings { .. }
            | Screen::Keys { .. }
    )
}

impl Screen {
    fn sanitize_for_back_stack(&mut self) {
        if let Screen::Form(form) = self {
            form.zeroize_secrets();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Device,
    Status,
    Mapping,
    Crypttab,
    Warn,
    Size,
    Uid,
}

impl SortColumn {
    fn next(self) -> Self {
        match self {
            SortColumn::Mapping => SortColumn::Crypttab,
            SortColumn::Crypttab => SortColumn::Status,
            SortColumn::Status => SortColumn::Warn,
            SortColumn::Warn => SortColumn::Size,
            SortColumn::Size => SortColumn::Device,
            SortColumn::Device => SortColumn::Uid,
            SortColumn::Uid => SortColumn::Mapping,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortColumn::Device => "device",
            SortColumn::Status => "state",
            SortColumn::Mapping => "name",
            SortColumn::Crypttab => "ctab",
            SortColumn::Warn => "warn",
            SortColumn::Size => "size",
            SortColumn::Uid => "uuid",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub target_unlock_secs: f64,
    pub color: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            target_unlock_secs: 6.0,
            color: true,
        }
    }
}

pub const SETTINGS_ROWS: usize = 5;

fn next_workers(count: usize) -> usize {
    match count {
        1 => 2,
        2 => 4,
        4 => 8,
        _ => 1,
    }
}

mod form;
pub use form::*;

mod confirm;
pub use confirm::ConfirmAction;

mod format;
pub use format::FormatState;

#[derive(Debug, Clone)]
pub enum Screen {
    Main,
    /// Navigation sentinel: return to the previous screen. Never rendered.
    Back,
    Inspect {
        report: Box<InspectReport>,
        scroll: u16,
        fstab_selected: usize,
    },
    Actions {
        selected: usize,
    },
    Form(Form),
    Confirm {
        title: String,
        text: String,
        typed: String,
        action: ConfirmAction,
    },
    Keys {
        device: String,
        header: Option<LuksHeader>,
        selected: usize,
        backup_exists: bool,
    },
    Crypttab {
        doc: CrypttabDocument,
        selected: usize,
        dirty: bool,
    },
    Format(FormatState),
    Settings {
        selected: usize,
    },
    Help {
        scroll: u16,
    },
    Message {
        title: String,
        text: String,
        next: Option<Box<Screen>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionItem {
    Inspect,
    Unlock,
    UnlockDialog,
    Lock,
    Keys,
    ChangePassphrase,
    BackupHeader,
    RestoreHeader,
    Wipe,
    EditCrypttab,
}

impl ActionItem {
    pub fn label(self) -> &'static str {
        match self {
            ActionItem::Inspect => "Inspect",
            ActionItem::Unlock => "Unlock",
            ActionItem::UnlockDialog => "Unlock with options",
            ActionItem::Lock => "Lock",
            ActionItem::Keys => "Manage keys",
            ActionItem::ChangePassphrase => "Change passphrase",
            ActionItem::BackupHeader => "Backup header",
            ActionItem::RestoreHeader => "Restore header",
            ActionItem::Wipe => "Wipe keys (destructive)",
            ActionItem::EditCrypttab => "Crypttab entry",
        }
    }
}

pub struct App<'a> {
    pub ctx: Context<'a>,
    pub devices: Vec<Device>,
    pub selected: usize,
    pub filter: String,
    pub filter_input: Option<String>,
    filter_before_input: String,
    pub sort: SortColumn,
    pub sort_desc: bool,
    pub screen: Screen,
    /// Parent screens behind the current one (bottom first).
    pub back_stack: Vec<Screen>,
    pub settings: Settings,
    progress: Option<Box<dyn FnMut(&str)>>,
}

/// Lifecycle order: absent -> present inactive -> active.
fn state_lifecycle_rank(state: OpenState) -> u8 {
    match state {
        OpenState::Offline => 0,
        OpenState::Closed => 1,
        OpenState::Opened => 2,
    }
}

fn size_cmp(left: &Device, right: &Device) -> std::cmp::Ordering {
    let left_size = device_size(left);
    let right_size = device_size(right);
    match (left_size, right_size) {
        (Some(left), Some(right)) => left
            .partial_cmp(&right)
            .unwrap_or(std::cmp::Ordering::Equal),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn device_size(device: &Device) -> Option<f64> {
    device
        .backing
        .as_ref()
        .and_then(|backing| backing.size.as_deref())
        .and_then(human_size_bytes)
}

fn human_size_bytes(value: &str) -> Option<f64> {
    let value = value.trim();
    if value.is_empty() || value == "-" {
        return None;
    }
    let mut number_end = 0;
    for (index, ch) in value.char_indices() {
        if ch.is_ascii_digit() || ch == '.' {
            number_end = index + ch.len_utf8();
        } else {
            break;
        }
    }
    if number_end == 0 {
        return None;
    }
    let number: f64 = value[..number_end].parse().ok()?;
    let suffix = value[number_end..].trim().to_ascii_lowercase();
    let multiplier = match suffix.chars().next() {
        None => 1.0,
        Some('b') => 1.0,
        Some('k') => 1024.0,
        Some('m') => 1024.0_f64.powi(2),
        Some('g') => 1024.0_f64.powi(3),
        Some('t') => 1024.0_f64.powi(4),
        Some('p') => 1024.0_f64.powi(5),
        Some('e') => 1024.0_f64.powi(6),
        _ => return None,
    };
    Some(number * multiplier)
}

fn command_message_text(command: &str, output: &crate::backend::CommandOutput) -> String {
    let body = if output.success {
        output.stdout.trim()
    } else {
        let err = output.stderr.trim();
        if err.is_empty() {
            output.stdout.trim()
        } else {
            err
        }
    };
    if body.is_empty() {
        format!("$ {command}")
    } else {
        format!("$ {command}\n\n{body}")
    }
}
impl<'a> App<'a> {
    pub fn new(ctx: &Context<'a>) -> Self {
        Self {
            ctx: ctx.clone(),
            devices: Vec::new(),
            selected: 0,
            filter: String::new(),
            filter_input: None,
            filter_before_input: String::new(),
            sort: SortColumn::Mapping,
            sort_desc: false,
            screen: Screen::Main,
            back_stack: Vec::new(),
            settings: Settings {
                color: std::env::var_os("NO_COLOR").is_none(),
                ..Settings::default()
            },
            progress: None,
        }
    }

    fn blocking<T>(&mut self, label: &str, op: impl FnOnce(&mut Self) -> T) -> T {
        if let Some(mut hook) = self.progress.take() {
            hook(label);
            self.progress = Some(hook);
        }
        let out = op(self);
        if let Some(mut hook) = self.progress.take() {
            hook("");
            self.progress = Some(hook);
        }
        out
    }

    pub fn refresh(&mut self) {
        self.blocking("Refreshing devices...", |app| {
            match gather::gather_devices(&app.ctx) {
                Ok(devices) => {
                    app.devices = devices;
                    app.clamp_selection();
                }
                Err(err) => {
                    app.devices.clear();
                    app.clamp_selection();
                    if matches!(app.screen, Screen::Main) {
                        app.screen = Screen::Message {
                            title: "refresh failed".into(),
                            text: err.to_string(),
                            next: Some(Box::new(Screen::Main)),
                        };
                    }
                }
            }
        });
    }

    fn clamp_selection(&mut self) {
        let len = self.visible_indices().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    pub fn visible_indices(&self) -> Vec<usize> {
        let needle = self.filter.to_lowercase();
        let mut indices: Vec<usize> = self
            .devices
            .iter()
            .enumerate()
            .filter(|(_, device)| {
                if needle.is_empty() {
                    return true;
                }
                let in_crypttab = if device.in_crypttab() { "YES" } else { "NO" };
                let size = device
                    .backing
                    .as_ref()
                    .and_then(|backing| backing.size.as_deref())
                    .unwrap_or("-");
                let haystack = format!(
                    "{} {} {} {} {} {} {} {} {}",
                    device.name,
                    device.device_path.as_deref().unwrap_or("-"),
                    device.open.label(),
                    device.header.label(),
                    device.uid.as_deref().unwrap_or(""),
                    in_crypttab,
                    device.warning_severity().label(),
                    size,
                    if device.in_crypttab() { "yes" } else { "no" }
                )
                .to_lowercase();
                haystack.contains(&needle)
            })
            .map(|(index, _)| index)
            .collect();
        indices.sort_by(|a, b| {
            let left = &self.devices[*a];
            let right = &self.devices[*b];
            let order = match self.sort {
                SortColumn::Device => crate::render::table::natural_cmp(
                    left.device_path.as_deref().unwrap_or("-"),
                    right.device_path.as_deref().unwrap_or("-"),
                ),
                SortColumn::Status => {
                    state_lifecycle_rank(left.open).cmp(&state_lifecycle_rank(right.open))
                }
                SortColumn::Mapping => left.name.cmp(&right.name),
                SortColumn::Crypttab => left.in_crypttab().cmp(&right.in_crypttab()),
                SortColumn::Warn => left
                    .warning_severity()
                    .rank()
                    .cmp(&right.warning_severity().rank()),
                SortColumn::Size => size_cmp(left, right),
                SortColumn::Uid => left.uid.cmp(&right.uid),
            };
            if self.sort_desc {
                order.reverse()
            } else {
                order
            }
        });
        indices
    }

    pub fn selected_device(&self) -> Option<&Device> {
        self.visible_indices()
            .get(self.selected)
            .map(|index| &self.devices[*index])
    }

    fn selected_key(&self) -> Option<String> {
        self.selected_device().map(|device| device.key.clone())
    }

    pub fn action_items(&self) -> Vec<ActionItem> {
        let Some(device) = self.selected_device() else {
            return vec![ActionItem::EditCrypttab];
        };
        let header_valid = matches!(device.header, HeaderProbe::Valid(_));
        let mut items = vec![ActionItem::Inspect];
        if device.open != OpenState::Opened {
            if device
                .crypttab
                .as_ref()
                .is_some_and(|entry| entry.has_keyfile())
            {
                items.push(ActionItem::Unlock);
            }
            items.push(ActionItem::UnlockDialog);
        }
        if device.open == OpenState::Opened {
            items.push(ActionItem::Lock);
        }
        if header_valid {
            // Key changes live in the keys screen; `p` stays as a shortcut.
            items.extend([ActionItem::Keys, ActionItem::BackupHeader]);
        }
        // Restore and wipe stay available for a damaged header: they are the
        // recovery path when the header cannot be read.
        items.extend([ActionItem::RestoreHeader, ActionItem::EditCrypttab]);
        items.push(ActionItem::Wipe);
        items
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Result<Flow> {
        if key.kind == crossterm::event::KeyEventKind::Release {
            return Ok(Flow::Continue);
        }
        let screen = std::mem::replace(&mut self.screen, Screen::Main);
        let previous = screen.clone();
        let (screen, flow) = self.handle_screen(screen, key)?;
        self.screen = self.navigate(&previous, screen);
        Ok(flow)
    }

    /// Resolve a screen transition against the navigation stack.
    fn navigate(&mut self, previous: &Screen, next: Screen) -> Screen {
        if matches!(next, Screen::Back) {
            return self.back_stack.pop().unwrap_or(Screen::Main);
        }
        if matches!(next, Screen::Main) {
            self.back_stack.clear();
            return Screen::Main;
        }
        // The same screen updated in place (selection, typed text, ...).
        if std::mem::discriminant(previous) == std::mem::discriminant(&next) {
            return next;
        }
        // Leaving a modal for a full-screen view replaces its parent, e.g.
        // submitting the crypttab entry form lands back on the editor.
        if is_modal(previous) && !is_modal(&next) {
            if let Some(mut popped) = self.back_stack.pop() {
                popped.sanitize_for_back_stack();
            }
            return next;
        }
        let mut back = previous.clone();
        back.sanitize_for_back_stack();
        self.back_stack.push(back);
        next
    }

    fn handle_screen(&mut self, mut screen: Screen, key: KeyEvent) -> Result<(Screen, Flow)> {
        match &mut screen {
            Screen::Main => {
                if key.code == KeyCode::Char('q') && self.filter_input.is_none() {
                    return Ok((Screen::Main, Flow::Quit));
                }
                if let Some(new_screen) = self.handle_main_key(key)? {
                    screen = new_screen;
                }
            }
            Screen::Inspect {
                report,
                scroll,
                fstab_selected,
            } => match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => screen = Screen::Back,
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
                        screen = Screen::Confirm {
                            title: "Mount".into(),
                            text: format!(
                                "mount {target} ({spec} {fstype}, options {options})\nType 'mount' to confirm."
                            ),
                            typed: String::new(),
                            action: ConfirmAction::Mount { target },
                        };
                    } else {
                        screen = Screen::Message {
                            title: "nothing to mount".into(),
                            text: "No matching fstab entry for this volume.".into(),
                            next: Some(Box::new(Screen::Main)),
                        };
                    }
                }
                KeyCode::Tab if !report.fstab.is_empty() => {
                    *fstab_selected = (*fstab_selected + 1) % report.fstab.len();
                }
                KeyCode::BackTab if !report.fstab.is_empty() => {
                    *fstab_selected =
                        (*fstab_selected + report.fstab.len() - 1) % report.fstab.len();
                }
                KeyCode::Char('o') | KeyCode::Char('u')
                    if report.device.open != OpenState::Opened =>
                {
                    let key = report.device.key.clone();
                    if let Some(new_screen) = self.unlock_default(key)? {
                        screen = new_screen;
                    }
                }
                KeyCode::Char('O') | KeyCode::Char('U')
                    if report.device.open != OpenState::Opened =>
                {
                    let key = report.device.key.clone();
                    screen = self.unlock_form(key);
                }
                KeyCode::Char('l') if report.device.open == OpenState::Opened => {
                    let key = report.device.key.clone();
                    screen = self.lock_screen(key);
                }
                KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
                KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                KeyCode::PageDown => *scroll = scroll.saturating_add(15),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(15),
                _ => {}
            },
            Screen::Actions { selected } => {
                let items = self.action_items();
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => screen = Screen::Back,
                    KeyCode::Down | KeyCode::Char('j') => {
                        *selected = (*selected + 1).min(items.len().saturating_sub(1))
                    }
                    KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                    KeyCode::Enter => {
                        if let Some(item) = items.get(*selected).copied() {
                            if let Some(new_screen) = self.activate(item)? {
                                screen = new_screen;
                            }
                        }
                    }
                    KeyCode::Char(c) if c.is_ascii_digit() => {
                        let index = c.to_digit(10).unwrap_or(0) as usize;
                        if index > 0 && index <= items.len() {
                            if let Some(new_screen) = self.activate(items[index - 1])? {
                                screen = new_screen;
                            }
                        }
                    }
                    _ => {}
                }
            }
            Screen::Form(form) => match self.handle_form_key(form, key) {
                Ok(Some(new_screen)) => screen = new_screen,
                Ok(None) => {}
                Err(err) => {
                    form.error = Some(err.to_string());
                }
            },
            Screen::Confirm {
                title,
                text,
                typed,
                action,
            } => match key.code {
                KeyCode::Esc => screen = Screen::Back,
                KeyCode::Backspace => {
                    typed.pop();
                }
                KeyCode::Char(c) => typed.push(c),
                KeyCode::Enter => {
                    let action = action.clone();
                    let typed = typed.clone();
                    let _ = (title, text);
                    screen = match self.run_confirmed(action, &typed) {
                        Ok(next) => next,
                        Err(err) => self.message("action failed", err.to_string()),
                    };
                }
                _ => {}
            },
            Screen::Keys {
                device,
                header,
                selected,
                ..
            } => match key.code {
                KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('q') => screen = Screen::Back,
                KeyCode::Down | KeyCode::Char('j') => {
                    let len = header.as_ref().map(|h| h.keyslots.len()).unwrap_or(0);
                    *selected = (*selected + 1).min(len.saturating_sub(1));
                }
                KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                KeyCode::Char('a') => {
                    screen = self.add_key_form(device.clone());
                }
                KeyCode::Char('e') => {
                    screen = self.change_key_form(device.clone());
                }
                KeyCode::Char('t') => {
                    let slot = header
                        .as_ref()
                        .and_then(|h| h.keyslots.get(*selected))
                        .map(|slot| slot.id);
                    screen = self.test_key_form(device.clone(), slot);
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
                        screen = Screen::Message {
                            title: "refusing to remove the last key".into(),
                            text: "This is the only usable key slot. Add another key first.".into(),
                            next: Some(Box::new(Screen::Main)),
                        };
                    } else if let Some(slot) = slot {
                        screen = self.remove_key_form(device.clone(), slot);
                    }
                }
                KeyCode::Char('b') => {
                    screen = self.header_backup_form(device.clone());
                }
                KeyCode::Char('w') => {
                    screen = self.wipe_form(device.clone());
                }
                _ => {}
            },
            Screen::Crypttab {
                doc,
                selected,
                dirty,
            } => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    if *dirty {
                        screen = Screen::Confirm {
                            title: "Discard changes?".into(),
                            text: "Crypttab has unsaved changes. Type 'discard' to leave.".into(),
                            typed: String::new(),
                            action: ConfirmAction::ForceClose {
                                mapping: "__discard__".into(),
                                force: false,
                            },
                        };
                    } else {
                        screen = Screen::Back;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let len = doc.entries().len();
                    *selected = (*selected + 1).min(len.saturating_sub(1));
                }
                KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                KeyCode::Char('a') => {
                    screen = self.crypttab_form(None)?;
                }
                KeyCode::Char('e') | KeyCode::Enter => {
                    let name = doc.entries().get(*selected).map(|entry| entry.name.clone());
                    if let Some(name) = name {
                        screen = self.crypttab_form(Some(name))?;
                    }
                }
                KeyCode::Char('d') => {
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
                            screen = Screen::Message {
                                title: "crypttab saved".into(),
                                text,
                                next: Some(Box::new(Screen::Main)),
                            };
                        }
                        Err(err) => {
                            screen = Screen::Message {
                                title: "save failed".into(),
                                text: err.to_string(),
                                next: Some(Box::new(Screen::Crypttab {
                                    doc: doc.clone(),
                                    selected: *selected,
                                    dirty: *dirty,
                                })),
                            };
                        }
                    }
                }
                _ => {}
            },
            Screen::Format(state) => {
                if let Some(new_screen) = self.handle_format_key(state, key)? {
                    screen = new_screen;
                }
            }
            Screen::Settings { selected } => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => screen = Screen::Back,
                KeyCode::Down | KeyCode::Char('j') => {
                    *selected = (*selected + 1).min(SETTINGS_ROWS - 1);
                }
                KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                KeyCode::Right | KeyCode::Char('+') | KeyCode::Enter => match *selected {
                    0 => {
                        screen = Screen::Form(Form::new(
                            "crypttab path",
                            FormPurpose::SettingsCrypttab,
                            vec![
                                FormField::text("path", self.ctx.crypttab_path.to_string_lossy())
                                    .with_browse(Browse::OpenFile),
                            ],
                        ));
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
                    screen = Screen::Form(Form::new(
                        "crypttab path",
                        FormPurpose::SettingsCrypttab,
                        vec![
                            FormField::text("path", self.ctx.crypttab_path.to_string_lossy())
                                .with_browse(Browse::OpenFile),
                        ],
                    ));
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
            },
            Screen::Help { scroll } => match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::F(1) => {
                    screen = Screen::Back
                }
                KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
                KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                KeyCode::PageDown => *scroll = scroll.saturating_add(10),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                _ => {}
            },
            Screen::Message { next, .. } => {
                let next = next.take().map(|screen| *screen).unwrap_or(Screen::Main);
                screen = next;
            }
            Screen::Back => {} // resolved by App::navigate
        }
        Ok((screen, Flow::Continue))
    }

    fn handle_main_key(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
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
                        return Ok(Some(self.lock_screen(device.key.clone())));
                    }
                }
            }
            KeyCode::Char('K') => {
                if let Some(key) = self.selected_key() {
                    return Ok(Some(self.keys_screen(key)));
                }
            }
            KeyCode::Char('p') => {
                if let Some(key) = self.selected_key() {
                    return Ok(Some(self.change_key_form(key)));
                }
            }
            KeyCode::Char('b') => {
                if let Some(key) = self.selected_key() {
                    return Ok(Some(self.header_backup_form(key)));
                }
            }
            KeyCode::Char('c') => return self.crypttab_screen(),
            KeyCode::Char('f') => return self.format_screen(),
            KeyCode::Char(',') => return Ok(Some(Screen::Settings { selected: 0 })),
            KeyCode::F(1) | KeyCode::Char('h') | KeyCode::Char('?') => {
                return Ok(Some(Screen::Help { scroll: 0 }));
            }
            _ => {}
        }
        Ok(None)
    }

    fn open_inspect(&self) -> Result<Option<Screen>> {
        let Some(device) = self.selected_device() else {
            return Ok(None);
        };
        match gather::inspect_target(&self.ctx, &device.key) {
            Ok(report) => Ok(Some(Screen::Inspect {
                report: Box::new(report),
                scroll: 0,
                fstab_selected: 0,
            })),
            Err(err) => Ok(Some(self.message("inspect failed", err.to_string()))),
        }
    }

    fn message(&self, title: impl Into<String>, text: impl Into<String>) -> Screen {
        Screen::Message {
            title: title.into(),
            text: text.into(),
            next: Some(Box::new(Screen::Main)),
        }
    }

    fn activate(&mut self, item: ActionItem) -> Result<Option<Screen>> {
        Ok(match item {
            ActionItem::EditCrypttab => self.edit_crypttab()?,
            _ => {
                let Some(key) = self.selected_key() else {
                    return Ok(None);
                };
                match item {
                    ActionItem::Inspect => self.open_inspect()?,
                    ActionItem::Unlock => self.unlock_default(key)?,
                    ActionItem::UnlockDialog => Some(self.unlock_form(key)),
                    ActionItem::Lock => Some(self.lock_screen(key)),
                    ActionItem::Keys => Some(self.keys_screen(key)),
                    ActionItem::ChangePassphrase => Some(self.change_key_form(key)),
                    ActionItem::BackupHeader => Some(self.header_backup_form(key)),
                    ActionItem::RestoreHeader => Some(self.header_restore_form(key)),
                    ActionItem::Wipe => Some(self.wipe_form(key)),
                    _ => None,
                }
            }
        })
    }

    /// Unlock with the default action: crypttab entries with a key file open
    /// directly, everything else falls back to the key/passphrase dialog.
    fn unlock_default(&mut self, target: String) -> Result<Option<Screen>> {
        let has_keyfile = crate::crypttab::find_by_name(&self.ctx.entries()?, &target)
            .is_some_and(|entry| entry.has_keyfile());
        if has_keyfile {
            self.quick_unlock(target)
        } else {
            Ok(Some(self.unlock_form(target)))
        }
    }

    /// Open a crypttab volume using its configured key file and options,
    /// without asking for anything.
    fn quick_unlock(&mut self, target: String) -> Result<Option<Screen>> {
        let plan = actions::plan_open(&self.ctx, &target, None);
        let plan = match plan {
            Ok(plan) => plan,
            Err(err) => return Ok(Some(self.message("unlock failed", err.to_string()))),
        };
        let output = self.blocking("Unlocking...", |app| {
            let output = plan.run(app.ctx.runner);
            app.refresh();
            output
        });
        Ok(Some(self.message(
            if output.success {
                "unlock ok"
            } else {
                "unlock failed"
            },
            format!("{}\n{}", plan.shell_line(), output.stderr.trim()),
        )))
    }

    fn unlock_form(&self, target: String) -> Screen {
        let mut form = Form::new(
            format!("Unlock {target}"),
            FormPurpose::Unlock { target },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    fn lock_screen(&self, mapping: String) -> Screen {
        let mounts = mapping_mounts(self.ctx.runner, &mapping);
        let force = !mounts.is_empty();
        let text = if force {
            format!(
                "Active mounts:\n  {}\n\nType 'lazy' to lazy-unmount first, or 'force' to close anyway.",
                mounts.join(", ")
            )
        } else {
            format!("Close {mapping}?\nType 'close' to confirm.")
        };
        Screen::Confirm {
            title: format!("Lock {mapping}"),
            text,
            typed: String::new(),
            action: ConfirmAction::ForceClose { mapping, force },
        }
    }

    fn run_steps_screen(&self, title: &str, steps: &[PlanStep]) -> Screen {
        match actions::run_steps(self.ctx.runner, steps) {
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

    fn keys_screen(&self, device: String) -> Screen {
        let header = match gather::inspect_target(&self.ctx, &device) {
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

    fn add_key_form(&self, device: String) -> Screen {
        let mut form = Form::new(
            format!("Add key to {device}"),
            FormPurpose::AddKey { device },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    fn remove_key_form(&self, device: String, slot: u32) -> Screen {
        let mut form = Form::new(
            format!("Remove slot {slot} from {device}"),
            FormPurpose::RemoveKey { device, slot },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    fn change_key_form(&self, device: String) -> Screen {
        let mut form = Form::new(
            format!("Edit keyslot in {device}"),
            FormPurpose::ChangeKey { device },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    fn test_key_form(&self, device: String, slot: Option<u32>) -> Screen {
        let mut form = Form::new(
            format!("Test key for {device}"),
            FormPurpose::TestKey { device, slot },
            Vec::new(),
        );
        sync_key_form(&mut form);
        Screen::Form(form)
    }

    fn header_backup_form(&self, device: String) -> Screen {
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

    fn header_restore_form(&self, device: String) -> Screen {
        Screen::Form(Form::new(
            format!("Restore header of {device}"),
            FormPurpose::HeaderRestore {
                device: device.clone(),
            },
            vec![
                FormField::text("backup path", "").with_browse(Browse::OpenFile),
                FormField::text("type the device path to confirm", ""),
            ],
        ))
    }

    fn wipe_form(&self, device: String) -> Screen {
        Screen::Form(
            Form::new(
                format!("Wipe all keys of {device}"),
                FormPurpose::Wipe {
                    device: device.clone(),
                },
                vec![FormField::text("type the device path to confirm", "")],
            )
            .with_note(
                "This erases every key slot: all passphrases and key files stop working. \
                 The encrypted data stays on disk but becomes unreadable unless you have a \
                 header backup. Back up the header first (h on the keys screen).",
            ),
        )
    }

    fn crypttab_form(&self, name: Option<String>) -> Result<Screen> {
        let existing = match name.as_deref() {
            Some(name) => {
                let doc = CrypttabDocument::read(&self.ctx.crypttab_path).map_err(|err| {
                    anyhow::anyhow!("reading {}: {err}", self.ctx.crypttab_path.display())
                })?;
                Some(doc.find(name).cloned().ok_or_else(|| {
                    anyhow::anyhow!(
                        "crypttab entry '{name}' not found in {}",
                        self.ctx.crypttab_path.display()
                    )
                })?)
            }
            None => None,
        };
        Ok(Screen::Form(Form::new(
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
        )))
    }

    /// Edit the crypttab entry of the selected volume, or create one prefilled
    /// from the volume when it is not in crypttab yet.
    fn crypttab_form_for_device(&self, device: &Device) -> Result<Screen> {
        if let Some(entry) = &device.crypttab {
            return self.crypttab_form(Some(entry.name.clone()));
        }
        Ok(Screen::Form(Form::new(
            format!("Add crypttab entry for {}", device.name),
            FormPurpose::CrypttabEntry { original: None },
            vec![
                FormField::text("name", device.name.clone()),
                FormField::text(
                    "device",
                    device
                        .device_path
                        .clone()
                        .unwrap_or_else(|| device.key.clone()),
                ),
                crypttab_create_keyfile_field(),
                FormField::text("key file", "-").with_browse(Browse::OpenFile),
                FormField::text("options", "luks"),
            ],
        )))
    }

    fn edit_crypttab(&self) -> Result<Option<Screen>> {
        match self.selected_device() {
            Some(device) => Ok(Some(self.crypttab_form_for_device(device)?)),
            None => self.crypttab_screen(),
        }
    }

    fn crypttab_screen(&self) -> Result<Option<Screen>> {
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

    fn format_screen(&self) -> Result<Option<Screen>> {
        let partitions = format_partitions(self.ctx.runner, self.ctx.fs);
        let selected = 0;
        let version = LuksVersion::Luks2;
        let options =
            FormatOptions::defaults(partitions.first().cloned().unwrap_or_default(), version);
        let warning = partitions.first().and_then(|device| {
            crate::backend::lsblk::fs_identity(self.ctx.runner, device).map(|fs| {
                format!(
                    "{device} looks used ({}) - formatting destroys it",
                    fs.fstype
                )
            })
        });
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

    fn handle_format_key(
        &mut self,
        state: &mut FormatState,
        key: KeyEvent,
    ) -> Result<Option<Screen>> {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(Some(Screen::Back)),
            KeyCode::Down | KeyCode::Char('j') if !state.partitions.is_empty() => {
                state.selected = (state.selected + 1).min(state.partitions.len() - 1);
                self.sync_format_device(state);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                state.selected = state.selected.saturating_sub(1);
                self.sync_format_device(state);
            }
            KeyCode::Char('1') => {
                state.version = LuksVersion::Luks1;
                state.recommendation = None;
                self.sync_format_options(state);
            }
            KeyCode::Char('2') => {
                state.version = LuksVersion::Luks2;
                state.recommendation = None;
                self.sync_format_options(state);
            }
            KeyCode::Char('K') => {
                let name = state.options.device.rsplit('/').next().unwrap_or("volume");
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
                let out = self.ctx.runner.run("cryptsetup", &["benchmark"]);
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

    fn sync_format_device(&self, state: &mut FormatState) {
        if let Some(device) = state.partitions.get(state.selected) {
            state.options.device = device.clone();
            state.warning = crate::backend::lsblk::fs_identity(self.ctx.runner, device).map(|fs| {
                format!(
                    "{device} looks used ({}) - formatting destroys it",
                    fs.fstype
                )
            });
        }
    }

    fn sync_format_options(&self, state: &mut FormatState) {
        let key_file = state.options.key_file.clone();
        let mut options = FormatOptions::defaults(state.options.device.clone(), state.version);
        options.key_file = key_file;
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

    fn handle_form_key(&mut self, form: &mut Form, key: KeyEvent) -> Result<Option<Screen>> {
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

    fn open_picker(&self, form: &mut Form) {
        let Some(field) = form.fields.get(form.focus) else {
            return;
        };
        if field.browse == Browse::None {
            return;
        }
        form.picker = Some(Picker::open(&field.value, field.browse, self.ctx.fs));
    }

    fn handle_picker_key(&self, form: &mut Form, key: KeyEvent) -> Option<Screen> {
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

    fn submit_form(&mut self, form: Form) -> Result<Option<Screen>> {
        match form.purpose.clone() {
            FormPurpose::Unlock { target } => {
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
                let in_crypttab =
                    crate::crypttab::find_by_name(&self.ctx.entries()?, &target).is_some();
                let plan = if source == SOURCE_KEY_FILE {
                    if key_file.is_empty() {
                        return Ok(Some(Screen::Form(Form {
                            error: Some("key file path is required".into()),
                            ..form
                        })));
                    }
                    if in_crypttab {
                        actions::plan_open(
                            &self.ctx,
                            &target,
                            Some(std::path::Path::new(&key_file)),
                        )?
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
                Ok(Some(Screen::Confirm {
                    title: "Unlock".into(),
                    text: format!("{}\nType 'open' to confirm.", plan.shell_line()),
                    typed: String::new(),
                    action: ConfirmAction::RunPlan {
                        title: "unlock".into(),
                        plan,
                        token: "open".into(),
                        secrets: Vec::new(),
                    },
                }))
            }
            FormPurpose::AddKey { device } => {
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
            FormPurpose::RemoveKey { device, slot } => {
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
                        token: "remove".into(),
                        secrets,
                    },
                }))
            }
            FormPurpose::TestKey { device, slot } => {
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
                        token: "test".into(),
                        secrets,
                    },
                }))
            }
            FormPurpose::ChangeKey { device } => {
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
                        token: "change".into(),
                        secrets,
                    },
                }))
            }
            FormPurpose::HeaderBackup { device } => {
                let output = PathBuf::from(form.value(0));
                actions::prepare_header_dir(&output)?;
                actions::precreate_header_backup(&output)?;
                let plan = actions::header_backup_plan(&device, &output);
                let result = plan.run(self.ctx.runner);
                if result.success {
                    if let Err(err) = actions::restrict_header_backup(&output) {
                        return Ok(Some(self.message("backup permissions", err.to_string())));
                    }
                }
                self.after_command("backup header", &plan.shell_line(), &result)
            }
            FormPurpose::HeaderRestore { device } => {
                let input = PathBuf::from(form.value(0));
                if form.value(1).trim() != device {
                    return Ok(Some(Screen::Form(Form {
                        error: Some("device path read-back did not match".into()),
                        ..form
                    })));
                }
                Ok(Some(Screen::Confirm {
                    title: "Restore header".into(),
                    text: format!(
                        "Restore {} into {device}?\nType 'RESTORE' to confirm.",
                        input.display()
                    ),
                    typed: String::new(),
                    action: ConfirmAction::RestoreHeader { device, input },
                }))
            }
            FormPurpose::Wipe { device } => {
                if form.value(0).trim() != device {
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
            FormPurpose::CrypttabEntry { original } => {
                let name = form.value_by_label("name").trim().to_string();
                let device = form.value_by_label("device").trim().to_string();
                let keyfile_raw = form.value_by_label("key file").trim().to_string();
                let options_raw = form.value_by_label("options").trim().to_string();
                let create_keyfile =
                    form.value_by_label(CREATE_KEYFILE_LABEL).trim() == CREATE_KEYFILE_YES;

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
                            error: Some(
                                "provide either a passphrase or a key file, not both".into(),
                            ),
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
                        let secret =
                            std::sync::Arc::new(SecretFile::create(existing_pass.as_bytes())?);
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

                let mut doc = match CrypttabDocument::read(&self.ctx.crypttab_path) {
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
            FormPurpose::SettingsCrypttab => {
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
            FormPurpose::FormatKeyfile { state } => {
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
        }
    }

    fn after_command(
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

    fn run_confirmed(&mut self, action: ConfirmAction, typed: &str) -> Result<Screen> {
        match action {
            ConfirmAction::ForceClose { mapping, force } => {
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
                } else if typed == "close" {
                    (false, false)
                } else {
                    return Ok(Screen::Message {
                        title: "not closed".into(),
                        text: "confirmation text did not match".into(),
                        next: Some(Box::new(Screen::Main)),
                    });
                };
                match actions::plan_close(&self.ctx, &mapping, force_close, lazy) {
                    Ok((steps, _)) => Ok(self.run_steps_screen("close", &steps)),
                    Err(err) => Ok(self.message("lock failed", err.to_string())),
                }
            }
            ConfirmAction::Wipe { device } => {
                if typed.trim() != "WIPE" {
                    return Ok(self.message("not wiped", "confirmation text did not match"));
                }
                let plan = actions::wipe_plan(&device);
                let output = plan.run(self.ctx.runner);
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
            ConfirmAction::RestoreHeader { device, input } => {
                if typed.trim() != "RESTORE" {
                    return Ok(self.message("not restored", "confirmation text did not match"));
                }
                let plan = actions::header_restore_plan(&device, &input);
                let output = plan.run(self.ctx.runner);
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
            ConfirmAction::RunPlan {
                title,
                plan,
                token,
                secrets,
            } => {
                let _secrets = secrets;
                if typed.trim() != token {
                    return Ok(self.message(
                        format!("{title} cancelled"),
                        "confirmation text did not match",
                    ));
                }
                let output = plan.run(self.ctx.runner);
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
            ConfirmAction::CreateCrypttabKeyfile {
                name,
                device,
                keyslot_device,
                keyfile,
                options,
                original,
                existing_key,
                secrets,
            } => {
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
                    let output = step.plan.run(self.ctx.runner);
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

                let mut doc = match CrypttabDocument::read(&self.ctx.crypttab_path) {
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
            ConfirmAction::Mount { target } => {
                if typed.trim() != "mount" {
                    return Ok(self.message("not mounted", "confirmation text did not match"));
                }
                let plan = actions::mount_plan(&target);
                let output = plan.run(self.ctx.runner);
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
            ConfirmAction::Format { options } => {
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
                let output = plan.run(self.ctx.runner);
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
    }
}

fn crypttab_warnings(ctx: &Context<'_>, doc: &CrypttabDocument) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for entry in doc.entries() {
        if !seen.insert(entry.name.clone()) {
            warnings.push(format!("{}: duplicate crypttab entry name", entry.name));
        }
        if entry.device.starts_with("/dev/") && !ctx.fs.path_exists(&entry.device) {
            warnings.push(format!(
                "{}: device {} is not present on this host",
                entry.name, entry.device
            ));
        }
        if entry.has_keyfile() && !ctx.fs.path_exists(&entry.keyfile) {
            warnings.push(format!(
                "{}: key file {} is missing",
                entry.name, entry.keyfile
            ));
        }
    }
    warnings
}

fn apply_recommendation(
    state: &mut FormatState,
    recommendation: Option<benchmark::Recommendation>,
) {
    match &recommendation {
        Some(benchmark::Recommendation::Argon2id {
            memory_kib,
            threads,
            estimated_secs,
            ..
        }) => {
            state.options.pbkdf = FormatPbkdf::Argon2id {
                memory_kib: *memory_kib,
                iter_time_ms: (*estimated_secs).max(1) * 1000,
                threads: *threads,
            };
        }
        Some(benchmark::Recommendation::Pbkdf2 { iterations, .. }) => {
            state.options.pbkdf = FormatPbkdf::Pbkdf2 {
                iterations: *iterations,
            };
        }
        None => {}
    }
}

fn field_len(form: &Form) -> usize {
    form.fields
        .get(form.focus)
        .map(|field| field.value.chars().count())
        .unwrap_or(0)
}

fn edit_field(form: &mut Form, edit: impl FnOnce(&mut Vec<char>, &mut usize)) {
    let focus = form.focus;
    let mut cursor = form.cursor;
    if let Some(field) = form.fields.get_mut(focus) {
        let mut chars: Vec<char> = field.value.chars().collect();
        cursor = cursor.min(chars.len());
        edit(&mut chars, &mut cursor);
        field.value = chars.into_iter().collect();
    }
    form.cursor = cursor;
}

const SOURCE_PASSPHRASE: &str = "passphrase";
const SOURCE_KEY_FILE: &str = "key file";

const CREATE_KEYFILE_LABEL: &str = "create keyfile";
const CREATE_KEYFILE_NO: &str = "no";
const CREATE_KEYFILE_YES: &str = "yes";
const VOLUME_KEYS_DIR: &str = "/etc/volume-keys";

fn crypttab_create_keyfile_field() -> FormField {
    FormField::choice(
        CREATE_KEYFILE_LABEL,
        vec![CREATE_KEYFILE_NO.into(), CREATE_KEYFILE_YES.into()],
        0,
    )
}

fn safe_keyfile_stem(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if stem.is_empty() || stem == "." || stem == ".." {
        "volume".into()
    } else {
        stem
    }
}

fn generated_keyfile_path(name: &str) -> PathBuf {
    PathBuf::from(VOLUME_KEYS_DIR).join(format!("{}.key", safe_keyfile_stem(name)))
}

fn available_generated_keyfile_path(name: &str) -> PathBuf {
    let first = generated_keyfile_path(name);
    if !first.exists() {
        return first;
    }
    let dir = PathBuf::from(VOLUME_KEYS_DIR);
    let stem = safe_keyfile_stem(name);
    for number in 1..1000 {
        let candidate = dir.join(format!("{stem}-{number}.key"));
        if !candidate.exists() {
            return candidate;
        }
    }
    first
}

fn keyfile_disabled(value: &str) -> bool {
    let value = value.trim();
    value.is_empty() || value == "-" || value == "none" || value == "NONE"
}

fn source_choice(label: impl Into<String>, selected: &str) -> FormField {
    let choices = vec![SOURCE_PASSPHRASE.to_string(), SOURCE_KEY_FILE.to_string()];
    let idx = if selected == SOURCE_KEY_FILE { 1 } else { 0 };
    FormField::choice(label, choices, idx)
}

fn is_key_file_source(value: &str) -> bool {
    value == SOURCE_KEY_FILE
}

#[allow(clippy::too_many_arguments)]
fn push_source_fields(
    fields: &mut Vec<FormField>,
    source_label: &str,
    source: &str,
    pass_label: &str,
    file_label: &str,
    file_browse: Browse,
    include_repeat: bool,
    repeat_label: &str,
) {
    fields.push(source_choice(source_label, source));
    if is_key_file_source(source) {
        fields.push(FormField::text(file_label, "").with_browse(file_browse));
    } else {
        fields.push(FormField::secret(pass_label));
        if include_repeat {
            fields.push(FormField::secret(repeat_label));
        }
    }
}

fn preserved_value(old: &[FormField], label: &str) -> Option<String> {
    old.iter()
        .find(|field| field.label == label)
        .map(|field| field.value.clone())
}

fn preserve_fields(new_fields: &mut [FormField], old_fields: &[FormField]) {
    for field in new_fields.iter_mut() {
        if let Some(value) = preserved_value(old_fields, &field.label) {
            // For choice fields, only keep if still a valid choice.
            if let Some(choices) = &field.choices {
                if choices.iter().any(|choice| choice == &value) {
                    field.value = value;
                }
            } else {
                field.value = value;
            }
        }
    }
}

fn cycle_form_choice(form: &mut Form, forward: bool) {
    let is_crypttab = matches!(&form.purpose, FormPurpose::CrypttabEntry { .. });
    let focused_create_keyfile = form
        .fields
        .get(form.focus)
        .is_some_and(|field| field.label == CREATE_KEYFILE_LABEL);
    let was_create_keyfile = form.value_by_label(CREATE_KEYFILE_LABEL) == CREATE_KEYFILE_YES;
    if let Some(field) = form.fields.get_mut(form.focus) {
        field.cycle_choice(forward);
    }
    sync_key_form(form);
    if is_crypttab
        && focused_create_keyfile
        && was_create_keyfile
        && form.value_by_label(CREATE_KEYFILE_LABEL) != CREATE_KEYFILE_YES
    {
        if let Some(field) = form
            .fields
            .iter_mut()
            .find(|field| field.label == "key file")
        {
            field.value = "-".into();
        }
    }
    form.cursor = field_len(form);
}

/// Rebuild dynamic form fields based on source/option selections, preserving
/// values for fields that remain present.
pub fn sync_key_form(form: &mut Form) {
    let old = form.fields.clone();
    let mut fields: Vec<FormField> = Vec::new();
    let crypttab_create_keyfile = old
        .iter()
        .find(|field| field.label == CREATE_KEYFILE_LABEL)
        .is_some_and(|field| field.value == CREATE_KEYFILE_YES);
    match &form.purpose {
        FormPurpose::Unlock { .. } => {
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            push_source_fields(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                false,
                "",
            );
        }
        FormPurpose::AddKey { .. } => {
            let existing_source = old
                .iter()
                .find(|field| field.label == "existing source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_KEY_FILE);
            let new_source = old
                .iter()
                .find(|field| field.label == "new source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            push_source_fields(
                &mut fields,
                "existing source",
                existing_source,
                "existing passphrase",
                "existing key file path",
                Browse::OpenFile,
                false,
                "",
            );
            push_source_fields(
                &mut fields,
                "new source",
                new_source,
                "new passphrase",
                "new key file path",
                Browse::SaveFile,
                true,
                "repeat new passphrase",
            );
            let slot = preserved_value(&old, "slot (empty = next)").unwrap_or_default();
            fields.push(FormField::text("slot (empty = next)", slot));
        }
        FormPurpose::RemoveKey { .. } => {
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            push_source_fields(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                false,
                "",
            );
        }
        FormPurpose::ChangeKey { .. } => {
            let current_source = old
                .iter()
                .find(|field| field.label == "current source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            let new_source = old
                .iter()
                .find(|field| field.label == "new source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            push_source_fields(
                &mut fields,
                "current source",
                current_source,
                "current passphrase",
                "current key file path",
                Browse::OpenFile,
                false,
                "",
            );
            push_source_fields(
                &mut fields,
                "new source",
                new_source,
                "new passphrase",
                "new key file path",
                Browse::SaveFile,
                true,
                "repeat new passphrase",
            );
            let slot = preserved_value(&old, "slot (empty = auto)").unwrap_or_default();
            fields.push(FormField::text("slot (empty = auto)", slot));
        }
        FormPurpose::TestKey { .. } => {
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            push_source_fields(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                false,
                "",
            );
        }
        FormPurpose::CrypttabEntry { .. } => {
            fields.push(FormField::text(
                "name",
                preserved_value(&old, "name").unwrap_or_default(),
            ));
            fields.push(FormField::text(
                "device",
                preserved_value(&old, "device").unwrap_or_default(),
            ));
            fields.push(crypttab_create_keyfile_field());
            fields.push(
                FormField::text(
                    "key file",
                    preserved_value(&old, "key file").unwrap_or_else(|| "-".into()),
                )
                .with_browse(Browse::OpenFile),
            );
            fields.push(FormField::text(
                "options",
                preserved_value(&old, "options").unwrap_or_default(),
            ));
            if crypttab_create_keyfile {
                let existing_source = preserved_value(&old, "existing source")
                    .unwrap_or_else(|| SOURCE_PASSPHRASE.to_string());
                push_source_fields(
                    &mut fields,
                    "existing source",
                    &existing_source,
                    "existing passphrase",
                    "existing key file path",
                    Browse::OpenFile,
                    false,
                    "",
                );
            }
        }
        _ => return,
    }
    preserve_fields(&mut fields, &old);
    // Keep focus on a field with the same label if possible; otherwise clamp.
    let focused_label = old.get(form.focus).map(|field| field.label.clone());
    form.fields = fields;
    if matches!(&form.purpose, FormPurpose::CrypttabEntry { .. }) && crypttab_create_keyfile {
        let name = form
            .fields
            .iter()
            .find(|field| field.label == "name")
            .map(|field| field.value.clone())
            .unwrap_or_default();
        if let Some(field) = form
            .fields
            .iter_mut()
            .find(|field| field.label == "key file")
        {
            field.value = available_generated_keyfile_path(&name)
                .to_string_lossy()
                .into_owned();
        }
    }
    if let Some(label) = focused_label {
        if let Some(index) = form.fields.iter().position(|field| field.label == label) {
            form.focus = index;
        } else {
            form.focus = form.focus.min(form.fields.len().saturating_sub(1));
        }
    } else {
        form.focus = 0;
    }
    form.cursor = form
        .fields
        .get(form.focus)
        .map(|field| field.value.chars().count())
        .unwrap_or(0);
}

/// Client-side validation shared by passphrase change/add-key forms.
pub fn validate_new_passphrase(new: &str, repeat: &str) -> Result<(), &'static str> {
    if new.is_empty() {
        return Err("new passphrase must not be empty");
    }
    if new != repeat {
        return Err("new passphrase and repeat do not match");
    }
    Ok(())
}

/// Create a secret file from TUI input (re-exported for tests).
pub fn secret_from_input(input: &str) -> Result<SecretFile> {
    if input.is_empty() {
        bail!("secret must not be empty");
    }
    SecretFile::create(input.as_bytes())
}

#[cfg(test)]
mod tests;
