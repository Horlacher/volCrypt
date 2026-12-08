//! TUI application: screen state, key handling and action workflows.

use std::path::PathBuf;

use anyhow::{bail, Result};
use crossterm::event::{self, KeyEvent};
use crossterm::{cursor, execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::actions::{FormatOptions, FormatPbkdf, SecretFile};
use crate::benchmark;
use crate::cli::{format_partitions, mapping_mounts};
use crate::crypttab::CrypttabDocument;
use crate::gather::{self, Context};
use crate::model::{Device, HeaderProbe, InspectReport, LuksHeader, OpenState};
use crate::picker::Browse;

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
    EditLabel,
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
            ActionItem::EditLabel => "Edit label/subsystem",
            ActionItem::RestoreHeader => "Restore header (destructive)",
            ActionItem::Wipe => "Wipe keys (destructive)",
            ActionItem::EditCrypttab => "Crypttab entry",
        }
    }

    /// Whether acting on this item can destroy data or lock the user out.
    ///
    /// `Format` is a global action (`f`) rather than an actions-menu entry, so
    /// its destructive marking lives on [`ConfirmAction`].
    pub fn is_destructive(self) -> bool {
        matches!(self, ActionItem::RestoreHeader | ActionItem::Wipe)
    }
}

type ProgressHook = Box<dyn FnMut(&str)>;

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
    progress: Option<ProgressHook>,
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
        self.blocking(
            "Refreshing devices...",
            |app| match gather::gather_devices(&app.ctx) {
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
            },
        );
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
                let size = crate::render::table::format_size(
                    device
                        .backing
                        .as_ref()
                        .and_then(|backing| backing.size.as_deref())
                        .unwrap_or("-"),
                );
                let haystack = format!(
                    "{} {} {} {} {} {} {} {} {} {} {}",
                    device.name,
                    device.display_name(),
                    device.luks_label().unwrap_or(""),
                    device.luks_subsystem().unwrap_or(""),
                    device.device_path.as_deref().unwrap_or("-"),
                    device.open.label(),
                    device.header.label(),
                    device.uid.as_deref().unwrap_or(""),
                    in_crypttab,
                    device.warning_indicator().label(),
                    size,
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
                SortColumn::Mapping => left.display_name().cmp(right.display_name()),
                SortColumn::Crypttab => left.in_crypttab().cmp(&right.in_crypttab()),
                SortColumn::Warn => left
                    .warning_indicator()
                    .rank()
                    .cmp(&right.warning_indicator().rank()),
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
        let luks = device.luks_capable();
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
        if luks {
            if header_valid {
                // Key changes live in the keys screen; `p` stays as a shortcut.
                items.extend([ActionItem::Keys, ActionItem::BackupHeader]);
            }
            if device.editable_labels() {
                items.push(ActionItem::EditLabel);
            }
            // Restore and wipe stay available for a damaged header: they are
            // the recovery path when the header cannot be read.
            items.push(ActionItem::RestoreHeader);
        }
        items.push(ActionItem::EditCrypttab);
        if luks {
            items.push(ActionItem::Wipe);
        }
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
}

mod screens;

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

/// Sanitize a LUKS2 label into a crypttab/mapping name.
///
/// Keeps ASCII alphanumerics, `.`, `_` and `-`; everything else becomes `-`,
/// repeats collapse and edges are trimmed. Returns `None` for an empty result.
pub fn crypttab_name_from_label(label: &str) -> Option<String> {
    let mut name = String::new();
    let mut last_dash = false;
    for ch in label.chars() {
        let mapped = if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' {
            ch
        } else {
            '-'
        };
        if mapped == '-' {
            if last_dash {
                continue;
            }
            last_dash = true;
        } else {
            last_dash = false;
        }
        name.push(mapped);
    }
    let mut capped: String = name.trim_matches('-').chars().take(64).collect();
    while capped.ends_with('-') {
        capped.pop();
    }
    (!capped.is_empty()).then_some(capped)
}

/// Append `-2`, `-3`, ... until `used` accepts the name.
pub fn unique_crypttab_name(base: &str, used: impl Fn(&str) -> bool) -> String {
    if !used(base) {
        return base.to_string();
    }
    for suffix in 2..1000 {
        let candidate = format!("{base}-{suffix}");
        if !used(&candidate) {
            return candidate;
        }
    }
    base.to_string()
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
