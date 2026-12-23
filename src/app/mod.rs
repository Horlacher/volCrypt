//! TUI application: screen state, key handling and action workflows.

use anyhow::Result;

#[cfg(test)]
use std::path::PathBuf;

#[cfg(test)]
use crate::picker::Browse;
use crossterm::event::{self, KeyCode, KeyEvent, KeyModifiers};
use crossterm::{cursor, execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::actions::FormatOptions;
use crate::backend::FsProbe;
use crate::cli::mapping_mounts;
use crate::crypttab::CrypttabDocument;
use crate::gather::{self, Context};
use crate::model::{Device, HeaderBackupCheck, HeaderProbe, InspectReport, LuksHeader, OpenState};

#[derive(Debug, Clone, Default)]
pub struct AppOptions {
    pub no_color: bool,
    pub explicit_crypttab: bool,
}

/// Run the interactive TUI until the user quits.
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
    app.terminal = Some(guard.terminal.clone());
    settings::load_persisted_settings(&mut app, options.explicit_crypttab);
    if options.no_color {
        app.settings.color = false;
    }
    let settings_baseline = settings::persisted_settings_json(&app);
    let progress_terminal = guard.terminal.clone();
    let progress_color = app.settings.color;
    app.progress = Some(Box::new(move |label: &str, tick: usize| {
        if label.is_empty() {
            return;
        }
        let _ = progress_terminal
            .borrow_mut()
            .draw(|frame| crate::render::render_busy_frame(frame, progress_color, label, tick));
    }));
    app.refresh();
    maybe_show_unprivileged_empty_warning(&mut app, current_user_is_root());
    let run_result = std::thread::scope(|scope| -> Result<()> {
        let (request_tx, request_rx) = std::sync::mpsc::channel::<InspectJob<'_>>();
        let (result_tx, result_rx) = std::sync::mpsc::channel::<InspectResult>();
        scope.spawn(move || {
            for job in request_rx {
                let result = gather::inspect_target(&job.ctx, &job.request.device_key);
                let message = (job.request.device_key, job.request.generation, result);
                if result_tx.send(message).is_err() {
                    break;
                }
            }
        });
        app.inspect_probe = Some(InspectProbe {
            pending: None,
            request_tx,
            result_rx,
        });

        let (format_tx, format_rx) = std::sync::mpsc::channel::<FormatProbeJob<'_>>();
        let (format_result_tx, format_result_rx) = std::sync::mpsc::channel::<FormatProbeResult>();
        scope.spawn(move || {
            for job in format_rx {
                let (identity, warnings) = format::probe_format_target_work(
                    &job.ctx,
                    &job.request.target,
                    &job.request.child_paths,
                );
                let message = FormatProbeResult {
                    target: job.request.target,
                    generation: job.request.generation,
                    identity,
                    warnings,
                };
                if format_result_tx.send(message).is_err() {
                    break;
                }
            }
        });
        app.format_probe = Some(FormatProbe {
            in_flight: None,
            queued: None,
            request_tx: format_tx,
            result_rx: format_result_rx,
        });

        let loop_result = (|| -> Result<()> {
            guard
                .terminal
                .borrow_mut()
                .draw(|frame| crate::render::render(frame, &app))?;
            loop {
                let timeout = if app.probe_pending() {
                    std::time::Duration::from_millis(100)
                } else {
                    // No probe in flight: block until the next event
                    // (`poll` returns as soon as a key arrives).
                    std::time::Duration::from_secs(3600)
                };
                let mut dirty = false;
                let mut quit = false;
                if event::poll(timeout)? {
                    match event::read()? {
                        event::Event::Key(key) => {
                            dirty = true;
                            if app.handle_key(key)? == Flow::Quit {
                                quit = true;
                            }
                        }
                        event::Event::Resize(..) => dirty = true,
                        _ => {}
                    }
                }
                let mut applied = false;
                loop {
                    let message = app
                        .inspect_probe
                        .as_ref()
                        .and_then(|probe| probe.result_rx.try_recv().ok());
                    match message {
                        Some((device_key, generation, result)) => {
                            if app.apply_inspect_result(&device_key, generation, result) {
                                applied = true;
                            }
                        }
                        None => break,
                    }
                }
                loop {
                    let message = app
                        .format_probe
                        .as_ref()
                        .and_then(|probe| probe.result_rx.try_recv().ok());
                    match message {
                        Some(result) => {
                            if app.apply_format_probe_result(result) {
                                applied = true;
                            }
                        }
                        None => break,
                    }
                }
                if quit {
                    break;
                }
                if dirty || applied {
                    guard
                        .terminal
                        .borrow_mut()
                        .draw(|frame| crate::render::render(frame, &app))?;
                }
            }
            Ok(())
        })();
        // Dropping the probes closes the request channels; scoped workers
        // finish their current probe, fail to send, and the scope joins them.
        app.inspect_probe = None;
        app.format_probe = None;
        loop_result
    });
    settings::save_persisted_settings(&app, &settings_baseline);
    run_result
}

/// Whether the current effective user is root.
fn current_user_is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() == 0 }
}

/// Whether `device` is backed by a regular file at a different canonical
/// path than `wanted`. UUID-based dedup applies only when this is false, so
/// a cloned container file (same header UUID, different file) is a separate
/// volume while a by-UUID alias that does not resolve to a regular file
/// still dedups against the session row.
pub(in crate::app) fn is_distinct_regular_file(
    fs: &dyn FsProbe,
    device: &Device,
    wanted: &str,
) -> bool {
    let canon = |candidate: &str| {
        fs.resolve_link(candidate)
            .unwrap_or_else(|| candidate.to_string())
    };
    [
        device.container.as_deref(),
        device.device_path.as_deref(),
        Some(device.key.as_str()),
    ]
    .into_iter()
    .flatten()
    .any(|candidate| {
        canon(candidate) != wanted
            && (fs.is_regular_file(candidate)
                || std::fs::metadata(candidate)
                    .map(|meta| meta.is_file())
                    .unwrap_or(false))
    })
}

/// UUID used to recognise the same volume across a header probe.
fn header_uuid(header: &HeaderProbe) -> Option<&str> {
    match header {
        HeaderProbe::Valid(header) if !header.uuid.is_empty() => Some(header.uuid.as_str()),
        HeaderProbe::Bitlk(header) => header.guid.as_deref().filter(|guid| !guid.is_empty()),
        _ => None,
    }
}

/// Whether `device` represents the volume identified by `wanted_path` and/or
/// `wanted_uuid`. A UUID match does not apply to a different regular file, so
/// a cloned container keeps its own row.
fn matches_file_identity(
    fs: &dyn FsProbe,
    device: &Device,
    wanted_path: Option<&str>,
    wanted_uuid: Option<&str>,
) -> bool {
    let canon = |candidate: &str| {
        fs.resolve_link(candidate)
            .unwrap_or_else(|| candidate.to_string())
    };
    let path_match = wanted_path.is_some_and(|wanted| {
        [
            device.container.as_deref(),
            device.device_path.as_deref(),
            Some(device.key.as_str()),
        ]
        .into_iter()
        .flatten()
        .any(|candidate| canon(candidate) == wanted)
    });
    let uuid_match = wanted_uuid.is_some()
        && device.uid.as_deref().filter(|uuid| !uuid.is_empty()) == wanted_uuid
        && wanted_path.map_or(true, |wanted| !is_distinct_regular_file(fs, device, wanted));
    path_match || uuid_match
}

/// Index of the row that represents `path`: the same canonical file path, or
/// the same UUID unless that row is a different regular file (a cloned
/// container keeps its own row). A crypttab row wins over any other match.
pub(in crate::app) fn listed_file_index(
    fs: &dyn FsProbe,
    devices: &[Device],
    path: &str,
    header: &HeaderProbe,
) -> Option<usize> {
    let wanted = fs.resolve_link(path).unwrap_or_else(|| path.to_string());
    let picked_uuid = header_uuid(header);
    let matching: Vec<usize> = devices
        .iter()
        .enumerate()
        .filter(|(_, device)| matches_file_identity(fs, device, Some(&wanted), picked_uuid))
        .map(|(index, _)| index)
        .collect();
    matching
        .iter()
        .copied()
        .find(|&index| devices[index].in_crypttab())
        .or_else(|| matching.first().copied())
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

/// How long a status line stays before a key press may clear it.
///
/// Keys typed ahead while a blocking operation runs are processed right after
/// the status appears; the grace window keeps them from erasing it unseen.
pub const STATUS_MIN_DISPLAY: std::time::Duration = std::time::Duration::from_secs(2);

/// Tone of a non-blocking status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Success,
    Info,
}

/// One-line result shown after an action without interrupting the flow.
#[derive(Debug, Clone)]
pub struct Status {
    pub kind: StatusKind,
    pub title: String,
    /// Full command output, reopened on demand with `M`.
    pub details: Option<String>,
    /// When the status was set; gates clear-on-keypress.
    pub shown_at: std::time::Instant,
}

/// Screens drawn as popups over the previous screen.
pub fn is_modal(screen: &Screen) -> bool {
    matches!(
        screen,
        Screen::Form(_)
            | Screen::Confirm { .. }
            | Screen::Message { .. }
            | Screen::Help { .. }
            | Screen::Settings { .. }
            | Screen::Browse { .. }
            | Screen::Keys { .. }
            | Screen::Format(_)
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
    Label,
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
            SortColumn::Device => SortColumn::Label,
            SortColumn::Label => SortColumn::Uid,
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
            SortColumn::Label => "label",
            SortColumn::Uid => "uuid",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub target_unlock_secs: f64,
    pub color: bool,
    pub keyfile_dir: std::path::PathBuf,
    pub backup_dir: std::path::PathBuf,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            target_unlock_secs: 2.0,
            color: true,
            keyfile_dir: std::path::PathBuf::from(VOLUME_KEYS_DIR),
            backup_dir: std::path::PathBuf::from(crate::paths::DEFAULT_BACKUP_DIR),
        }
    }
}

pub const SETTINGS_ROWS: usize = 6;

/// Hint line for the settings screen: only the promoted keys.
pub const SETTINGS_HINT: &str = " ↑↓ select · ←/→ change · ⏎ edit";

/// Browse segment appended to [`SETTINGS_HINT`] on the path rows only.
pub const SETTINGS_BROWSE_HINT: &str = " · F2 browse";

/// The path-picker entry in the settings help: keys and description.
pub const SETTINGS_PICKER_HELP: (&str, &str) = ("F2 / Ctrl+O", "browse");

/// Built-in default directory for generated and browsed keyfiles.
pub use crate::paths::VOLUME_KEYS_DIR;

fn next_workers(count: usize) -> usize {
    match count {
        1 => 2,
        2 => 4,
        4 => 8,
        _ => 1,
    }
}

pub mod form;
pub mod key_source;
pub use form::*;
#[cfg(test)]
pub use form::{sync_key_form, sync_key_form_with_caps};

pub use settings::{
    backup_dir, keyfile_dir, normalize_absolute_path, normalize_private_dir,
    persisted_path_is_trusted, shared_backup_dir, shared_keyfile_dir, shared_target_unlock_secs,
    shared_worker_count,
};

mod confirm;
pub use confirm::ConfirmAction;

pub mod format;
pub use format::FormatState;

/// Top-level TUI destinations, shown as tabs in the shared header.
///
/// `Screen::Main` and `Screen::Crypttab` are the tab screens; every other
/// screen is a descendant (detail view or modal) opened from the active tab.
/// Switching tabs parks the outgoing tab's state instead of pushing it onto
/// the back stack, so an in-progress crypttab edit survives a round trip.
/// Format is a modal flow launched from Volumes, not a tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Volumes,
    Crypttab,
}

impl Tab {
    /// Tab label shown in the shared header.
    pub fn label(self) -> &'static str {
        match self {
            Tab::Volumes => "Volumes",
            Tab::Crypttab => "Crypttab",
        }
    }

    /// Number-key that jumps directly to this tab.
    pub fn number(self) -> u8 {
        match self {
            Tab::Volumes => 1,
            Tab::Crypttab => 2,
        }
    }

    /// Next tab in header order (wraps around).
    pub fn next(self) -> Self {
        match self {
            Tab::Volumes => Tab::Crypttab,
            Tab::Crypttab => Tab::Volumes,
        }
    }

    /// Previous tab in header order (wraps around).
    pub fn prev(self) -> Self {
        match self {
            Tab::Volumes => Tab::Crypttab,
            Tab::Crypttab => Tab::Volumes,
        }
    }

    /// The tab a screen belongs to, if it is a top-level tab screen.
    pub fn from_screen(screen: &Screen) -> Option<Self> {
        match screen {
            Screen::Main => Some(Tab::Volumes),
            Screen::Crypttab { .. } => Some(Tab::Crypttab),
            _ => None,
        }
    }
}

/// The screen whose commands a help page lists.
///
/// Help is per-view: it is opened from the screen it describes and lists
/// only the keys that work there, so the view is fixed when help opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpView {
    Volumes,
    Crypttab,
    Format,
    Inspect,
    Keys,
    Settings,
}

impl HelpView {
    /// The view a help page opened from `screen` describes, if that screen
    /// has one. Text-entry screens (forms, token confirmations, result
    /// messages, help itself) return `None` so help never interrupts typing.
    pub fn from_screen(screen: &Screen) -> Option<Self> {
        match screen {
            Screen::Main => Some(HelpView::Volumes),
            Screen::Crypttab { .. } => Some(HelpView::Crypttab),
            Screen::Format(_) => Some(HelpView::Format),
            Screen::Inspect { .. } => Some(HelpView::Inspect),
            Screen::Keys { .. } => Some(HelpView::Keys),
            Screen::Settings { .. } => Some(HelpView::Settings),
            Screen::Back
            | Screen::Browse { .. }
            | Screen::Replace(_)
            | Screen::Form(_)
            | Screen::Confirm { .. }
            | Screen::Help { .. }
            | Screen::Message { .. } => None,
        }
    }

    /// View name shown in the help title (`Commands — <view>`).
    pub fn title(self) -> &'static str {
        match self {
            HelpView::Volumes => "Volumes",
            HelpView::Crypttab => "Crypttab",
            HelpView::Format => "Format",
            HelpView::Inspect => "Inspect",
            HelpView::Keys => "Keys",
            HelpView::Settings => "Settings",
        }
    }
}

/// Parked crypttab editor state, restored when the Crypttab tab is shown
/// again instead of re-reading the file and losing unsaved edits.
#[derive(Debug, Clone)]
pub struct CrypttabTabState {
    pub doc: CrypttabDocument,
    pub selected: usize,
    pub dirty: bool,
}

#[derive(Debug, Clone)]
pub enum Screen {
    Main,
    /// Navigation sentinel: return to the previous screen. Never rendered.
    Back,
    /// Navigation sentinel: replace the current screen without touching the
    /// back stack. Never rendered.
    Replace(Box<Screen>),
    Inspect {
        report: Box<InspectReport>,
        /// Target string passed to `gather::inspect_target` (the table row's
        /// `Device.key`); stable identity for cache/probe and re-probe.
        device_key: String,
        selected: crate::inspect_view::RowKey,
        collapsed: std::collections::BTreeSet<crate::inspect_view::SectionId>,
        loading: bool,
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
        backup_check: Option<Box<HeaderBackupCheck>>,
        /// Cached legacy-backup hint, refreshed with the backup state so
        /// rendering never probes the filesystem.
        legacy_hint: Option<String>,
    },
    Crypttab {
        doc: CrypttabDocument,
        selected: usize,
        dirty: bool,
    },
    Format(FormatState),
    Settings {
        selected: usize,
        picker: Option<crate::picker::Picker>,
    },
    /// Picker as a standalone screen: read-only mount browsing, or a
    /// directory picker for mounting `mount_source` when set.
    Browse {
        picker: crate::picker::Picker,
        title: String,
        mount_source: Option<String>,
    },
    Help {
        scroll: u16,
        view: HelpView,
    },
    Message {
        title: String,
        text: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionItem {
    Unlock,
    UnlockDialog,
    Lock,
    Keys,
    ChangePassphrase,
    BackupHeader,
    ConvertToLuks2,
    EditLabel,
    RestoreHeader,
    RepairHeader,
    Wipe,
    EditCrypttab,
    ResumeReencrypt,
}

impl ActionItem {
    pub fn label(self) -> &'static str {
        match self {
            ActionItem::Unlock => "Unlock",
            ActionItem::UnlockDialog => "Unlock with options",
            ActionItem::Lock => "Lock",
            ActionItem::Keys => "Manage keys",
            ActionItem::ChangePassphrase => "Change passphrase",
            ActionItem::BackupHeader => "Backup header",
            ActionItem::ConvertToLuks2 => "Upgrade header to LUKS2 (destructive)",
            ActionItem::EditLabel => "Edit label",
            ActionItem::RestoreHeader => "Restore header (destructive)",
            ActionItem::RepairHeader => "Repair header metadata (destructive)",
            ActionItem::Wipe => "Wipe keys (destructive)",
            ActionItem::EditCrypttab => "Crypttab entry",
            ActionItem::ResumeReencrypt => "Resume reencryption",
        }
    }

    /// Whether acting on this item can destroy data or lock the user out.
    ///
    /// Formatting is launched with `f` from Volumes rather than being an
    /// actions-menu entry, so its destructive marking lives on
    /// [`ConfirmAction`].
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            ActionItem::RestoreHeader
                | ActionItem::RepairHeader
                | ActionItem::Wipe
                | ActionItem::ConvertToLuks2
                | ActionItem::ResumeReencrypt
        )
    }
}

/// Cached inspect report for one device key (the `inspect_target` target).
#[derive(Debug, Clone)]
pub struct InspectCacheEntry {
    pub report: InspectReport,
    pub generation: u64,
}

/// Background inspect probe request (device identity + generation guard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectRequest {
    pub device_key: String,
    pub generation: u64,
}

pub type InspectResult = (String, u64, Result<InspectReport>);

/// Private worker envelope: one probe request plus the app context snapshot
/// taken when it was queued, so a background probe sees the same settings as a
/// synchronous one.
#[derive(Clone)]
pub(crate) struct InspectJob<'a> {
    pub(crate) request: InspectRequest,
    pub(crate) ctx: Context<'a>,
}

pub struct InspectProbe<'a> {
    pub(crate) pending: Option<InspectRequest>,
    pub(crate) request_tx: std::sync::mpsc::Sender<InspectJob<'a>>,
    pub(crate) result_rx: std::sync::mpsc::Receiver<InspectResult>,
}

/// Background format-target probe request (target identity + generation guard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatProbeRequest {
    pub target: format::FormatTarget,
    /// Disk child partitions captured when the probe was queued; the disk
    /// guard aggregates over them.
    pub child_paths: Vec<String>,
    pub generation: u64,
}

#[derive(Debug)]
pub struct FormatProbeResult {
    pub target: format::FormatTarget,
    pub generation: u64,
    pub identity: Option<String>,
    pub warnings: Vec<String>,
}

pub(crate) struct FormatProbeJob<'a> {
    pub(crate) request: FormatProbeRequest,
    pub(crate) ctx: Context<'a>,
}

pub struct FormatProbe<'a> {
    /// Request the worker is currently processing.
    pub(crate) in_flight: Option<FormatProbeRequest>,
    /// Latest request that arrived while `in_flight` was busy.
    pub(crate) queued: Option<FormatProbeRequest>,
    pub(crate) request_tx: std::sync::mpsc::Sender<FormatProbeJob<'a>>,
    pub(crate) result_rx: std::sync::mpsc::Receiver<FormatProbeResult>,
}

type ProgressHook = Box<dyn FnMut(&str, usize)>;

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
    /// Crypttab editor state parked while another tab is active.
    pub crypttab_tab: Option<CrypttabTabState>,
    pub settings: Settings,
    /// Transient result line; cleared by a key press after the grace window.
    pub status: Option<Status>,
    pub inspect_cache: std::collections::HashMap<String, InspectCacheEntry>,
    pub inspect_cache_order: std::collections::VecDeque<String>,
    pub inspect_probe: Option<InspectProbe<'a>>,
    pub format_probe: Option<FormatProbe<'a>>,
    pub next_generation: u64,
    /// Results at or below this generation were queued before a cache
    /// invalidation and must not repopulate it.
    pub inspect_generation_floor: u64,
    progress: Option<ProgressHook>,
    /// Terminal handle for interactive command handoff; `None` in tests.
    pub(crate) terminal:
        Option<std::rc::Rc<std::cell::RefCell<Terminal<CrosstermBackend<std::io::Stdout>>>>>,
    cryptenroll_version_cache: std::cell::Cell<Option<Option<u32>>>,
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
        output.stdout.trim().to_string()
    } else {
        let err = output.stderr.trim();
        if err.is_empty() {
            output.stdout.trim().to_string()
        } else {
            err.to_string()
        }
    };
    if body.is_empty() {
        if !output.success {
            format!(
                "$ {command}\n\nThe command ran in the handed-over terminal; check the output shown there."
            )
        } else {
            format!("$ {command}")
        }
    } else {
        format!("$ {command}\n\n{body}")
    }
}
/// Volume actions that apply to `device` (pure filtering, no `App` state).
pub fn action_items_for(device: &Device) -> Vec<ActionItem> {
    let header_valid = matches!(device.header, HeaderProbe::Valid(_));
    let luks = device.luks_capable();
    // A configured but missing/malformed header must block header writes.
    // Restore stays reachable as the recovery path.
    let header_blocked = device
        .warnings
        .iter()
        .any(|warning| warning.code == "missing-header-file");
    let header_usable = header_valid && !header_blocked;
    let mut items = Vec::new();
    if device.reencrypting() {
        // D4: reencryption in progress - block mutating actions. Inspect remains
        // openable from the list (not an action item).
        items.push(ActionItem::ResumeReencrypt);
        return items;
    }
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
        if header_usable && device.editable_labels() {
            items.push(ActionItem::EditLabel);
        }
        if header_usable {
            items.push(ActionItem::Keys);
        }
    }
    items.push(ActionItem::EditCrypttab);
    if luks {
        if header_usable {
            items.push(ActionItem::BackupHeader);
            items.push(ActionItem::ChangePassphrase);
            if matches!(&device.header, HeaderProbe::Valid(header) if header.version == 1) {
                items.push(ActionItem::ConvertToLuks2);
            }
            items.push(ActionItem::Wipe);
        }
        items.push(ActionItem::RestoreHeader);
        if !header_blocked {
            items.push(ActionItem::RepairHeader);
        }
    }
    items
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
            crypttab_tab: None,
            settings: Settings {
                color: std::env::var_os("NO_COLOR").is_none(),
                backup_dir: ctx.backup_dir.clone(),
                ..Settings::default()
            },
            status: None,
            inspect_cache: std::collections::HashMap::new(),
            inspect_cache_order: std::collections::VecDeque::new(),
            inspect_probe: None,
            format_probe: None,
            next_generation: 0,
            inspect_generation_floor: 0,
            progress: None,
            terminal: None,
            cryptenroll_version_cache: std::cell::Cell::new(None),
        }
    }

    pub(crate) fn run_animated<T: Send>(
        &mut self,
        label: &str,
        work: impl FnOnce() -> T + Send,
    ) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        let frame_interval = std::time::Duration::from_millis(90);

        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let output = work();
                let _ = sender.send(output);
            });
            let mut tick = 0;

            if let Some(hook) = self.progress.as_mut() {
                hook(label, tick);
            }

            let output = loop {
                match receiver.recv_timeout(frame_interval) {
                    Ok(output) => break output,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        tick = tick.saturating_add(1);
                        if let Some(hook) = self.progress.as_mut() {
                            hook(label, tick);
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        if let Some(hook) = self.progress.as_mut() {
                            hook("", 0);
                        }
                        match worker.join() {
                            Ok(()) => panic!("worker exited without producing output"),
                            Err(payload) => std::panic::resume_unwind(payload),
                        }
                    }
                }
            };

            match worker.join() {
                Ok(()) => {}
                Err(payload) => std::panic::resume_unwind(payload),
            }
            if let Some(hook) = self.progress.as_mut() {
                hook("", 0);
            }
            output
        })
    }

    fn run_plan(
        &mut self,
        label: &str,
        plan: &crate::actions::CommandPlan,
    ) -> crate::backend::CommandOutput {
        if plan.interactive {
            return self.run_interactive_plan(plan);
        }
        let runner = self.ctx.runner;
        self.run_animated(label, move || plan.run(runner))
    }

    fn run_interactive_plan(
        &mut self,
        plan: &crate::actions::CommandPlan,
    ) -> crate::backend::CommandOutput {
        let Some(term) = self.terminal.clone() else {
            // Tests and non-TUI callers: no terminal to hand over.
            return plan.run(self.ctx.runner);
        };
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            terminal::LeaveAlternateScreen,
            cursor::Show
        );
        let output = plan.run(self.ctx.runner);
        let _ = terminal::enable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            terminal::EnterAlternateScreen,
            cursor::Hide
        );
        if let Ok(mut t) = term.try_borrow_mut() {
            let _ = t.clear();
        }
        output
    }

    fn fresh_generation(&mut self) -> u64 {
        self.next_generation = self.next_generation.wrapping_add(1);
        if self.next_generation == 0 {
            self.next_generation = 1;
            self.inspect_generation_floor = 0;
        }
        self.next_generation
    }

    fn cache_touch(&mut self, key: &str) {
        self.inspect_cache_order.retain(|k| k != key);
        self.inspect_cache_order.push_back(key.to_string());
    }

    fn cache_insert(&mut self, key: String, report: InspectReport, generation: u64) {
        self.cache_touch(&key);
        self.inspect_cache
            .insert(key, InspectCacheEntry { report, generation });
        while self.inspect_cache.len() > 16 {
            let Some(oldest) = self.inspect_cache_order.pop_front() else {
                break;
            };
            self.inspect_cache.remove(&oldest);
        }
    }

    fn cache_invalidate(&mut self, device_key: &str) {
        self.inspect_cache.remove(device_key);
        self.inspect_cache_order.retain(|k| k != device_key);
        if let Some(probe) = &mut self.inspect_probe {
            probe.pending = None;
        }
    }

    pub fn invalidate_inspect_cache(&mut self, key: Option<&str>) {
        match key {
            Some(device_key) => self.cache_invalidate(device_key),
            None => {
                self.inspect_cache.clear();
                self.inspect_cache_order.clear();
                if let Some(probe) = &mut self.inspect_probe {
                    probe.pending = None;
                }
            }
        }
        // In-flight probes were queued against the old state; drop their
        // results instead of letting them refill the cache.
        self.inspect_generation_floor = self.next_generation;
    }

    /// Queue a background probe; coalesced while the same device is pending.
    fn queue_inspect_probe(&mut self, device_key: &str) -> bool {
        let generation = self.fresh_generation();
        self.queue_inspect_probe_with_generation(device_key, generation)
    }

    fn queue_inspect_probe_with_generation(&mut self, device_key: &str, generation: u64) -> bool {
        let ctx = self.ctx.clone();
        let Some(probe) = &mut self.inspect_probe else {
            return false;
        };
        if probe
            .pending
            .as_ref()
            .is_some_and(|pending| pending.device_key == device_key)
        {
            return true;
        }
        let request = InspectRequest {
            device_key: device_key.to_string(),
            generation,
        };
        probe.pending = Some(request.clone());
        let _ = probe.request_tx.send(InspectJob { request, ctx });
        true
    }

    pub(in crate::app) fn probe_pending(&self) -> bool {
        self.inspect_probe
            .as_ref()
            .is_some_and(|probe| probe.pending.is_some())
            || self
                .format_probe
                .as_ref()
                .is_some_and(|probe| probe.in_flight.is_some())
    }

    pub(in crate::app) fn queue_format_probe(&mut self, state: &FormatState) {
        let Some(row) = state.selected_row() else {
            return;
        };
        if row.is_file_picker() || row.probed {
            return;
        }
        if self.format_probe.is_none() {
            return;
        }
        let target = row.target.clone();
        let already_requested = self.format_probe.as_ref().is_some_and(|probe| {
            probe
                .in_flight
                .as_ref()
                .is_some_and(|request| request.target == target)
                || probe
                    .queued
                    .as_ref()
                    .is_some_and(|request| request.target == target)
        });
        if already_requested {
            return;
        }
        let child_paths = match &target {
            format::FormatTarget::Block {
                path,
                kind: format::BlockKind::Disk,
            } => format::disk_child_paths(path, &state.targets),
            _ => Vec::new(),
        };
        let generation = self.fresh_generation();
        let ctx = self.ctx.clone();
        let request = FormatProbeRequest {
            target,
            child_paths,
            generation,
        };
        let job = FormatProbeJob {
            request: request.clone(),
            ctx,
        };
        let Some(probe) = self.format_probe.as_mut() else {
            return;
        };
        if probe.in_flight.is_none() {
            if probe.request_tx.send(job).is_ok() {
                probe.in_flight = Some(request);
            }
        } else {
            probe.queued = Some(request);
        }
    }

    fn apply_format_probe_to_state(state: &mut FormatState, result: &FormatProbeResult) -> bool {
        let Some(row) = state
            .targets
            .iter_mut()
            .find(|row| row.target == result.target)
        else {
            return false;
        };
        if row.probed {
            return false;
        }
        row.identity = result.identity.clone();
        row.warnings = result.warnings.clone();
        row.probed = true;
        true
    }

    fn has_live_format_state(screen: &Screen, back_stack: &[Screen]) -> bool {
        let current = match screen {
            Screen::Format(_) => true,
            Screen::Form(form) => matches!(
                &form.purpose,
                crate::app::form::FormPurpose::FormatOptions { .. }
            ),
            _ => false,
        };
        current || back_stack.iter().any(|s| matches!(s, Screen::Format(_)))
    }

    fn apply_format_probe_to_live_states(
        screen: &mut Screen,
        back_stack: &mut [Screen],
        result: &FormatProbeResult,
    ) -> bool {
        let mut changed = false;
        match screen {
            Screen::Format(state) => {
                changed |= Self::apply_format_probe_to_state(state, result);
            }
            Screen::Form(form) => {
                if let crate::app::form::FormPurpose::FormatOptions { state, .. } =
                    &mut form.purpose
                {
                    changed |= Self::apply_format_probe_to_state(state, result);
                }
            }
            _ => {}
        }
        for screen in back_stack.iter_mut() {
            if let Screen::Format(state) = screen {
                changed |= Self::apply_format_probe_to_state(state, result);
            }
        }
        changed
    }

    pub(in crate::app) fn apply_format_probe_result(&mut self, result: FormatProbeResult) -> bool {
        let Some(mut probe) = self.format_probe.take() else {
            return false;
        };
        let matched = probe.in_flight.as_ref().is_some_and(|pending| {
            pending.generation == result.generation && pending.target == result.target
        });
        if !matched {
            self.format_probe = Some(probe);
            return false;
        }
        probe.in_flight = None;

        let mut changed = Self::apply_format_probe_to_live_states(
            &mut self.screen,
            &mut self.back_stack,
            &result,
        );

        let has_format_state = Self::has_live_format_state(&self.screen, &self.back_stack);
        if has_format_state {
            if let Some(next) = probe.queued.take() {
                let job = FormatProbeJob {
                    request: next.clone(),
                    ctx: self.ctx.clone(),
                };
                if probe.request_tx.send(job).is_ok() {
                    probe.in_flight = Some(next);
                    changed = true;
                }
            }
        } else {
            probe.queued = None;
        }

        self.format_probe = Some(probe);
        changed
    }

    /// Apply a background probe result; stale results are dropped without
    /// clearing a newer pending request. Unit-test seam (no threads needed).
    pub fn clear_pending_inspect_probe(&mut self) {
        if let Some(probe) = self.inspect_probe.as_mut() {
            probe.pending = None;
        }
    }

    fn inspect_target_still_known(&self, device_key: &str) -> bool {
        self.devices
            .iter()
            .any(|d| d.key == device_key || d.mapper.as_deref() == Some(device_key))
            || self.ctx.fs.is_mapper_present(device_key)
    }

    pub(super) fn replace_inspect_report(
        old: &crate::model::InspectReport,
        new: &crate::model::InspectReport,
        collapsed: &mut std::collections::BTreeSet<crate::inspect_view::SectionId>,
        selected: &mut crate::inspect_view::RowKey,
    ) {
        let old_sections = crate::inspect_view::build_sections(old, &action_items_for(&old.device));
        let new_sections = crate::inspect_view::build_sections(new, &action_items_for(&new.device));
        *collapsed = crate::inspect_view::reconcile_collapsed(
            &old_sections,
            &new_sections,
            std::mem::take(collapsed),
        );
        let selectable = crate::inspect_view::selectable_keys(&new_sections, collapsed);
        if !selectable.iter().any(|key| key == selected) {
            // Prefer the header of the section the vanished row belonged to.
            let section_header = crate::inspect_view::RowKey::Section(selected.section_id());
            *selected = if selectable.contains(&section_header) {
                section_header
            } else {
                crate::inspect_view::normalize_selection(&new_sections, collapsed, selected)
            };
        }
    }

    pub fn apply_inspect_result(
        &mut self,
        device_key: &str,
        generation: u64,
        result: Result<InspectReport>,
    ) -> bool {
        if generation <= self.inspect_generation_floor {
            return false;
        }
        let pending_match = {
            let Some(probe) = self.inspect_probe.as_mut() else {
                return false;
            };
            let matched = probe.pending.as_ref().is_some_and(|pending| {
                pending.device_key == device_key && pending.generation == generation
            });
            if matched {
                probe.pending = None;
            }
            matched
        };
        if let Some(entry) = self.inspect_cache.get(device_key) {
            if entry.generation > generation {
                return false;
            }
        }
        match result {
            Ok(report) => {
                self.cache_insert(device_key.to_string(), report.clone(), generation);
                if pending_match {
                    if let Screen::Inspect {
                        report: current,
                        device_key: current_key,
                        selected,
                        collapsed,
                        loading,
                    } = &mut self.screen
                    {
                        if current_key == device_key {
                            let old_report = std::mem::replace(current.as_mut(), report);
                            *loading = false;
                            Self::replace_inspect_report(&old_report, current, collapsed, selected);
                        }
                    }
                }
                pending_match
            }
            Err(err) => {
                if pending_match {
                    let on_inspect = matches!(
                        &self.screen,
                        Screen::Inspect { device_key: current_key, .. } if current_key == device_key
                    );
                    if on_inspect {
                        if let Screen::Inspect { loading, .. } = &mut self.screen {
                            *loading = false;
                        }
                        if !self.inspect_target_still_known(device_key) {
                            self.screen = Screen::Main;
                            self.back_stack.clear();
                            // keep the action's success status
                        } else {
                            self.set_status(
                                StatusKind::Info,
                                format!("inspect refresh failed: {err}"),
                                None,
                            );
                        }
                    }
                }
                pending_match
            }
        }
    }

    pub fn refresh(&mut self) {
        let ctx = self.ctx.clone();
        let result = self.run_animated("Refreshing devices...", move || {
            gather::gather_devices(&ctx)
        });
        match result {
            Ok(mut devices) => {
                self.merge_session_rows(&mut devices);
                crate::naming::assign_display_names(&mut devices);
                self.devices = devices;
                self.clamp_selection();
            }
            Err(err) => {
                // Session rows are not gathered, so a failed gather must not
                // erase them for the rest of the run.
                self.devices.retain(|device| device.is_session());
                self.clamp_selection();
                if matches!(self.screen, Screen::Main) {
                    self.screen = Screen::Message {
                        title: "refresh failed".into(),
                        text: err.to_string(),
                    };
                }
            }
        }
    }

    /// Reconcile session-only rows with the gathered list: crypttab wins,
    /// then the session row, then an open standalone mapping.
    fn merge_session_rows(&mut self, devices: &mut Vec<Device>) {
        let session_rows: Vec<Device> = self
            .devices
            .iter()
            .filter(|device| device.is_session())
            .cloned()
            .collect();
        let canon = |candidate: &str| {
            self.ctx
                .fs
                .resolve_link(candidate)
                .unwrap_or_else(|| candidate.to_string())
        };
        for row in session_rows {
            let wanted_path = row
                .container
                .as_deref()
                .or(row.device_path.as_deref())
                .map(canon);
            let wanted_uuid = row.uid.as_deref().filter(|uuid| !uuid.is_empty());
            let matching: Vec<usize> = devices
                .iter()
                .enumerate()
                .filter(|(_, device)| {
                    matches_file_identity(self.ctx.fs, device, wanted_path.as_deref(), wanted_uuid)
                })
                .map(|(index, _)| index)
                .collect();
            // Crypttab always wins, even when an open standalone mapping for
            // the same volume is also gathered.
            if matching.iter().any(|&index| devices[index].in_crypttab()) {
                continue;
            }
            match matching.first().copied() {
                Some(index) if devices[index].is_session() => {}
                Some(index) => {
                    if let Some(path_str) = row.container.clone().or(row.device_path.clone()) {
                        let header = self.session_row_header(&row, &path_str);
                        devices[index] =
                            self.session_device_for_file(std::path::Path::new(&path_str), header);
                        // One row per volume: drop the other gathered
                        // representations that matched the same identity.
                        for &duplicate in matching.iter().skip(1).rev() {
                            if !devices[duplicate].is_session() {
                                devices.remove(duplicate);
                            }
                        }
                    }
                }
                None => {
                    if let Some(path_str) = row.container.clone().or(row.device_path.clone()) {
                        let header = self.session_row_header(&row, &path_str);
                        devices.push(
                            self.session_device_for_file(std::path::Path::new(&path_str), header),
                        );
                    } else {
                        devices.push(row);
                    }
                }
            }
        }
    }

    /// Re-probe a session row, keeping its known header when the container
    /// path alone cannot see it (a detached header).
    fn session_row_header(&self, row: &Device, path: &str) -> HeaderProbe {
        let header = screens::submit::probe_added_file(self.ctx.runner, self.ctx.fs, path);
        if matches!(header, HeaderProbe::Invalid | HeaderProbe::Na)
            && !matches!(row.header, HeaderProbe::Invalid | HeaderProbe::Na)
        {
            row.header.clone()
        } else {
            header
        }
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
                let in_crypttab = device.ctab_label();
                let size = crate::render::table::format_size(
                    device
                        .backing
                        .as_ref()
                        .and_then(|backing| backing.size.as_deref())
                        .unwrap_or("-"),
                );
                let haystack = format!(
                    "{} {} {} {} {} {} {} {} {} {} {} {}",
                    device.name,
                    device.display_name(),
                    device.fs_label().unwrap_or(""),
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
                SortColumn::Crypttab => left.source.ctab_rank().cmp(&right.source.ctab_rank()),
                SortColumn::Warn => left
                    .warning_indicator()
                    .rank()
                    .cmp(&right.warning_indicator().rank()),
                SortColumn::Size => size_cmp(left, right),
                SortColumn::Label => left.label_text().cmp(&right.label_text()),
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

    pub(in crate::app) fn select_device_index(&mut self, index: usize) {
        if let Some(position) = self
            .visible_indices()
            .iter()
            .position(|visible| *visible == index)
        {
            self.selected = position;
        }
    }

    pub fn selected_device(&self) -> Option<&Device> {
        self.visible_indices()
            .get(self.selected)
            .map(|index| &self.devices[*index])
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Result<Flow> {
        if key.kind == crossterm::event::KeyEventKind::Release {
            return Ok(Flow::Continue);
        }
        // A status line survives the details key and the help keys; any other
        // key clears it, but only after the grace window so keys typed ahead
        // during a blocking operation cannot erase it unseen.
        let help_key = self.help_target_for_key(&key).is_some();
        // On Inspect `m` already mounts, so only the shifted key opens details
        // there; everywhere else both cases work.
        let details_key = match self.screen {
            Screen::Main | Screen::Keys { .. } | Screen::Crypttab { .. } => {
                matches!(key.code, KeyCode::Char('M') | KeyCode::Char('m'))
            }
            Screen::Inspect { .. } => key.code == KeyCode::Char('M'),
            _ => false,
        };
        if !help_key
            && !details_key
            && self
                .status
                .as_ref()
                .is_some_and(|status| status.shown_at.elapsed() >= STATUS_MIN_DISPLAY)
        {
            self.status = None;
        }
        if details_key {
            if let Some(details) = self.status_details() {
                let previous = std::mem::replace(&mut self.screen, Screen::Main);
                self.screen = self.navigate(&previous, details);
                return Ok(Flow::Continue);
            }
        }
        // Tab switching is resolved before the per-screen handlers so it
        // behaves identically on every top-level tab screen and never
        // pushes onto the back stack. Leaving a tab parks its state;
        // Esc/q on the Crypttab tab returns to Volumes the same way,
        // except that a dirty crypttab still asks first.
        if let Some(target) = self.tab_target_for_key(&key) {
            self.switch_tab(target);
            return Ok(Flow::Continue);
        }
        // Help opens for the current view next, before the per-screen
        // handlers (and the Crypttab special case below) can swallow the
        // keys. The origin screen is parked on the back stack, so closing
        // help lands back on it unchanged.
        if let Some(view) = self.help_target_for_key(&key) {
            let previous = std::mem::replace(&mut self.screen, Screen::Main);
            self.back_stack.push(previous);
            self.screen = Screen::Help { scroll: 0, view };
            return Ok(Flow::Continue);
        }
        if matches!(self.screen, Screen::Main)
            && self.filter_input.is_none()
            && key.code == crossterm::event::KeyCode::Char('q')
            && self.crypttab_dirty()
        {
            self.back_stack.push(Screen::Main);
            self.screen = Screen::Confirm {
                title: "Discard changes?".into(),
                text: "Crypttab has unsaved changes. Type 'discard' to quit.".into(),
                typed: String::new(),
                action: ConfirmAction::ForceClose {
                    mapping: "__discard__".into(),
                    force: false,
                },
            };
            return Ok(Flow::Continue);
        }
        let mut screen = std::mem::replace(&mut self.screen, Screen::Main);
        let previous = screen.clone();

        // The crypttab handler mutates its document, selection and dirty flag
        // in place before returning a modal transition. Navigate using the
        // mutated screen, not the pre-key snapshot, when leaving the editor.
        if let Screen::Crypttab {
            doc,
            selected,
            dirty,
        } = &mut screen
        {
            let replacement = self.handle_crypttab(doc, selected, dirty, key)?;
            let screen_before_transition = screen.clone();
            let next = match replacement {
                Some(next) => next,
                None => screen,
            };
            self.screen = self.navigate(&screen_before_transition, next);
            self.clear_status_for_modal();
            return Ok(Flow::Continue);
        }

        let (screen, flow) = self.handle_screen(screen, key)?;
        self.screen = self.navigate(&previous, screen);
        self.clear_status_for_modal();
        Ok(flow)
    }

    /// Record a non-blocking result for the status line.
    pub fn set_status(
        &mut self,
        kind: StatusKind,
        title: impl Into<String>,
        details: Option<String>,
    ) {
        self.status = Some(Status {
            kind,
            title: title.into(),
            details,
            shown_at: std::time::Instant::now(),
        });
    }

    /// The last result's full output as a message, without consuming it.
    fn status_details(&self) -> Option<Screen> {
        let status = self.status.as_ref()?;
        let details = status.details.clone()?;
        Some(Screen::Message {
            title: status.title.clone(),
            text: details,
        })
    }

    /// A failure or warning dialog supersedes the status line immediately.
    fn clear_status_for_modal(&mut self) {
        if matches!(self.screen, Screen::Message { .. }) {
            self.status = None;
        }
    }

    /// Device key of the nearest inspect screen on the back stack, if any.
    fn inspected_device_key(&self) -> Option<&str> {
        self.back_stack
            .iter()
            .rev()
            .find_map(|screen| match screen {
                Screen::Inspect { device_key, .. } => Some(device_key.as_str()),
                _ => None,
            })
    }

    /// Find a listed device by row key, container path or device path.
    fn find_device_row(&self, device: &str) -> Option<&Device> {
        self.devices.iter().find(|row| {
            row.key == device
                || row.container.as_deref() == Some(device)
                || row.device_path.as_deref() == Some(device)
        })
    }

    /// Refresh a keys screen from the already-gathered device list.
    ///
    /// Mutations refresh `self.devices` before showing their result message, so
    /// the screen that is popped afterwards must not keep its stale snapshot.
    /// Without a matching row the last snapshot is kept: navigation itself
    /// never fails on a probe.
    fn refresh_keys_screen(&self, screen: &mut Screen) {
        let Screen::Keys {
            device,
            header,
            selected,
            backup_exists,
            backup_check,
            legacy_hint,
        } = screen
        else {
            return;
        };
        let Some(row) = self.find_device_row(device) else {
            return;
        };
        *header = row.header.header().cloned();
        // Re-enrich token metadata/links: the list snapshot is text-only.
        // A stale/missing link would hide token-bound guards.
        if let Some(h) = header.as_mut() {
            if let Ok(source) = self.header_source_for(device) {
                let target = self.resolve_header_device(device);
                let probe = source.probe_target(&target).into_owned();
                crate::gather::enrich_tokens_from_json(self.ctx.runner, &probe, h);
            }
        }
        let len = header.as_ref().map(|h| h.keyslots.len()).unwrap_or(0);
        *selected = if len == 0 {
            0
        } else {
            (*selected).min(len - 1)
        };
        let name = device.rsplit('/').next().unwrap_or(device.as_str());
        *backup_exists = crate::paths::header_backup_path(&self.ctx.backup_dir, name).exists();
        *backup_check = None;
        *legacy_hint = crate::actions::legacy_backup_hint(self.ctx.fs, &self.ctx.backup_dir, name);
    }

    /// Drop the form parked below a confirmation after the confirmed action
    /// succeeded, so returning from the result does not reopen the submitted
    /// form. The following `Back` (or a result message dismissal) then pops
    /// the form's parent, refreshing a keys screen there as usual. A no-op
    /// when the screen below the confirmation is not a form, as for actions
    /// a form submit runs immediately.
    pub(in crate::app) fn discard_submitted_form(&mut self) {
        if matches!(self.back_stack.last(), Some(Screen::Form(_))) {
            self.back_stack.pop();
        }
    }

    /// The active top-level tab, if the current screen is one.
    pub fn current_tab(&self) -> Option<Tab> {
        Tab::from_screen(&self.screen)
    }

    /// Whether the crypttab editor (on screen or parked in its tab) has
    /// unsaved changes.
    pub fn crypttab_dirty(&self) -> bool {
        match &self.screen {
            Screen::Crypttab { dirty, .. } => *dirty,
            _ => self.crypttab_tab.as_ref().is_some_and(|state| state.dirty),
        }
    }

    /// The tab a key press switches to, if it is a tab-switch key on a
    /// top-level tab screen.
    ///
    /// `Tab`/`BackTab` cycle in header order and `1`/`2` name the tab
    /// directly, on every tab screen alike. `Esc`/`q` on a clean Crypttab
    /// tab returns to Volumes; a dirty Crypttab tab keeps its discard
    /// confirmation instead. While the volume filter is being typed every
    /// key is filter text, so nothing here fires.
    fn tab_target_for_key(&self, key: &KeyEvent) -> Option<Tab> {
        use crossterm::event::KeyCode;
        if self.filter_input.is_some() {
            return None;
        }
        let current = self.current_tab()?;
        let plain = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        let target = match key.code {
            KeyCode::Tab => current.next(),
            KeyCode::BackTab => current.prev(),
            KeyCode::Char('1') if plain => Tab::Volumes,
            KeyCode::Char('2') if plain => Tab::Crypttab,
            KeyCode::Esc | KeyCode::Char('q')
                if current == Tab::Crypttab && !self.crypttab_dirty() =>
            {
                Tab::Volumes
            }
            _ => return None,
        };
        (target != current).then_some(target)
    }

    /// The help view a key press opens, if it is a help key on a screen
    /// that has help.
    ///
    /// `F1`, `h` and `?` open help on every non-text screen. While the
    /// volume filter is being typed every key is filter text, so nothing
    /// here fires; forms, confirmations and messages have no help view
    /// (see [`HelpView::from_screen`]).
    fn help_target_for_key(&self, key: &KeyEvent) -> Option<HelpView> {
        use crossterm::event::KeyCode;
        if self.filter_input.is_some() {
            return None;
        }
        let plain = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if !plain {
            return None;
        }
        match key.code {
            KeyCode::F(1) | KeyCode::Char('h') | KeyCode::Char('?') => {
                HelpView::from_screen(&self.screen)
            }
            _ => None,
        }
    }

    /// Park the current tab's state and show another tab as the new root.
    ///
    /// Tab screens are peers, not parent/child, so switching clears the
    /// back stack rather than pushing onto it. A tab visited for the
    /// first time is created the same way `2` on the Volumes tab always did.
    pub fn switch_tab(&mut self, target: Tab) {
        self.stash_current_tab();
        self.back_stack.clear();
        self.screen = match target {
            Tab::Volumes => Screen::Main,
            Tab::Crypttab => match self.crypttab_tab.take() {
                Some(state) => Screen::Crypttab {
                    doc: state.doc,
                    selected: state.selected,
                    dirty: state.dirty,
                },
                None => match self.crypttab_screen() {
                    Ok(Some(screen)) => screen,
                    Ok(None) => Screen::Main,
                    Err(err) => self.message("crypttab read failed", err.to_string()),
                },
            },
        };
        self.clear_status_for_modal();
    }

    /// Move a tab screen's state into its parked slot, if one is active.
    fn stash_current_tab(&mut self) {
        match std::mem::replace(&mut self.screen, Screen::Main) {
            Screen::Crypttab {
                doc,
                selected,
                dirty,
            } => {
                self.crypttab_tab = Some(CrypttabTabState {
                    doc,
                    selected,
                    dirty,
                });
            }
            other => self.screen = other,
        }
    }

    /// Resolve a screen transition against the navigation stack.
    fn navigate(&mut self, previous: &Screen, next: Screen) -> Screen {
        let resolved = self.resolve_navigation(previous, next);
        if let Screen::Format(state) = &resolved {
            self.queue_format_probe(state);
        }
        resolved
    }

    fn resolve_navigation(&mut self, previous: &Screen, next: Screen) -> Screen {
        if let Screen::Replace(inner) = next {
            // The current screen is discarded: nothing is pushed, so the
            // screen below it becomes the back target.
            return *inner;
        }
        if matches!(next, Screen::Back) {
            let mut popped = self.back_stack.pop().unwrap_or(Screen::Main);
            self.refresh_keys_screen(&mut popped);
            self.refresh_inspect_screen(&mut popped);
            return popped;
        }
        if matches!(next, Screen::Main) {
            self.back_stack.clear();
            return Screen::Main;
        }
        // The same screen updated in place (selection, typed text, ...).
        // A different form purpose is a new step, not an update: pushing the
        // previous form keeps Esc on the step the user came from.
        let same_kind = std::mem::discriminant(previous) == std::mem::discriminant(&next);
        let new_form_step = match (previous, &next) {
            (Screen::Form(prev_form), Screen::Form(next_form)) => {
                std::mem::discriminant(&prev_form.purpose)
                    != std::mem::discriminant(&next_form.purpose)
            }
            _ => false,
        };
        if same_kind && !new_form_step {
            return next;
        }
        // A completed format confirmation must not remain underneath the
        // post-format form and be re-entered with Enter.
        if matches!(
            previous,
            Screen::Confirm {
                action: ConfirmAction::Format { .. },
                ..
            }
        ) && matches!(next, Screen::Form(_))
        {
            self.back_stack.clear();
            return next;
        }
        // A confirmation that already ran must not remain underneath its
        // result message and be re-entered with Enter.
        if matches!(previous, Screen::Confirm { .. }) && matches!(next, Screen::Message { .. }) {
            return next;
        }
        // Likewise for a form that was already submitted.
        if matches!(previous, Screen::Form(_)) && matches!(next, Screen::Message { .. }) {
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
mod settings;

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

impl<'a> App<'a> {
    pub(in crate::app) fn token_authorize_for(
        &self,
        source: &str,
    ) -> crate::actions::TokenAuthorize {
        crate::actions::TokenAuthorize {
            token_type: crate::app::key_source::KeySourceKind::from_label(source)
                .and_then(crate::app::key_source::KeySourceKind::token_type)
                .map(str::to_string),
            token_id: None,
            handler_dir: crate::backend::cryptsetup::systemd_token_handler_dir(self.ctx.fs),
        }
    }

    pub fn key_source_caps_for_device(&self, device: &str) -> key_source::KeySourceCaps {
        let row = self.devices.iter().find(|row| row.key == device);
        let probed_header = if row.is_none() {
            match crate::backend::cryptsetup::detect_format(
                self.ctx.runner,
                self.ctx.fs,
                device,
                None,
            ) {
                crate::model::HeaderProbe::Valid(header) => Some(header),
                _ => None,
            }
        } else {
            None
        };
        let luks2 = match row {
            Some(row) => row.volume_format() == crate::model::VolumeFormat::Luks2,
            None => probed_header
                .as_ref()
                .is_some_and(|header| header.version == 2),
        };
        let detached_header = self
            .header_source_for(device)
            .map(|source| source.detached.is_some())
            .unwrap_or(false);
        let cryptenroll = self.cryptenroll_version();
        let header = row
            .and_then(|row| row.header.header())
            .or(probed_header.as_ref());
        let (header_fido2, header_tpm2, header_pkcs11) = header
            .map(|header| {
                let has = |kind: &str| {
                    header
                        .tokens
                        .iter()
                        .any(|token| token.kind.eq_ignore_ascii_case(kind))
                };
                (
                    has("systemd-fido2"),
                    has("systemd-tpm2"),
                    has("systemd-pkcs11"),
                )
            })
            .unwrap_or((false, false, false));
        let (crypttab_fido2, crypttab_tpm2, crypttab_pkcs11) = row
            .and_then(|row| row.crypttab.as_ref())
            .map(|entry| {
                let opts = crate::crypttab::parse_token_options(&entry.options);
                (
                    opts.fido2.is_some(),
                    opts.tpm2.is_some(),
                    opts.pkcs11.is_some(),
                )
            })
            .unwrap_or((false, false, false));

        let has_crypttab_entry = row.and_then(|row| row.crypttab.as_ref()).is_some();
        key_source::KeySourceCaps {
            luks2,
            detached_header,
            cryptenroll,
            header_fido2,
            header_tpm2,
            header_pkcs11,
            cryptsetup_token_path: crate::backend::cryptsetup::systemd_token_handler_dir(
                self.ctx.fs,
            ),
            cryptsetup_fido2: crate::backend::cryptsetup::systemd_token_handler_dir_for(
                self.ctx.fs,
                "systemd-fido2",
            )
            .is_some(),
            cryptsetup_tpm2: crate::backend::cryptsetup::systemd_token_handler_dir_for(
                self.ctx.fs,
                "systemd-tpm2",
            )
            .is_some(),
            pkcs11_token: false,
            crypttab_fido2,
            crypttab_tpm2,
            crypttab_pkcs11,
            has_crypttab_entry,
        }
    }

    fn cryptenroll_version(&self) -> Option<u32> {
        if let Some(cached) = self.cryptenroll_version_cache.get() {
            return cached;
        }
        let version =
            crate::actions::enroll::resolve_systemd_cryptenroll(self.ctx.fs).and_then(|program| {
                crate::actions::enroll::systemd_cryptenroll_version(self.ctx.runner, &program)
            });
        self.cryptenroll_version_cache.set(Some(version));
        version
    }

    pub fn sync_key_form(&self, form: &mut Form) {
        let caps = self.key_source_caps_for_form(form);
        crate::app::form::sync_key_form_with_backup_dir(
            form,
            &self.settings.keyfile_dir,
            &self.ctx.backup_dir,
            &caps,
        );
    }

    pub fn key_source_caps_for_form(&self, form: &Form) -> key_source::KeySourceCaps {
        let device = match &form.purpose {
            FormPurpose::Unlock { target } => Some(target.as_str()),
            FormPurpose::AddKey { device, .. }
            | FormPurpose::RemoveKey { device, .. }
            | FormPurpose::ChangeKey { device }
            | FormPurpose::ChangePassphrase { device }
            | FormPurpose::TestKey { device, .. }
            | FormPurpose::ConvertToLuks2 { device }
            | FormPurpose::ConvertKeyPbkdf { device, .. }
            | FormPurpose::TokenRemove { device, .. }
            | FormPurpose::Wipe { device }
            | FormPurpose::HeaderBackup { device }
            | FormPurpose::HeaderRestore { device }
            | FormPurpose::HeaderRepair { device }
            | FormPurpose::TokenExport { device, .. }
            | FormPurpose::TokenImport { device }
            | FormPurpose::EditLabel { device } => Some(device.as_str()),
            FormPurpose::CrypttabEntry { .. }
            | FormPurpose::SettingsCrypttab
            | FormPurpose::SettingsKeyDir
            | FormPurpose::SettingsBackupDir
            | FormPurpose::FormatPickFile { .. }
            | FormPurpose::FormatOptions { .. }
            | FormPurpose::FormatPost { .. }
            | FormPurpose::AddFilePick
            | FormPurpose::AddFileChoice { .. }
            | FormPurpose::AddFileCrypttab => None,
        };
        if let Some(device) = device {
            return self.key_source_caps_for_device(device);
        }
        if matches!(form.purpose, FormPurpose::CrypttabEntry { .. }) {
            let dev = form.value_by_label("device").trim().to_string();
            if !dev.is_empty() {
                if let Some(row) = self.devices.iter().find(|r| {
                    r.key == dev || r.device_path.as_deref() == Some(dev.as_str()) || r.name == dev
                }) {
                    return self.key_source_caps_for_device(&row.key);
                }
                return self.key_source_caps_for_device(&dev);
            }
        }
        key_source::KeySourceCaps::passphrase_only()
    }
}

pub(in crate::app) fn cycle_form_choice(
    form: &mut Form,
    forward: bool,
    keyfile_dir: &std::path::Path,
    backup_dir: &std::path::Path,
    caps: &key_source::KeySourceCaps,
) {
    let is_crypttab = matches!(&form.purpose, FormPurpose::CrypttabEntry { .. });
    let focused_create_keyfile = form
        .fields
        .get(form.focus)
        .is_some_and(|field| field.label == CREATE_KEYFILE_LABEL);
    let was_create_keyfile = form.value_by_label(CREATE_KEYFILE_LABEL) == CREATE_KEYFILE_YES;
    if let Some(field) = form.fields.get_mut(form.focus) {
        field.cycle_choice(forward);
    }
    crate::app::form::sync_key_form_with_backup_dir(form, keyfile_dir, backup_dir, caps);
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
    form.warning_confirmed = false;
}

#[cfg(test)]
mod tests;
