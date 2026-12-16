//! Built-in terminal path picker for form fields and read-only browsing.
//!
//! Rendered by the TUI with the same ratatui/crossterm stack, so no external
//! file manager or dialog program is needed.

use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind};

use crate::backend::FsProbe;

/// What kind of path a form field expects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Browse {
    #[default]
    None,
    /// Pick an existing file.
    OpenFile,
    /// Pick a directory and file name; the file may not exist yet.
    SaveFile,
    /// Pick an existing directory.
    SelectDir,
    /// Navigate without selecting anything (for example browsing a mount).
    ReadOnly,
}

#[derive(Debug, Clone)]
pub struct PickerEntry {
    pub name: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerOutcome {
    /// The picker handled the key; keep it open.
    None,
    /// Close the picker and keep the field as it was.
    Cancel,
    /// Close the picker and write this path into the field.
    Selected(PathBuf),
}

#[derive(Debug, Clone)]
pub struct Picker {
    pub mode: Browse,
    pub cwd: PathBuf,
    pub entries: Vec<PickerEntry>,
    pub selected: usize,
    pub show_hidden: bool,
    pub filter: String,
    pub filter_input: Option<String>,
    /// Save mode: the file name being edited.
    pub name: String,
    pub name_cursor: usize,
    /// Save/dir-create mode: whether keystrokes edit the name instead of the list.
    pub name_focus: bool,
    /// Save/dir mode: directory the selection targets, including a
    /// not-yet-existing tail below the browsed ancestor.
    pub save_dir: Option<PathBuf>,
    /// SelectDir mode: typing a new directory name to create.
    pub creating_dir: bool,
    pub error: Option<String>,
}

impl Picker {
    /// Open a picker for `value`, starting in its directory when possible.
    pub fn open(
        value: &str,
        mode: Browse,
        browse_start: Option<PathBuf>,
        fs: &dyn FsProbe,
    ) -> Self {
        let raw = value.trim();
        let empty_value = raw.is_empty() || raw == "-";
        let has_browse_start = browse_start.is_some();
        let path = if empty_value {
            browse_start.unwrap_or_else(home_dir)
        } else {
            absolute(PathBuf::from(raw))
        };
        // A browse start or a directory mode names a directory, not a file:
        // keep the whole path as the selection target even when it does not
        // exist yet, and browse from its nearest existing ancestor.
        let dir_candidate = mode == Browse::SelectDir || (empty_value && has_browse_start);
        let (cwd, name) = if dir_candidate || fs.is_dir(&path.to_string_lossy()) {
            (path, String::new())
        } else {
            (
                path.parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("/")),
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            )
        };
        let requested_cwd = cwd.clone();
        let cwd = existing_ancestor(cwd, fs);
        let preselect_name = name.clone();
        let mut picker = Self {
            mode,
            cwd,
            entries: Vec::new(),
            selected: 0,
            show_hidden: false,
            filter: String::new(),
            filter_input: None,
            name: if mode == Browse::SaveFile {
                name
            } else {
                String::new()
            },
            name_cursor: 0,
            name_focus: false,
            save_dir: matches!(mode, Browse::SaveFile | Browse::SelectDir).then_some(requested_cwd),
            creating_dir: false,
            error: None,
        };
        picker.name_cursor = picker.name.chars().count();
        picker.reload(fs);
        picker.preselect(&preselect_name);
        picker
    }

    pub fn selected_entry(&self) -> Option<&PickerEntry> {
        self.entries.get(self.selected)
    }

    pub fn handle_key(&mut self, key: KeyEvent, fs: &dyn FsProbe) -> PickerOutcome {
        if key.kind == KeyEventKind::Release {
            return PickerOutcome::None;
        }
        if self.filter_input.is_some() {
            self.handle_filter_key(key, fs);
            return PickerOutcome::None;
        }
        if self.name_focus {
            return self.handle_name_key(key, fs);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => PickerOutcome::Cancel,
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
                PickerOutcome::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(self.entries.len().saturating_sub(1));
                PickerOutcome::None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.selected = 0;
                PickerOutcome::None
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.selected = self.entries.len().saturating_sub(1);
                PickerOutcome::None
            }
            KeyCode::PageUp => {
                self.selected = self.selected.saturating_sub(10);
                PickerOutcome::None
            }
            KeyCode::PageDown => {
                self.selected = (self.selected + 10).min(self.entries.len().saturating_sub(1));
                PickerOutcome::None
            }
            KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                self.go_parent(fs);
                PickerOutcome::None
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if self
                    .entries
                    .get(self.selected)
                    .is_some_and(|entry| entry.is_dir)
                {
                    self.enter_selected(fs)
                } else {
                    PickerOutcome::None
                }
            }
            KeyCode::Enter => self.enter_selected(fs),
            KeyCode::Char('.') => {
                self.show_hidden = !self.show_hidden;
                self.reload(fs);
                PickerOutcome::None
            }
            KeyCode::Char('/') => {
                self.filter_input = Some(self.filter.clone());
                PickerOutcome::None
            }
            KeyCode::Char('~') => {
                self.navigate(home_dir(), fs);
                PickerOutcome::None
            }
            KeyCode::Char('r') => {
                self.reload(fs);
                PickerOutcome::None
            }
            KeyCode::Tab if self.mode == Browse::SaveFile => {
                self.name_focus = true;
                self.creating_dir = false;
                PickerOutcome::None
            }
            KeyCode::Char('s') if self.mode == Browse::SaveFile => self.confirm_name(fs),
            KeyCode::Char('s') if self.mode == Browse::SelectDir => {
                PickerOutcome::Selected(self.select_dir_target())
            }
            KeyCode::Char(' ') if self.mode == Browse::SelectDir => self.choose_dir(),
            KeyCode::Char('x') if self.mode == Browse::SelectDir => {
                PickerOutcome::Selected(self.select_dir_target())
            }
            KeyCode::Char('O') if self.mode == Browse::SelectDir => {
                self.name.clear();
                self.name_cursor = 0;
                self.name_focus = true;
                self.creating_dir = true;
                self.error = None;
                PickerOutcome::None
            }
            _ => PickerOutcome::None,
        }
    }

    /// The filter currently in effect, including uncommitted input.
    fn active_filter(&self) -> &str {
        self.filter_input.as_deref().unwrap_or(&self.filter)
    }

    fn reload(&mut self, fs: &dyn FsProbe) {
        let previous = self
            .entries
            .get(self.selected)
            .map(|entry| entry.name.clone());
        self.entries.clear();
        self.error = None;
        let cwd = self.cwd.to_string_lossy().into_owned();
        if !fs.is_dir(&cwd) {
            self.error = Some(format!("not a directory: {}", self.cwd.display()));
            self.selected = 0;
            return;
        }
        if self.cwd.parent().is_some() {
            self.entries.push(PickerEntry {
                name: "..".into(),
                is_dir: true,
            });
        }
        let needle = self.active_filter().to_lowercase();
        let mode = self.mode;
        let cwd_path = self.cwd.clone();
        let show_hidden = self.show_hidden;
        let mut entries: Vec<PickerEntry> = fs
            .read_dir(&cwd)
            .into_iter()
            .filter(|name| show_hidden || !name.starts_with('.'))
            .filter(|name| needle.is_empty() || name.to_lowercase().contains(&needle))
            .filter_map(|name| {
                let is_dir = fs.is_dir(&cwd_path.join(&name).to_string_lossy());
                let dirs_only = mode == Browse::SelectDir;
                (!dirs_only || is_dir).then_some(PickerEntry { name, is_dir })
            })
            .collect();
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        self.entries.extend(entries);
        self.selected = previous
            .and_then(|name| self.entries.iter().position(|entry| entry.name == name))
            .unwrap_or_else(|| self.selected.min(self.entries.len().saturating_sub(1)));
    }

    fn preselect(&mut self, name: &str) {
        if name.is_empty() {
            return;
        }
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| !entry.is_dir && entry.name == name)
        {
            self.selected = index;
        }
    }

    fn go_parent(&mut self, fs: &dyn FsProbe) {
        if let Some(parent) = self.cwd.parent().map(Path::to_path_buf) {
            self.navigate(parent, fs);
        }
    }

    fn navigate(&mut self, path: PathBuf, fs: &dyn FsProbe) {
        self.cwd = path;
        if matches!(self.mode, Browse::SaveFile | Browse::SelectDir) {
            self.save_dir = Some(self.cwd.clone());
        }
        self.entries.clear();
        self.selected = 0;
        self.reload(fs);
    }

    fn enter_selected(&mut self, fs: &dyn FsProbe) -> PickerOutcome {
        let Some(entry) = self.entries.get(self.selected).cloned() else {
            return PickerOutcome::None;
        };
        if entry.is_dir {
            if entry.name == ".." {
                self.go_parent(fs);
            } else {
                let next = self.cwd.join(&entry.name);
                self.navigate(next, fs);
            }
            return PickerOutcome::None;
        }
        match self.mode {
            Browse::OpenFile => PickerOutcome::Selected(self.cwd.join(&entry.name)),
            Browse::SaveFile => {
                self.name = entry.name;
                self.name_cursor = self.name.chars().count();
                self.name_focus = true;
                PickerOutcome::None
            }
            Browse::None | Browse::SelectDir | Browse::ReadOnly => PickerOutcome::None,
        }
    }

    /// Choose the highlighted directory, or the current one when the
    /// selection is `..` or not a directory.
    fn choose_dir(&mut self) -> PickerOutcome {
        let path = match self.entries.get(self.selected) {
            Some(entry) if entry.is_dir && entry.name != ".." => self.cwd.join(&entry.name),
            _ => self.cwd.clone(),
        };
        PickerOutcome::Selected(path)
    }

    /// The directory `x`/`s` selects: the requested directory until the user
    /// navigates, then wherever they navigated to.
    fn select_dir_target(&self) -> PathBuf {
        self.save_dir.clone().unwrap_or_else(|| self.cwd.clone())
    }

    fn handle_filter_key(&mut self, key: KeyEvent, fs: &dyn FsProbe) {
        if self.filter_input.is_none() {
            return;
        }
        match key.code {
            KeyCode::Esc => {
                self.filter_input = None;
                self.reload(fs);
            }
            KeyCode::Enter => {
                if let Some(input) = self.filter_input.take() {
                    self.filter = input;
                }
                self.reload(fs);
            }
            KeyCode::Backspace => {
                if let Some(input) = &mut self.filter_input {
                    input.pop();
                }
                self.reload(fs);
            }
            KeyCode::Char(c) => {
                if let Some(input) = &mut self.filter_input {
                    input.push(c);
                }
                self.reload(fs);
            }
            _ => {}
        }
    }

    fn handle_name_key(&mut self, key: KeyEvent, fs: &dyn FsProbe) -> PickerOutcome {
        match key.code {
            KeyCode::Esc | KeyCode::Tab => {
                self.name_focus = false;
                self.creating_dir = false;
            }
            KeyCode::Enter => return self.confirm_name(fs),
            KeyCode::Backspace if self.name_cursor > 0 => {
                let mut chars: Vec<char> = self.name.chars().collect();
                chars.remove(self.name_cursor - 1);
                self.name = chars.into_iter().collect();
                self.name_cursor -= 1;
            }
            KeyCode::Backspace => {}
            KeyCode::Delete => {
                let mut chars: Vec<char> = self.name.chars().collect();
                if self.name_cursor < chars.len() {
                    chars.remove(self.name_cursor);
                    self.name = chars.into_iter().collect();
                }
            }
            KeyCode::Left => self.name_cursor = self.name_cursor.saturating_sub(1),
            KeyCode::Right => {
                self.name_cursor = (self.name_cursor + 1).min(self.name.chars().count())
            }
            KeyCode::Home => self.name_cursor = 0,
            KeyCode::End => self.name_cursor = self.name.chars().count(),
            KeyCode::Char(c) => {
                if c == '/' || c == '\0' {
                    return PickerOutcome::None;
                }
                let mut chars: Vec<char> = self.name.chars().collect();
                let cursor = self.name_cursor.min(chars.len());
                chars.insert(cursor, c);
                self.name = chars.into_iter().collect();
                self.name_cursor = cursor + 1;
            }
            _ => {}
        }
        PickerOutcome::None
    }

    fn confirm_name(&mut self, fs: &dyn FsProbe) -> PickerOutcome {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            self.error = Some(if self.creating_dir {
                "directory name is required".into()
            } else {
                "file name is required".into()
            });
            self.name_focus = true;
            return PickerOutcome::None;
        }
        if self.creating_dir {
            if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
                self.error = Some("invalid directory name".into());
                self.name_focus = true;
                return PickerOutcome::None;
            }
            let path = self.cwd.join(&name);
            if fs.path_exists(&path.to_string_lossy()) {
                self.error = Some(format!("already exists: {}", path.display()));
                self.name_focus = true;
                return PickerOutcome::None;
            }
            if let Err(err) = fs.create_dir(&path.to_string_lossy()) {
                self.error = Some(format!("cannot create directory: {err}"));
                self.name_focus = true;
                return PickerOutcome::None;
            }
            self.creating_dir = false;
            self.name_focus = false;
            return PickerOutcome::Selected(path);
        }
        let output_dir = self.save_dir.clone().unwrap_or_else(|| self.cwd.clone());
        PickerOutcome::Selected(output_dir.join(name))
    }
}

fn passwd_home_dir(uid: libc::uid_t) -> Option<PathBuf> {
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return None;
        }
        let dir = (*pw).pw_dir;
        if dir.is_null() {
            return None;
        }
        let cstr = std::ffi::CStr::from_ptr(dir);
        let s = cstr.to_str().ok()?;
        if s.is_empty() {
            return None;
        }
        let path = PathBuf::from(s);
        path.is_absolute().then_some(path)
    }
}

fn home_dir() -> PathBuf {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return passwd_home_dir(euid).unwrap_or_else(|| PathBuf::from("/root"));
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn absolute(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    }
}

/// Walk up from `dir` until an existing directory (or the root) is found.
fn existing_ancestor(dir: PathBuf, fs: &dyn FsProbe) -> PathBuf {
    let mut dir = absolute(dir);
    loop {
        if fs.is_dir(&dir.to_string_lossy()) || dir.parent().is_none() {
            return dir;
        }
        dir = dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::RealFs;
    use crossterm::event::KeyModifiers;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn open_uses_browse_start_for_empty_value() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let picker = Picker::open("", Browse::OpenFile, Some(dir.path().to_path_buf()), &fs);
        assert_eq!(picker.cwd, dir.path());
    }

    #[test]
    fn missing_browse_start_keeps_the_directory_as_save_target() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("volume-keys");
        let fs = RealFs;
        let mut picker = Picker::open("", Browse::SaveFile, Some(missing.clone()), &fs);
        assert_eq!(picker.cwd, dir.path());
        assert_eq!(picker.name, "");
        assert_eq!(picker.save_dir.as_deref(), Some(missing.as_path()));

        picker.handle_key(key(KeyCode::Tab), &fs);
        for c in "data.key".chars() {
            picker.handle_key(key(KeyCode::Char(c)), &fs);
        }
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::Selected(missing.join("data.key"))
        );
    }

    #[test]
    fn explicit_save_value_wins_over_browse_start() {
        let dir = tempfile::tempdir().unwrap();
        let start = dir.path().join("keys");
        let file = dir.path().join("header.bak");
        let fs = RealFs;
        let picker = Picker::open(&file.to_string_lossy(), Browse::SaveFile, Some(start), &fs);
        assert_eq!(picker.cwd, dir.path());
        assert_eq!(picker.name, "header.bak");
        assert_eq!(picker.save_dir.as_deref(), Some(dir.path()));
    }

    #[test]
    fn missing_select_dir_targets_the_requested_directory() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("a").join("keys");
        let fs = RealFs;
        let mut picker = Picker::open(&missing.to_string_lossy(), Browse::SelectDir, None, &fs);
        assert_eq!(picker.cwd, dir.path());
        assert_eq!(picker.name, "");
        assert_eq!(
            picker.handle_key(key(KeyCode::Char('x')), &fs),
            PickerOutcome::Selected(missing)
        );
    }

    #[test]
    fn navigating_updates_the_select_dir_target() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("existing")).unwrap();
        let missing = dir.path().join("missing");
        let fs = RealFs;
        let mut picker = Picker::open(&missing.to_string_lossy(), Browse::SelectDir, None, &fs);
        picker.selected = picker
            .entries
            .iter()
            .position(|entry| entry.name == "existing")
            .unwrap();
        picker.handle_key(key(KeyCode::Enter), &fs);
        assert_eq!(
            picker.handle_key(key(KeyCode::Char('x')), &fs),
            PickerOutcome::Selected(dir.path().join("existing"))
        );
    }

    #[test]
    fn creating_a_directory_from_select_dir_uses_0700() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::SelectDir, None, &fs);
        picker.handle_key(key(KeyCode::Char('O')), &fs);
        for c in "keys".chars() {
            picker.handle_key(key(KeyCode::Char(c)), &fs);
        }
        let created = dir.path().join("keys");
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::Selected(created.clone())
        );
        let mode = std::fs::metadata(&created).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn open_dir_selects_current_directory_with_x() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let mut picker = Picker::open("", Browse::SelectDir, Some(dir.path().to_path_buf()), &fs);
        let outcome = picker.handle_key(key(KeyCode::Char('x')), &fs);
        assert_eq!(outcome, PickerOutcome::Selected(dir.path().to_path_buf()));
    }

    #[test]
    fn opens_in_the_parent_and_preselects_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data.key");
        std::fs::write(&file, b"secret").unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&file.to_string_lossy(), Browse::OpenFile, None, &fs);
        assert_eq!(picker.cwd, dir.path());
        assert_eq!(picker.selected_entry().unwrap().name, "data.key");
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::Selected(file)
        );
    }

    #[test]
    fn save_mode_edits_the_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let initial = dir.path().join("header.bak");
        let mut picker = Picker::open(&initial.to_string_lossy(), Browse::SaveFile, None, &fs);
        assert_eq!(picker.name, "header.bak");
        picker.handle_key(key(KeyCode::Tab), &fs);
        for _ in 0.."header.bak".len() {
            picker.handle_key(key(KeyCode::Backspace), &fs);
        }
        for c in "new.bak".chars() {
            picker.handle_key(key(KeyCode::Char(c)), &fs);
        }
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::Selected(dir.path().join("new.bak"))
        );
    }

    #[test]
    fn empty_save_name_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::SaveFile, None, &fs);
        picker.handle_key(key(KeyCode::Tab), &fs);
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::None
        );
        assert!(picker.error.is_some());
    }

    #[test]
    fn hidden_entries_toggle_and_filter_narrows_the_list() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".hidden"), b"x").unwrap();
        std::fs::write(dir.path().join("visible.key"), b"x").unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::OpenFile, None, &fs);
        assert!(!picker.entries.iter().any(|entry| entry.name == ".hidden"));
        picker.handle_key(key(KeyCode::Char('.')), &fs);
        assert!(picker.entries.iter().any(|entry| entry.name == ".hidden"));

        picker.handle_key(key(KeyCode::Char('/')), &fs);
        for c in "vis".chars() {
            picker.handle_key(key(KeyCode::Char(c)), &fs);
        }
        picker.handle_key(key(KeyCode::Enter), &fs);
        assert_eq!(picker.entries.len(), 2, ".. plus visible.key");
        assert!(picker
            .entries
            .iter()
            .any(|entry| entry.name == "visible.key"));
    }

    #[test]
    fn enter_descends_into_directories_and_backspace_returns() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("keys")).unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::OpenFile, None, &fs);
        // First entry is `..`, then the directory.
        picker.selected = 1;
        assert_eq!(picker.selected_entry().unwrap().name, "keys");
        picker.handle_key(key(KeyCode::Enter), &fs);
        assert_eq!(picker.cwd, dir.path().join("keys"));
        picker.handle_key(key(KeyCode::Backspace), &fs);
        assert_eq!(picker.cwd, dir.path());
    }

    #[test]
    fn escape_cancels() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::OpenFile, None, &fs);
        assert_eq!(
            picker.handle_key(key(KeyCode::Esc), &fs),
            PickerOutcome::Cancel
        );
    }

    #[test]
    fn select_dir_lists_only_directories_and_chooses() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("alpha")).unwrap();
        std::fs::create_dir(dir.path().join("beta")).unwrap();
        std::fs::write(dir.path().join("file.txt"), b"x").unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::SelectDir, None, &fs);
        assert!(!picker.entries.iter().any(|entry| entry.name == "file.txt"));
        let index = picker
            .entries
            .iter()
            .position(|entry| entry.name == "alpha")
            .unwrap();
        picker.selected = index;
        assert_eq!(
            picker.handle_key(key(KeyCode::Char(' ')), &fs),
            PickerOutcome::Selected(dir.path().join("alpha"))
        );
        // Enter descends instead of choosing.
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::None
        );
        assert_eq!(picker.cwd, dir.path().join("alpha"));
    }

    #[test]
    fn select_dir_can_choose_the_current_directory() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::SelectDir, None, &fs);
        assert_eq!(
            picker.handle_key(key(KeyCode::Char('s')), &fs),
            PickerOutcome::Selected(dir.path().to_path_buf())
        );
    }

    #[test]
    fn read_only_mode_navigates_but_never_selects() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::ReadOnly, None, &fs);
        let index = picker
            .entries
            .iter()
            .position(|entry| entry.name == "file")
            .unwrap();
        picker.selected = index;
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::None
        );
        let index = picker
            .entries
            .iter()
            .position(|entry| entry.name == "sub")
            .unwrap();
        picker.selected = index;
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter), &fs),
            PickerOutcome::None
        );
        assert_eq!(picker.cwd, dir.path().join("sub"));
        assert_eq!(
            picker.handle_key(key(KeyCode::Char('q')), &fs),
            PickerOutcome::Cancel
        );
    }

    #[test]
    fn live_filter_narrows_and_escape_restores() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("visible.key"), b"x").unwrap();
        std::fs::write(dir.path().join("other.txt"), b"x").unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::OpenFile, None, &fs);
        picker.handle_key(key(KeyCode::Char('/')), &fs);
        for c in "vis".chars() {
            picker.handle_key(key(KeyCode::Char(c)), &fs);
        }
        assert!(picker
            .entries
            .iter()
            .any(|entry| entry.name == "visible.key"));
        assert!(!picker.entries.iter().any(|entry| entry.name == "other.txt"));
        picker.handle_key(key(KeyCode::Esc), &fs);
        assert!(picker.entries.iter().any(|entry| entry.name == "other.txt"));
    }

    #[test]
    fn selection_survives_hidden_toggle() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"x").unwrap();
        std::fs::write(dir.path().join("b"), b"x").unwrap();
        std::fs::write(dir.path().join(".hidden"), b"x").unwrap();
        let fs = RealFs;
        let mut picker = Picker::open(&dir.path().to_string_lossy(), Browse::OpenFile, None, &fs);
        let index = picker
            .entries
            .iter()
            .position(|entry| entry.name == "b")
            .unwrap();
        picker.selected = index;
        picker.handle_key(key(KeyCode::Char('.')), &fs);
        assert_eq!(picker.selected_entry().unwrap().name, "b");
    }
}
