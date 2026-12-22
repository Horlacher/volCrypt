use std::path::PathBuf;

use super::FormatState;
use crate::actions::{FormatOptions, FormatPbkdf, SecretFile};
use crate::benchmark;
use crate::picker::{Browse, Picker};
use anyhow::bail;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[derive(Clone)]
pub struct FormField {
    pub label: String,
    pub value: String,
    pub secret: bool,
    /// When set, the field cycles through these choices instead of accepting free text.
    pub choices: Option<Vec<String>>,
    /// Choices that are visible but not selectable (value -> reason).
    pub disabled_choices: Vec<(String, String)>,
    /// When set, the field value can be picked with the built-in file browser.
    pub browse: Browse,
    /// Starting directory for the picker when the value is empty or `-`.
    pub browse_start: Option<PathBuf>,
    /// Hint shown in place of an empty value while the field is unfocused.
    pub placeholder: Option<String>,
    /// Optional visual group (rendered as a caption + indentation).
    pub group: Option<&'static str>,
}

impl std::fmt::Debug for FormField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value: &dyn std::fmt::Debug = if self.secret {
            &"<redacted>"
        } else {
            &self.value
        };
        f.debug_struct("FormField")
            .field("label", &self.label)
            .field("value", value)
            .field("secret", &self.secret)
            .field("choices", &self.choices)
            .field("disabled_choices", &self.disabled_choices)
            .field("browse", &self.browse)
            .field("browse_start", &self.browse_start)
            .field("placeholder", &self.placeholder)
            .field("group", &self.group)
            .finish()
    }
}

impl Drop for FormField {
    fn drop(&mut self) {
        self.zeroize_value();
    }
}

impl FormField {
    pub fn text(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            secret: false,
            choices: None,
            disabled_choices: Vec::new(),
            browse: Browse::None,
            browse_start: None,
            placeholder: None,
            group: None,
        }
    }
    pub fn secret(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: String::new(),
            secret: true,
            choices: None,
            disabled_choices: Vec::new(),
            browse: Browse::None,
            browse_start: None,
            placeholder: None,
            group: None,
        }
    }
    pub fn choice(label: impl Into<String>, choices: Vec<String>, selected: usize) -> Self {
        let value = choices.get(selected).cloned().unwrap_or_default();
        Self {
            label: label.into(),
            value,
            secret: false,
            choices: Some(choices),
            disabled_choices: Vec::new(),
            browse: Browse::None,
            browse_start: None,
            placeholder: None,
            group: None,
        }
    }
    /// Mark some choices as visible but not selectable.
    pub fn with_disabled_choices(mut self, disabled: Vec<(String, String)>) -> Self {
        self.disabled_choices = disabled;
        self
    }

    pub fn disabled_reason(&self, value: &str) -> Option<&str> {
        self.disabled_choices
            .iter()
            .find(|(choice, _)| choice == value)
            .map(|(_, reason)| reason.as_str())
    }

    pub fn is_disabled_choice(&self, value: &str) -> bool {
        self.disabled_reason(value).is_some()
    }

    /// Allow the built-in picker to fill this field.
    pub fn with_browse(mut self, browse: Browse) -> Self {
        self.browse = browse;
        self
    }
    /// Start the picker in this directory when the field value is empty or `-`.
    pub fn with_browse_start(mut self, dir: PathBuf) -> Self {
        self.browse_start = Some(dir);
        self
    }
    /// Show a dimmed hint while the field is empty and unfocused.
    pub fn with_placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = Some(placeholder.into());
        self
    }
    /// Mark this field as part of a visual group.
    pub fn with_group(mut self, group: &'static str) -> Self {
        self.group = Some(group);
        self
    }
    pub fn is_choice(&self) -> bool {
        self.choices.is_some()
    }
    pub fn cycle_choice(&mut self, forward: bool) {
        let Some(choices) = &self.choices else {
            return;
        };
        if choices.is_empty() {
            return;
        }
        let current = choices.iter().position(|c| c == &self.value).unwrap_or(0);
        let len = choices.len();
        for step in 1..=len {
            let idx = if forward {
                (current + step) % len
            } else {
                (current + len - (step % len)) % len
            };
            let candidate = &choices[idx];
            if !self.is_disabled_choice(candidate) {
                self.set_value(candidate.clone());
                return;
            }
        }
        // All choices disabled; keep current.
    }

    pub fn set_value(&mut self, value: String) {
        if self.secret {
            self.zeroize_value();
        }
        self.value = value;
    }

    pub fn clear_value(&mut self) {
        if self.secret {
            self.zeroize_value();
        }
        self.value.clear();
    }

    pub fn zeroize_value(&mut self) {
        if self.secret && !self.value.is_empty() {
            use zeroize::Zeroize;
            self.value.zeroize();
        }
    }
}

#[derive(Debug, Clone)]
pub enum FormPurpose {
    Unlock {
        target: String,
    },
    AddKey {
        device: String,
        crypttab_entry: Option<String>,
    },
    RemoveKey {
        device: String,
        slot: u32,
        /// Token ids removed with this slot (exclusively bound to it).
        token_ids: Vec<u32>,
        /// Tokens bound to this slot but kept because they also unlock other enabled slots.
        /// Each entry is (token_id, other_enabled_slots).
        kept_token_ids: Vec<(u32, Vec<u32>)>,
    },
    ChangeKey {
        device: String,
    },
    ChangePassphrase {
        device: String,
    },
    TestKey {
        device: String,
        slot: Option<u32>,
    },
    HeaderBackup {
        device: String,
    },
    HeaderRestore {
        device: String,
    },
    HeaderRepair {
        device: String,
    },
    ConvertToLuks2 {
        device: String,
    },
    ConvertKeyPbkdf {
        device: String,
        slot: u32,
        /// Parameters shown before the conversion; no secrets.
        current: Option<crate::model::KeySlot>,
    },
    TokenExport {
        device: String,
        token_id: u32,
    },
    TokenImport {
        device: String,
    },
    TokenRemove {
        device: String,
        token_id: u32,
        /// Enabled keyslots removed with this token (only it unlocks them).
        slots: Vec<u32>,
        /// Enabled keyslots kept because another token also references them.
        /// Each entry is (slot_id, other_token_ids).
        kept_slots: Vec<(u32, Vec<u32>)>,
    },
    Wipe {
        device: String,
    },
    EditLabel {
        device: String,
    },
    CrypttabEntry {
        original: Option<String>,
    },
    SettingsCrypttab,
    SettingsKeyDir,
    SettingsBackupDir,
    FormatPickFile {
        state: Box<FormatState>,
    },
    FormatOptions {
        state: Box<FormatState>,
        /// Advanced fields hidden by collapsing the section or by a version
        /// switch, kept so expanding again restores what was typed.
        parked: Vec<FormField>,
    },
    FormatPost {
        options: FormatOptions,
        target: crate::app::format::FormatTarget,
    },
    /// Volumes `a`: pick a file container to add to the list.
    AddFilePick,
    /// After probing a picked file: add to crypttab, session only, or
    /// (when it has no header) format it.
    AddFileChoice {
        path: PathBuf,
        header: crate::model::HeaderProbe,
    },
    /// Add a picked file to crypttab (name/keyfile/options form).
    AddFileCrypttab,
}

#[derive(Debug, Clone)]
pub struct Form {
    pub title: String,
    pub fields: Vec<FormField>,
    pub focus: usize,
    pub purpose: FormPurpose,
    pub error: Option<String>,
    pub note: Option<String>,
    pub warnings: Vec<String>,
    /// Cursor position (in chars) inside the focused field.
    pub cursor: usize,
    /// Built-in file browser opened on the focused path field.
    pub picker: Option<Picker>,
    /// Set after a warning was shown; a second submit accepts it.
    pub warning_confirmed: bool,
    /// Key-source fields hidden by a source toggle, restored by label.
    /// `FormField`'s `Drop` zeroizes secret values.
    pub parked_fields: Vec<FormField>,
}

impl Form {
    pub fn new(title: impl Into<String>, purpose: FormPurpose, fields: Vec<FormField>) -> Self {
        let cursor = fields
            .first()
            .map(|field| field.value.chars().count())
            .unwrap_or(0);
        Self {
            title: title.into(),
            fields,
            focus: 0,
            purpose,
            error: None,
            note: None,
            warnings: Vec::new(),
            cursor,
            picker: None,
            warning_confirmed: false,
            parked_fields: Vec::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    pub fn value(&self, index: usize) -> &str {
        self.fields
            .get(index)
            .map(|field| field.value.as_str())
            .unwrap_or("")
    }

    pub fn value_by_label(&self, label: &str) -> &str {
        self.fields
            .iter()
            .find(|field| field.label == label)
            .map(|field| field.value.as_str())
            .unwrap_or("")
    }

    pub fn zeroize_secrets(&mut self) {
        for field in &mut self.fields {
            field.zeroize_value();
        }
        for field in &mut self.parked_fields {
            field.zeroize_value();
        }
    }
}

pub fn validate_crypttab_field(label: &str, value: &str, allow_empty: bool) -> Result<(), String> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(format!("{label} is required"));
    }
    if label == "name" && value.starts_with('#') {
        return Err("name must not start with '#' (crypttab would treat it as a comment)".into());
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!("{label} must not contain whitespace"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(())
}

pub fn parse_options_strict(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut options = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err("options must not contain empty tokens".into());
        }
        if token == "-" {
            return Err("options must not contain a bare '-' token".into());
        }
        if token.starts_with('-') {
            return Err(format!(
                "option '{token}' must not start with '-'; dash-prefixed options are not supported"
            ));
        }
        if token.chars().any(char::is_whitespace) {
            return Err(format!("option '{token}' must not contain whitespace"));
        }
        if token.chars().any(char::is_control) {
            return Err(format!(
                "option '{token}' must not contain control characters"
            ));
        }
        options.push(token.to_string());
    }
    Ok(options)
}

pub const SOURCE_PASSPHRASE: &str = "passphrase";
pub const SOURCE_KEY_FILE: &str = "key file";
pub const SOURCE_FIDO2: &str = "fido2";
pub const SOURCE_TPM2: &str = "tpm2";
pub const SOURCE_PKCS11: &str = "pkcs11";
pub const CREATE_KEYFILE_LABEL: &str = "create keyfile";
pub const CREATE_KEYFILE_NO: &str = "no";
pub const CREATE_KEYFILE_YES: &str = "yes";
pub const ADVANCED_OPTIONS_LABEL: &str = "advanced options";
pub const ADVANCED_OPTIONS_YES: &str = "yes";
pub const ADVANCED_PBKDF_LABEL: &str = "pbkdf";
pub const ADVANCED_TIME_LABEL: &str = "time cost (ms)";
pub const ADVANCED_MEMORY_LABEL: &str = "memory (KiB)";
pub const ADVANCED_THREADS_LABEL: &str = "parallel threads";
pub const ADVANCED_ITERATIONS_LABEL: &str = "PBKDF2 iterations";
pub const PBKDF_DEFAULT: &str = "default";
pub const PBKDF_ARGON2ID: &str = "argon2id";
pub const PBKDF_ARGON2I: &str = "argon2i";
pub const PBKDF_PBKDF2: &str = "pbkdf2";

pub const CRYPTTAB_COMMON_OPTIONS_NOTE: &str = "\
Commonly used options (comma-separated; not exhaustive):
luks, plain, swap, discard, readonly, noauto, nofail, _netdev
tries=3, timeout=30, keyfile-offset=0, keyfile-size=4096, key-slot=0
header=/path, x-systemd.device-timeout=30s";

/// Parse an optional numeric advanced field: empty is "cryptsetup default".
fn optional_number(form: &Form, label: &str) -> Result<Option<u64>, String> {
    let raw = form.value_by_label(label).trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let value = raw
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a number"))?;
    if value == 0 {
        return Err(format!("{label} must be greater than zero"));
    }
    Ok(Some(value))
}

type Argon2Numbers = (Option<u64>, Option<u64>, Option<u32>);

fn argon2_options(form: &Form) -> Result<Argon2Numbers, String> {
    let iter_time_ms = optional_number(form, ADVANCED_TIME_LABEL)?;
    let memory_kib = optional_number(form, ADVANCED_MEMORY_LABEL)?;
    let threads = optional_number(form, ADVANCED_THREADS_LABEL)?
        .map(u32::try_from)
        .transpose()
        .map_err(|_| format!("{ADVANCED_THREADS_LABEL} is too large"))?;
    Ok((iter_time_ms, memory_kib, threads))
}

/// Parse the shared advanced PBKDF fields into a keyslot target.
pub fn parse_pbkdf_fields(form: &Form) -> Result<crate::actions::KeySlotPbkdf, String> {
    if form.value_by_label(ADVANCED_OPTIONS_LABEL) != ADVANCED_OPTIONS_YES {
        return Ok(crate::actions::KeySlotPbkdf::Default { iter_time_ms: None });
    }
    match form.value_by_label(ADVANCED_PBKDF_LABEL) {
        PBKDF_ARGON2ID => {
            let (iter_time_ms, memory_kib, threads) = argon2_options(form)?;
            Ok(crate::actions::KeySlotPbkdf::Argon2id {
                iter_time_ms,
                memory_kib,
                threads,
            })
        }
        PBKDF_ARGON2I => {
            let (iter_time_ms, memory_kib, threads) = argon2_options(form)?;
            Ok(crate::actions::KeySlotPbkdf::Argon2i {
                iter_time_ms,
                memory_kib,
                threads,
            })
        }
        PBKDF_PBKDF2 => Ok(crate::actions::KeySlotPbkdf::Pbkdf2 {
            iterations: optional_number(form, ADVANCED_ITERATIONS_LABEL)?,
        }),
        PBKDF_DEFAULT => Ok(crate::actions::KeySlotPbkdf::Default {
            iter_time_ms: optional_number(form, ADVANCED_TIME_LABEL)?,
        }),
        _ => Ok(crate::actions::KeySlotPbkdf::Default { iter_time_ms: None }),
    }
}

/// Current and target KDF lines for the re-derive form, when that form is open.
pub fn convert_key_status_lines(form: &Form) -> Option<(String, String)> {
    let FormPurpose::ConvertKeyPbkdf { current, .. } = &form.purpose else {
        return None;
    };
    let current_text = current
        .as_ref()
        .map(crate::actions::describe_slot)
        .unwrap_or_else(|| "unknown".into());
    let target = if form.value_by_label("benchmark") != "no" {
        let target = crate::app::shared_target_unlock_secs().unwrap_or(2.0);
        format!("argon2id tuned for {target}s (cryptsetup benchmark)")
    } else {
        match parse_pbkdf_fields(form) {
            Ok(pbkdf) => crate::actions::describe_pbkdf(&pbkdf),
            Err(_) => "fix the advanced PBKDF values".to_string(),
        }
    };
    Some((
        format!("current: {current_text}"),
        format!("target : {target}"),
    ))
}

pub fn field_len(form: &Form) -> usize {
    form.fields
        .get(form.focus)
        .map(|field| field.value.chars().count())
        .unwrap_or(0)
}

pub fn edit_field(form: &mut Form, edit: impl FnOnce(&mut Vec<char>, &mut usize)) {
    let focus = form.focus;
    let mut cursor = form.cursor;
    if let Some(field) = form.fields.get_mut(focus) {
        let mut chars: Vec<char> = field.value.chars().collect();
        cursor = cursor.min(chars.len());
        edit(&mut chars, &mut cursor);
        let new_value: String = chars.iter().collect();
        let mut old = std::mem::take(&mut field.value);
        use zeroize::Zeroize;
        old.zeroize();
        chars.fill('\0');
        field.value = new_value;
    }
    form.cursor = cursor;
    form.warning_confirmed = false;
}

pub fn crypttab_create_keyfile_field() -> FormField {
    FormField::choice(
        CREATE_KEYFILE_LABEL,
        vec![CREATE_KEYFILE_NO.into(), CREATE_KEYFILE_YES.into()],
        0,
    )
}

pub fn safe_keyfile_stem(name: &str) -> String {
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

pub fn generated_keyfile_path_in(dir: &std::path::Path, name: &str) -> PathBuf {
    dir.join(format!("{}.key", safe_keyfile_stem(name)))
}

pub fn available_generated_keyfile_path_in(dir: &std::path::Path, name: &str) -> PathBuf {
    let first = generated_keyfile_path_in(dir, name);
    if !first.exists() {
        return first;
    }
    let stem = safe_keyfile_stem(name);
    for number in 1..1000 {
        let candidate = dir.join(format!("{stem}-{number}.key"));
        if !candidate.exists() {
            return candidate;
        }
    }
    first
}

pub fn keyfile_disabled(value: &str) -> bool {
    crate::model::is_disabled_keyfile(value.trim())
}

/// Thin wrapper: passphrase/key file only (no hardware). Kept for tests.
pub fn source_choice(label: impl Into<String>, selected: &str) -> FormField {
    crate::app::key_source::source_choice(
        label,
        selected,
        crate::app::key_source::KeySourceRole::Authorize,
        &crate::app::key_source::KeySourceCaps::passphrase_only(),
        crate::app::key_source::AuthorizeBackend::None,
    )
}

pub fn is_key_file_source(value: &str) -> bool {
    crate::app::key_source::is_key_file_source(value)
}

pub fn is_hardware_source(value: &str) -> bool {
    crate::app::key_source::is_hardware_source(value)
}

/// Thin wrapper: passphrase/key file only (no hardware). Kept for tests.
#[allow(clippy::too_many_arguments)]
pub fn push_source_fields(
    fields: &mut Vec<FormField>,
    source_label: &str,
    source: &str,
    pass_label: &str,
    file_label: &str,
    file_browse: Browse,
    browse_start: Option<std::path::PathBuf>,
    include_repeat: bool,
    repeat_label: &str,
) {
    crate::app::key_source::push_key_source(
        fields,
        source_label,
        source,
        pass_label,
        file_label,
        file_browse,
        browse_start,
        include_repeat,
        repeat_label,
        crate::app::key_source::KeySourceRole::Authorize,
        &crate::app::key_source::KeySourceCaps::passphrase_only(),
        crate::app::key_source::AuthorizeBackend::None,
        "",
    );
}

pub fn preserved_value(old: &[FormField], label: &str) -> Option<String> {
    old.iter()
        .find(|field| field.label == label)
        .map(|field| field.value.clone())
}

pub fn preserve_fields(new_fields: &mut [FormField], old_fields: &[FormField]) {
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

fn is_key_source_dependent_label(label: &str) -> bool {
    const BASE: &[&str] = &[
        "passphrase",
        "key file path",
        "fido2 device",
        "fido2 client pin",
        "fido2 pin",
        "fido2 user presence",
        "fido2 user verification",
        "tpm2 device",
        "tpm2 pcrs",
        "tpm2 pin",
        "tpm2 pin secret",
        "pkcs11 uri",
        "new passphrase",
        "repeat new passphrase",
        "new key file path",
    ];
    ["", "existing ", "current "].iter().any(|prefix| {
        label
            .strip_prefix(*prefix)
            .is_some_and(|rest| BASE.contains(&rest))
    })
}

/// Test convenience; production callers must pass `ctx.backup_dir`.
#[cfg(test)]
pub fn sync_key_form(form: &mut Form, keyfile_dir: &std::path::Path) {
    sync_key_form_with_backup_dir(
        form,
        keyfile_dir,
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        &crate::app::key_source::KeySourceCaps::all_supported(),
    );
}

#[cfg(test)]
pub fn sync_key_form_with_caps(
    form: &mut Form,
    keyfile_dir: &std::path::Path,
    caps: &crate::app::key_source::KeySourceCaps,
) {
    sync_key_form_with_backup_dir(
        form,
        keyfile_dir,
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
        caps,
    );
}

pub fn sync_key_form_with_backup_dir(
    form: &mut Form,
    keyfile_dir: &std::path::Path,
    backup_dir: &std::path::Path,
    caps: &crate::app::key_source::KeySourceCaps,
) {
    let mut old = form.fields.clone();
    old.append(&mut form.parked_fields);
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
            crate::app::key_source::push_key_source(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                crate::app::key_source::AuthorizeBackend::None,
                "",
            );
        }
        FormPurpose::AddKey { crypttab_entry, .. } => {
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
            let new_is_hardware = crate::app::key_source::is_hardware_source(new_source);
            let existing_backend = if new_is_hardware {
                crate::app::key_source::AuthorizeBackend::Cryptenroll
            } else {
                // luksAddKey accepts --token-only directly.
                crate::app::key_source::AuthorizeBackend::CryptsetupTokenOnly
            };
            crate::app::key_source::push_key_source(
                &mut fields,
                "existing source",
                existing_source,
                "existing passphrase",
                "existing key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                existing_backend,
                "existing ",
            );

            let (new_choices, new_disabled) = crate::app::key_source::source_choices_for(
                crate::app::key_source::KeySourceRole::NewKey,
                caps,
                crate::app::key_source::AuthorizeBackend::None,
            );
            let new_idx = new_choices
                .iter()
                .position(|choice| choice == new_source)
                .unwrap_or(0);
            fields.push(
                FormField::choice("new source", new_choices, new_idx)
                    .with_disabled_choices(new_disabled),
            );

            match new_source {
                SOURCE_KEY_FILE => {
                    let mut field =
                        FormField::text("new key file path", "").with_browse(Browse::SaveFile);
                    field = field.with_browse_start(keyfile_dir.to_path_buf());
                    fields.push(field);
                }
                SOURCE_FIDO2 => {
                    let device =
                        preserved_value(&old, "fido2 device").unwrap_or_else(|| "auto".into());
                    let client_pin =
                        preserved_value(&old, "fido2 client pin").unwrap_or_else(|| "no".into());
                    let presence = preserved_value(&old, "fido2 user presence")
                        .unwrap_or_else(|| "yes".into());
                    let verification = preserved_value(&old, "fido2 user verification")
                        .unwrap_or_else(|| "no".into());
                    let mut dev = FormField::text("fido2 device", device);
                    dev = dev.with_placeholder("/dev/hidrawN or auto");
                    fields.push(dev);
                    fields.push(FormField::choice(
                        "fido2 client pin",
                        vec!["no".into(), "yes".into()],
                        if client_pin == "yes" { 1 } else { 0 },
                    ));
                    if client_pin == "yes" {
                        fields.push(FormField::secret("fido2 pin"));
                    }
                    fields.push(FormField::choice(
                        "fido2 user presence",
                        vec!["yes".into(), "no".into()],
                        if presence == "no" { 1 } else { 0 },
                    ));
                    fields.push(FormField::choice(
                        "fido2 user verification",
                        vec!["no".into(), "yes".into()],
                        if verification == "yes" { 1 } else { 0 },
                    ));
                }
                SOURCE_TPM2 => {
                    let device =
                        preserved_value(&old, "tpm2 device").unwrap_or_else(|| "auto".into());
                    let pcrs = preserved_value(&old, "tpm2 pcrs").unwrap_or_else(|| "7".into());
                    let pin = preserved_value(&old, "tpm2 pin").unwrap_or_else(|| "no".into());
                    let mut dev = FormField::text("tpm2 device", device);
                    dev = dev.with_placeholder("/dev/tpmrmN or auto");
                    fields.push(dev);
                    let mut pcrs_field = FormField::text("tpm2 pcrs", pcrs);
                    pcrs_field = pcrs_field.with_placeholder("7");
                    fields.push(pcrs_field);
                    fields.push(FormField::choice(
                        "tpm2 pin",
                        vec!["no".into(), "yes".into()],
                        if pin == "yes" { 1 } else { 0 },
                    ));
                    if pin == "yes" {
                        fields.push(FormField::secret("tpm2 pin secret"));
                    }
                }
                SOURCE_PKCS11 => {
                    let uri = preserved_value(&old, "pkcs11 uri").unwrap_or_default();
                    let mut uri_field = FormField::text("pkcs11 uri", uri);
                    uri_field = uri_field.with_placeholder("pkcs11:...");
                    fields.push(uri_field);
                }
                _ => {
                    fields.push(FormField::secret("new passphrase"));
                    fields.push(FormField::secret("repeat new passphrase"));
                }
            }

            let is_hardware = crate::app::key_source::is_hardware_source(new_source);
            if is_hardware {
                form.note = Some(
                    "systemd-cryptenroll creates the keyslot and token; slot and PBKDF are managed by systemd.".into(),
                );
                if crypttab_entry.is_some() {
                    let update = preserved_value(&old, "update crypttab entry")
                        .unwrap_or_else(|| "yes".into());
                    fields.push(FormField::choice(
                        "update crypttab entry",
                        vec!["yes".into(), "no".into()],
                        if update == "no" { 1 } else { 0 },
                    ));
                }
            } else {
                form.note = None;
                let slot = preserved_value(&old, "slot (empty = next)").unwrap_or_default();
                if push_advanced_toggle(&mut fields, &old) {
                    fields
                        .push(FormField::text("slot (empty = next)", slot).with_group("advanced"));
                    push_pbkdf_params(&mut fields, &old);
                }
            }
        }
        FormPurpose::RemoveKey {
            device, token_ids, ..
        } => {
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            let backend = if token_ids.is_empty() {
                crate::app::key_source::AuthorizeBackend::WipeSlot
            } else {
                crate::app::key_source::AuthorizeBackend::Unsupported(
                    "Hardware authorization is not available when removing a slot that also removes its token(s); use a passphrase or key file.",
                )
            };
            crate::app::key_source::push_key_source(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                backend,
                "",
            );
            if !token_ids.is_empty() {
                let name = device.rsplit('/').next().unwrap_or(device);
                let backup = preserved_value(&old, "header backup path").unwrap_or_else(|| {
                    crate::actions::available_header_backup_path(
                        &crate::paths::header_backup_path_tagged(
                            backup_dir,
                            name,
                            "pre-token-remove",
                        ),
                    )
                    .to_string_lossy()
                    .into_owned()
                });
                fields.push(
                    FormField::text("header backup path", backup).with_browse(Browse::SaveFile),
                );
            }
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
            let new_is_hardware = crate::app::key_source::is_hardware_source(new_source);
            let current_backend = if new_is_hardware {
                crate::app::key_source::AuthorizeBackend::Cryptenroll
            } else {
                crate::app::key_source::AuthorizeBackend::None
            };
            crate::app::key_source::push_key_source(
                &mut fields,
                "current source",
                current_source,
                "current passphrase",
                "current key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                current_backend,
                "current ",
            );

            let (new_choices, new_disabled) = crate::app::key_source::source_choices_for(
                crate::app::key_source::KeySourceRole::NewKey,
                caps,
                crate::app::key_source::AuthorizeBackend::None,
            );
            let new_idx = new_choices
                .iter()
                .position(|choice| choice == new_source)
                .unwrap_or(0);
            fields.push(
                FormField::choice("new source", new_choices, new_idx)
                    .with_disabled_choices(new_disabled),
            );

            match new_source {
                SOURCE_KEY_FILE => {
                    let mut field =
                        FormField::text("new key file path", "").with_browse(Browse::SaveFile);
                    field = field.with_browse_start(keyfile_dir.to_path_buf());
                    fields.push(field);
                }
                SOURCE_FIDO2 => {
                    let device =
                        preserved_value(&old, "fido2 device").unwrap_or_else(|| "auto".into());
                    let client_pin =
                        preserved_value(&old, "fido2 client pin").unwrap_or_else(|| "no".into());
                    let presence = preserved_value(&old, "fido2 user presence")
                        .unwrap_or_else(|| "yes".into());
                    let verification = preserved_value(&old, "fido2 user verification")
                        .unwrap_or_else(|| "no".into());
                    let mut dev = FormField::text("fido2 device", device);
                    dev = dev.with_placeholder("/dev/hidrawN or auto");
                    fields.push(dev);
                    fields.push(FormField::choice(
                        "fido2 client pin",
                        vec!["no".into(), "yes".into()],
                        if client_pin == "yes" { 1 } else { 0 },
                    ));
                    if client_pin == "yes" {
                        fields.push(FormField::secret("fido2 pin"));
                    }
                    fields.push(FormField::choice(
                        "fido2 user presence",
                        vec!["yes".into(), "no".into()],
                        if presence == "no" { 1 } else { 0 },
                    ));
                    fields.push(FormField::choice(
                        "fido2 user verification",
                        vec!["no".into(), "yes".into()],
                        if verification == "yes" { 1 } else { 0 },
                    ));
                }
                SOURCE_TPM2 => {
                    let device =
                        preserved_value(&old, "tpm2 device").unwrap_or_else(|| "auto".into());
                    let pcrs = preserved_value(&old, "tpm2 pcrs").unwrap_or_else(|| "7".into());
                    let pin = preserved_value(&old, "tpm2 pin").unwrap_or_else(|| "no".into());
                    let mut dev = FormField::text("tpm2 device", device);
                    dev = dev.with_placeholder("/dev/tpmrmN or auto");
                    fields.push(dev);
                    let mut pcrs_field = FormField::text("tpm2 pcrs", pcrs);
                    pcrs_field = pcrs_field.with_placeholder("7");
                    fields.push(pcrs_field);
                    fields.push(FormField::choice(
                        "tpm2 pin",
                        vec!["no".into(), "yes".into()],
                        if pin == "yes" { 1 } else { 0 },
                    ));
                    if pin == "yes" {
                        fields.push(FormField::secret("tpm2 pin secret"));
                    }
                }
                SOURCE_PKCS11 => {
                    let uri = preserved_value(&old, "pkcs11 uri").unwrap_or_default();
                    let mut uri_field = FormField::text("pkcs11 uri", uri);
                    uri_field = uri_field.with_placeholder("pkcs11:...");
                    fields.push(uri_field);
                }
                _ => {
                    fields.push(FormField::secret("new passphrase"));
                    fields.push(FormField::secret("repeat new passphrase"));
                }
            }

            let slot = preserved_value(&old, "slot (empty = auto)")
                .or_else(|| preserved_value(&old, "slot to replace (empty = enroll only)"))
                .unwrap_or_default();
            if new_is_hardware {
                form.note = Some(
                    "Enrolls a new hardware token. A non-empty slot is the old slot that can be wiped after the new token is verified."
                        .into(),
                );
                let update =
                    preserved_value(&old, "update crypttab entry").unwrap_or_else(|| "yes".into());
                fields.push(FormField::choice(
                    "update crypttab entry",
                    vec!["yes".into(), "no".into()],
                    if update == "no" { 1 } else { 0 },
                ));
            } else {
                form.note =
                    Some("Uses luksChangeKey; slot and PBKDF are managed by cryptsetup.".into());
            }
            fields.push(FormField::text("slot (empty = auto)", slot));
        }
        FormPurpose::ChangePassphrase { .. } => {
            let old_pw = preserved_value(&old, "old password").unwrap_or_default();
            let new_pw = preserved_value(&old, "new password").unwrap_or_default();
            let repeat = preserved_value(&old, "repeat new password").unwrap_or_default();
            let mut f1 = FormField::secret("old password");
            f1.value = old_pw;
            let mut f2 = FormField::secret("new password");
            f2.value = new_pw;
            let mut f3 = FormField::secret("repeat new password");
            f3.value = repeat;
            fields.push(f1);
            fields.push(f2);
            fields.push(f3);
        }
        FormPurpose::ConvertToLuks2 { device } => {
            let backup = preserved_value(&old, "header backup path").unwrap_or_else(|| {
                let name = device.rsplit('/').next().unwrap_or(device);
                crate::actions::available_header_backup_path(
                    &crate::paths::header_backup_path_tagged(backup_dir, name, "pre-convert"),
                )
                .to_string_lossy()
                .into_owned()
            });
            fields
                .push(FormField::text("header backup path", backup).with_browse(Browse::SaveFile));
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            crate::app::key_source::push_key_source(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                crate::app::key_source::AuthorizeBackend::None,
                "",
            );
        }
        FormPurpose::ConvertKeyPbkdf { device, .. } => {
            let backup = preserved_value(&old, "header backup path").unwrap_or_else(|| {
                let name = device.rsplit('/').next().unwrap_or(device);
                crate::actions::available_header_backup_path(
                    &crate::paths::header_backup_path_tagged(backup_dir, name, "pre-pbkdf"),
                )
                .to_string_lossy()
                .into_owned()
            });
            fields
                .push(FormField::text("header backup path", backup).with_browse(Browse::SaveFile));
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            crate::app::key_source::push_key_source(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                crate::app::key_source::AuthorizeBackend::None,
                "",
            );
            let benchmark = old
                .iter()
                .find(|field| field.label == "benchmark")
                .map(|field| field.value.clone())
                .unwrap_or_else(|| "yes".into());
            fields.push(FormField::choice(
                "benchmark",
                vec!["yes".into(), "no".into()],
                if benchmark == "no" { 1 } else { 0 },
            ));
            if push_advanced_toggle(&mut fields, &old) {
                push_pbkdf_params(&mut fields, &old);
            }
        }
        FormPurpose::HeaderRepair { device } => {
            let backup = preserved_value(&old, "header backup path").unwrap_or_else(|| {
                let name = device.rsplit('/').next().unwrap_or(device);
                crate::actions::available_header_backup_path(
                    &crate::paths::header_backup_path_tagged(backup_dir, name, "pre-repair"),
                )
                .to_string_lossy()
                .into_owned()
            });
            fields
                .push(FormField::text("header backup path", backup).with_browse(Browse::SaveFile));
            fields.push(FormField::text(
                "type the device name or path to confirm",
                preserved_value(&old, "type the device name or path to confirm")
                    .unwrap_or_default(),
            ));
        }
        FormPurpose::TokenExport { device, token_id } => {
            let name = device.rsplit('/').next().unwrap_or(device);
            let default = crate::actions::available_header_backup_path(
                &crate::paths::token_export_path(backup_dir, name, *token_id),
            )
            .to_string_lossy()
            .into_owned();
            let output = preserved_value(&old, "output path").unwrap_or(default);
            fields.push(FormField::text("output path", output).with_browse(Browse::SaveFile));
        }
        FormPurpose::TokenImport { .. } => {
            let path = preserved_value(&old, "json file").unwrap_or_default();
            fields.push(
                FormField::text("json file", path)
                    .with_browse(Browse::OpenFile)
                    .with_browse_start(crate::paths::token_export_dir(backup_dir)),
            );
        }
        FormPurpose::TokenRemove {
            device,
            token_id,
            slots,
            ..
        } => {
            let name = device.rsplit('/').next().unwrap_or(device);
            let backup = preserved_value(&old, "header backup path").unwrap_or_else(|| {
                crate::actions::available_header_backup_path(
                    &crate::paths::header_backup_path_tagged(backup_dir, name, "pre-token"),
                )
                .to_string_lossy()
                .into_owned()
            });
            fields
                .push(FormField::text("header backup path", backup).with_browse(Browse::SaveFile));
            if !slots.is_empty() {
                let source = old
                    .iter()
                    .find(|field| field.label == "source")
                    .map(|field| field.value.as_str())
                    .unwrap_or(SOURCE_PASSPHRASE);
                crate::app::key_source::push_key_source(
                    &mut fields,
                    "source",
                    source,
                    "passphrase",
                    "key file path",
                    Browse::OpenFile,
                    Some(keyfile_dir.to_path_buf()),
                    false,
                    "",
                    crate::app::key_source::KeySourceRole::Authorize,
                    caps,
                    crate::app::key_source::AuthorizeBackend::WipeSlot,
                    "",
                );
            } else {
                fields.push(
                    FormField::text(
                        "confirmation",
                        preserved_value(&old, "confirmation").unwrap_or_default(),
                    )
                    .with_placeholder(format!("REMOVE TOKEN {token_id}")),
                );
            }
        }
        FormPurpose::TestKey { .. } => {
            let source = old
                .iter()
                .find(|field| field.label == "source")
                .map(|field| field.value.as_str())
                .unwrap_or(SOURCE_PASSPHRASE);
            crate::app::key_source::push_key_source(
                &mut fields,
                "source",
                source,
                "passphrase",
                "key file path",
                Browse::OpenFile,
                Some(keyfile_dir.to_path_buf()),
                false,
                "",
                crate::app::key_source::KeySourceRole::Authorize,
                caps,
                crate::app::key_source::AuthorizeBackend::CryptsetupTokenOnly,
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
                .with_browse(Browse::OpenFile)
                .with_browse_start(keyfile_dir.to_path_buf()),
            );
            fields.push(FormField::text(
                "options",
                preserved_value(&old, "options").unwrap_or_default(),
            ));
            if crypttab_create_keyfile {
                let existing_source = preserved_value(&old, "existing source")
                    .unwrap_or_else(|| SOURCE_PASSPHRASE.to_string());
                crate::app::key_source::push_key_source(
                    &mut fields,
                    "existing source",
                    &existing_source,
                    "existing passphrase",
                    "existing key file path",
                    Browse::OpenFile,
                    Some(keyfile_dir.to_path_buf()),
                    false,
                    "",
                    crate::app::key_source::KeySourceRole::Authorize,
                    caps,
                    crate::app::key_source::AuthorizeBackend::CryptsetupTokenOnly,
                    "existing ",
                );
            }
        }
        _ => return,
    }
    preserve_fields(&mut fields, &old);
    let new_labels: Vec<String> = fields.iter().map(|f| f.label.clone()).collect();
    for field in old.iter().cloned() {
        if !new_labels.contains(&field.label) && is_key_source_dependent_label(&field.label) {
            // Keep only the newest value for a label.
            form.parked_fields
                .retain(|parked| parked.label != field.label);
            form.parked_fields.push(field);
        }
    }
    // Keep focus on a field with the same label if possible; otherwise clamp.
    let focused_label = old.get(form.focus).map(|field| field.label.clone());
    form.fields = fields;
    form.warnings.clear();
    let has_source = matches!(
        form.purpose,
        FormPurpose::AddKey { .. }
            | FormPurpose::RemoveKey { .. }
            | FormPurpose::ChangeKey { .. }
            | FormPurpose::TestKey { .. }
            | FormPurpose::ConvertToLuks2 { .. }
            | FormPurpose::Unlock { .. }
    );
    if has_source {
        for (kind, configured, header_has) in [
            ("fido2", caps.crypttab_fido2, caps.header_fido2),
            ("tpm2", caps.crypttab_tpm2, caps.header_tpm2),
        ] {
            if configured && !header_has {
                form.warnings.push(format!(
                    "crypttab configures a {kind} token, but the LUKS header has none; the header is authoritative."
                ));
            } else if !configured && header_has {
                form.warnings.push(format!(
                    "the LUKS header has a {kind} token, but crypttab does not configure it."
                ));
            }
        }
    }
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
            field.value = available_generated_keyfile_path_in(keyfile_dir, &name)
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

pub fn validate_new_passphrase(new: &str, repeat: &str) -> Result<(), &'static str> {
    if new.is_empty() {
        return Err("new passphrase must not be empty");
    }
    if new != repeat {
        return Err("new passphrase and repeat do not match");
    }
    Ok(())
}

pub fn secret_from_input(input: &str) -> anyhow::Result<SecretFile> {
    if input.is_empty() {
        bail!("secret must not be empty");
    }
    SecretFile::create(input.as_bytes())
}

pub fn apply_recommendation(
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

pub const FORMAT_KEY_SOURCE_FILE: &str = "key file";
pub const FORMAT_KEY_SOURCE_CREATE: &str = "create key file";
pub const FORMAT_KEY_SOURCE_PASSPHRASE: &str = "passphrase";
pub const FORMAT_PBKDF_RECOMMENDED: &str = "recommended";
pub const FORMAT_PBKDF_MANUAL: &str = "manual";

/// Labels of format fields that only appear in some form states (advanced
/// options expanded, or a specific key source selected). They are parked
/// when hidden so collapsing the section, switching the version, or
/// switching the key source away and back does not lose what was typed.
const FORMAT_PARKED_LABELS: [&str; 9] = [
    "memory (KiB)",
    "time cost (ms)",
    "parallel threads",
    "PBKDF2 iterations",
    "cipher",
    "key size (bits)",
    "subsystem",
    "key file",
    "new keyfile",
];

/// Convenience wrapper; production callers should pass `ctx.backup_dir`.
pub fn sync_format_form(form: &mut Form, keyfile_dir: &std::path::Path) {
    sync_format_form_with_backup_dir(
        form,
        keyfile_dir,
        std::path::Path::new(crate::paths::DEFAULT_BACKUP_DIR),
    );
}

/// Rebuild the format options fields after a choice changed.
pub fn sync_format_form_with_backup_dir(
    form: &mut Form,
    keyfile_dir: &std::path::Path,
    backup_dir: &std::path::Path,
) {
    let mut old = form.fields.clone();
    let (seed, mut parked) = match &mut form.purpose {
        FormPurpose::FormatOptions { state, parked } => {
            (Some(state.options.clone()), std::mem::take(parked))
        }
        _ => (None, Vec::new()),
    };
    let mut fields: Vec<FormField> = Vec::new();
    let version = old
        .iter()
        .find(|f| f.label == "version")
        .map(|f| f.value.as_str())
        .unwrap_or("LUKS2");
    let key_source = old
        .iter()
        .find(|f| f.label == "key source")
        .map(|f| f.value.as_str())
        .unwrap_or(FORMAT_KEY_SOURCE_FILE);
    let pbkdf_mode = old
        .iter()
        .find(|f| f.label == "pbkdf")
        .map(|f| f.value.as_str())
        .unwrap_or(FORMAT_PBKDF_MANUAL);
    let advanced = old
        .iter()
        .find(|f| f.label == "advanced options")
        .map(|f| f.value.as_str())
        .unwrap_or(CREATE_KEYFILE_NO);

    fields.push(FormField::choice(
        "version",
        vec!["LUKS2".into(), "LUKS1".into()],
        if version == "LUKS1" { 1 } else { 0 },
    ));
    fields.push(FormField::choice(
        "key source",
        vec![
            FORMAT_KEY_SOURCE_FILE.into(),
            FORMAT_KEY_SOURCE_CREATE.into(),
            FORMAT_KEY_SOURCE_PASSPHRASE.into(),
        ],
        match key_source {
            FORMAT_KEY_SOURCE_CREATE => 1,
            FORMAT_KEY_SOURCE_PASSPHRASE => 2,
            _ => 0,
        },
    ));
    match key_source {
        FORMAT_KEY_SOURCE_CREATE => {
            fields.push(
                FormField::text("new keyfile", "")
                    .with_browse(Browse::SaveFile)
                    .with_browse_start(keyfile_dir.to_path_buf()),
            );
        }
        FORMAT_KEY_SOURCE_PASSPHRASE => {
            fields.push(FormField::secret("passphrase"));
            fields.push(FormField::secret("repeat passphrase"));
        }
        _ => {
            fields.push(
                FormField::text("key file", "")
                    .with_browse(Browse::OpenFile)
                    .with_browse_start(keyfile_dir.to_path_buf()),
            );
        }
    }
    // New file containers ask for their size here; existing targets never
    // show (or resize by) this field.
    let pending_creation = match &form.purpose {
        FormPurpose::FormatOptions { state, .. } => matches!(
            &state.target,
            Some(crate::app::format::FormatTarget::File { path, exists: false, .. })
                if !path.as_os_str().is_empty()
        ),
        _ => false,
    };
    if pending_creation {
        fields.push(FormField::text("size", "1G").with_placeholder("container size"));
    }
    fields.push(
        FormField::text("detached header (optional)", "")
            .with_browse(Browse::SaveFile)
            .with_browse_start(crate::paths::header_backup_dir(backup_dir))
            .with_placeholder("(on-device header)"),
    );
    fields.push(FormField::choice(
        "pbkdf",
        vec![FORMAT_PBKDF_RECOMMENDED.into(), FORMAT_PBKDF_MANUAL.into()],
        if pbkdf_mode == FORMAT_PBKDF_MANUAL {
            1
        } else {
            0
        },
    ));
    if version != "LUKS1" {
        fields.push(FormField::text("label", "").with_placeholder("(no label)"));
    }
    fields.push(FormField::choice(
        "advanced options",
        vec![CREATE_KEYFILE_NO.into(), ADVANCED_OPTIONS_YES.into()],
        if advanced == ADVANCED_OPTIONS_YES {
            1
        } else {
            0
        },
    ));

    if advanced == ADVANCED_OPTIONS_YES {
        let seed = seed.as_ref();
        if version != "LUKS1" {
            let (memory, time, threads) = match seed.map(|s| &s.pbkdf) {
                Some(FormatPbkdf::Argon2id {
                    memory_kib,
                    iter_time_ms,
                    threads,
                }) => (
                    memory_kib.to_string(),
                    iter_time_ms.to_string(),
                    threads.to_string(),
                ),
                _ => ("1048576".into(), "2000".into(), "4".into()),
            };
            fields.push(FormField::text("memory (KiB)", memory));
            fields.push(FormField::text("time cost (ms)", time));
            fields.push(FormField::text("parallel threads", threads));
        } else {
            let iterations = match seed.map(|s| &s.pbkdf) {
                Some(FormatPbkdf::Pbkdf2 { iterations }) => iterations.to_string(),
                _ => "100000".into(),
            };
            fields.push(FormField::text("PBKDF2 iterations", iterations));
        }
        let cipher = seed
            .map(|s| s.cipher.clone())
            .unwrap_or_else(|| "aes-xts-plain64".into());
        let key_size = seed
            .map(|s| s.key_size.to_string())
            .unwrap_or_else(|| "512".into());
        fields.push(FormField::text("cipher", cipher));
        fields.push(FormField::text("key size (bits)", key_size));
        if version != "LUKS1" {
            let subsystem = seed.and_then(|s| s.subsystem.clone()).unwrap_or_default();
            fields.push(FormField::text("subsystem", subsystem).with_placeholder("(no subsystem)"));
        }
    }

    // Park values that are hidden now, then restore typed values:
    // the fields visible before this rebuild win over the ones parked earlier.
    for field in &old {
        if FORMAT_PARKED_LABELS.contains(&field.label.as_str())
            && !fields.iter().any(|new| new.label == field.label)
        {
            match parked.iter_mut().find(|p| p.label == field.label) {
                Some(existing) => *existing = field.clone(),
                None => parked.push(field.clone()),
            }
        }
    }
    preserve_fields(&mut fields, &parked);
    preserve_fields(&mut fields, &old);
    parked.retain(|p| !fields.iter().any(|f| f.label == p.label));
    for field in &mut old {
        field.zeroize_value();
    }
    let focused_label = old.get(form.focus).map(|field| field.label.clone());
    form.fields = fields;
    if let FormPurpose::FormatOptions { parked: slot, .. } = &mut form.purpose {
        *slot = parked;
    }
    // Keep focus on the same labelled field when it survives the rebuild
    // (e.g. a version toggle while focused on `cipher`), else clamp.
    match focused_label.and_then(|label| form.fields.iter().position(|field| field.label == label))
    {
        Some(index) => form.focus = index,
        None => {
            if form.focus >= form.fields.len() {
                form.focus = form.fields.len().saturating_sub(1);
            }
        }
    }
    form.cursor = form
        .fields
        .get(form.focus)
        .map(|f| f.value.chars().count())
        .unwrap_or(0);
}

/// Append the shared "advanced PBKDF" toggle, selector and parameter fields.
fn advanced_enabled(old: &[FormField]) -> bool {
    old.iter()
        .find(|field| field.label == ADVANCED_OPTIONS_LABEL)
        .is_some_and(|field| field.value == ADVANCED_OPTIONS_YES)
}

fn push_advanced_toggle(fields: &mut Vec<FormField>, old: &[FormField]) -> bool {
    let advanced = advanced_enabled(old);
    fields.push(FormField::choice(
        ADVANCED_OPTIONS_LABEL,
        vec![CREATE_KEYFILE_NO.into(), ADVANCED_OPTIONS_YES.into()],
        usize::from(advanced),
    ));
    advanced
}

fn push_pbkdf_params(fields: &mut Vec<FormField>, old: &[FormField]) {
    let pbkdf = old
        .iter()
        .find(|field| field.label == ADVANCED_PBKDF_LABEL)
        .map(|field| field.value.as_str())
        .unwrap_or(PBKDF_DEFAULT);
    fields.push(
        FormField::choice(
            ADVANCED_PBKDF_LABEL,
            vec![
                PBKDF_DEFAULT.into(),
                PBKDF_ARGON2ID.into(),
                PBKDF_ARGON2I.into(),
                PBKDF_PBKDF2.into(),
            ],
            0,
        )
        .with_group("advanced"),
    );
    match pbkdf {
        PBKDF_DEFAULT => fields.push(
            FormField::text(ADVANCED_TIME_LABEL, "")
                .with_placeholder("cryptsetup default")
                .with_group("advanced"),
        ),
        PBKDF_ARGON2ID | PBKDF_ARGON2I => {
            for label in [
                ADVANCED_TIME_LABEL,
                ADVANCED_MEMORY_LABEL,
                ADVANCED_THREADS_LABEL,
            ] {
                fields.push(
                    FormField::text(label, "")
                        .with_placeholder("cryptsetup default")
                        .with_group("advanced"),
                );
            }
        }
        PBKDF_PBKDF2 => fields.push(
            FormField::text(ADVANCED_ITERATIONS_LABEL, "")
                .with_placeholder("cryptsetup default")
                .with_group("advanced"),
        ),
        _ => {}
    }
}
