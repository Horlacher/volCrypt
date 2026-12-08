use super::FormatState;
use crate::picker::{Browse, Picker};

#[derive(Clone)]
pub struct FormField {
    pub label: String,
    pub value: String,
    pub secret: bool,
    /// When set, the field cycles through these choices instead of accepting free text.
    pub choices: Option<Vec<String>>,
    /// When set, the field value can be picked with the built-in file browser.
    pub browse: Browse,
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
            .field("browse", &self.browse)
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
            browse: Browse::None,
        }
    }
    pub fn secret(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: String::new(),
            secret: true,
            choices: None,
            browse: Browse::None,
        }
    }
    pub fn choice(label: impl Into<String>, choices: Vec<String>, selected: usize) -> Self {
        let value = choices.get(selected).cloned().unwrap_or_default();
        Self {
            label: label.into(),
            value,
            secret: false,
            choices: Some(choices),
            browse: Browse::None,
        }
    }
    /// Allow the built-in picker to fill this field.
    pub fn with_browse(mut self, browse: Browse) -> Self {
        self.browse = browse;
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
        let next = if forward {
            (current + 1) % choices.len()
        } else if current == 0 {
            choices.len() - 1
        } else {
            current - 1
        };
        self.set_value(choices[next].clone());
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
    Unlock { target: String },
    AddKey { device: String },
    RemoveKey { device: String, slot: u32 },
    ChangeKey { device: String },
    TestKey { device: String, slot: Option<u32> },
    HeaderBackup { device: String },
    HeaderRestore { device: String },
    Wipe { device: String },
    EditLabel { device: String },
    CrypttabEntry { original: Option<String> },
    SettingsCrypttab,
    FormatKeyfile { state: Box<FormatState> },
    FormatLabels { state: Box<FormatState> },
}

#[derive(Debug, Clone)]
pub struct Form {
    pub title: String,
    pub fields: Vec<FormField>,
    pub focus: usize,
    pub purpose: FormPurpose,
    pub error: Option<String>,
    pub note: Option<String>,
    /// Cursor position (in chars) inside the focused field.
    pub cursor: usize,
    /// Built-in file browser opened on the focused path field.
    pub picker: Option<Picker>,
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
            cursor,
            picker: None,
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
    }
}

pub fn validate_crypttab_field(label: &str, value: &str, allow_empty: bool) -> Result<(), String> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(format!("{label} is required"));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!("{label} must not contain whitespace"));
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
        if token.chars().any(char::is_whitespace) {
            return Err(format!("option '{token}' must not contain whitespace"));
        }
        options.push(token.to_string());
    }
    Ok(options)
}
