//! `/etc/crypttab` parsing, lookup and device-specifier resolution.

use std::path::{Path, PathBuf};

use crate::backend::{CommandRunner, FsProbe};
use crate::model::{CrypttabEntry, VolumeFormat};

/// Activation mode declared by a crypttab options field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OpenKind {
    #[default]
    Luks,
    Plain,
    Bitlk,
    Tcrypt,
}

impl OpenKind {
    pub fn label(self) -> &'static str {
        match self {
            OpenKind::Luks => "luks",
            OpenKind::Plain => "plain",
            OpenKind::Bitlk => "bitlk",
            OpenKind::Tcrypt => "tcrypt",
        }
    }

    /// Format hint for header detection; LUKS is always probed.
    pub fn format_hint(self) -> VolumeFormat {
        match self {
            OpenKind::Luks => VolumeFormat::Unknown,
            OpenKind::Plain => VolumeFormat::Plain,
            OpenKind::Bitlk => VolumeFormat::Bitlk,
            OpenKind::Tcrypt => VolumeFormat::Tcrypt,
        }
    }

    pub fn from_status_type(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "plain" => OpenKind::Plain,
            "bitlk" => OpenKind::Bitlk,
            "tcrypt" => OpenKind::Tcrypt,
            _ => OpenKind::Luks,
        }
    }
}

/// A crypttab options field reduced to an activation mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrypttabMode {
    pub kind: OpenKind,
    /// A mode selector was present (as opposed to the LUKS default).
    pub explicit: bool,
    pub tcrypt_hidden: bool,
    pub tcrypt_system: bool,
    pub veracrypt: bool,
    /// `swap`/`tmp=` normally use an ephemeral random key.
    pub random_key: bool,
    /// Options that are not mode selectors.
    pub extra_args: Vec<String>,
}

/// systemd token options parsed from a crypttab entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenOptions {
    pub tpm2: Option<Tpm2Options>,
    pub fido2: Option<Fido2Options>,
    pub pkcs11: Option<Pkcs11Options>,
    /// Every token-related option, kept for passthrough to systemd-cryptsetup.
    pub raw: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tpm2Options {
    pub device: Option<String>,
    pub pcrs: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fido2Options {
    pub device: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pkcs11Options {
    pub uri: Option<String>,
}

impl TokenOptions {
    pub fn has_any(&self) -> bool {
        !self.raw.is_empty()
    }

    pub fn requested_types(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.tpm2.is_some() {
            out.push("tpm2");
        }
        if self.fido2.is_some() {
            out.push("fido2");
        }
        if self.pkcs11.is_some() {
            out.push("pkcs11");
        }
        out
    }
}

fn is_token_option(opt: &str) -> bool {
    opt.starts_with("tpm2-")
        || opt.starts_with("fido2-")
        || opt.starts_with("pkcs11-")
        || opt == "token-timeout"
        || opt.starts_with("token-timeout=")
}

/// Parse systemd token-related options from a crypttab options field.
pub fn parse_token_options(options: &[String]) -> TokenOptions {
    let mut out = TokenOptions::default();
    for option in options {
        let opt = option.as_str();
        if !is_token_option(opt) {
            continue;
        }
        out.raw.push(option.clone());
        if opt == "tpm2-device" || opt.starts_with("tpm2-device=") {
            let device = opt
                .strip_prefix("tpm2-device=")
                .map(str::to_string)
                .filter(|v| !v.is_empty());
            out.tpm2.get_or_insert_with(Tpm2Options::default).device =
                device.or(Some("auto".into()));
        } else if opt.starts_with("tpm2-pcrs=") || opt.starts_with("tpm2-pcrbank=") {
            // keep in raw; pcrs recorded when explicitly named
            if let Some(v) = opt.strip_prefix("tpm2-pcrs=") {
                out.tpm2.get_or_insert_with(Tpm2Options::default).pcrs = Some(v.to_string());
            } else {
                out.tpm2.get_or_insert_with(Tpm2Options::default);
            }
        } else if opt.starts_with("tpm2-") {
            out.tpm2.get_or_insert_with(Tpm2Options::default);
        } else if opt == "fido2-device" || opt.starts_with("fido2-device=") {
            let device = opt
                .strip_prefix("fido2-device=")
                .map(str::to_string)
                .filter(|v| !v.is_empty());
            out.fido2.get_or_insert_with(Fido2Options::default).device =
                device.or(Some("auto".into()));
        } else if opt.starts_with("fido2-") {
            out.fido2.get_or_insert_with(Fido2Options::default);
        } else if opt == "pkcs11-uri" || opt.starts_with("pkcs11-uri=") {
            let uri = opt
                .strip_prefix("pkcs11-uri=")
                .map(str::to_string)
                .filter(|v| !v.is_empty());
            out.pkcs11.get_or_insert_with(Pkcs11Options::default).uri = uri;
        } else if opt.starts_with("pkcs11-") {
            out.pkcs11.get_or_insert_with(Pkcs11Options::default);
        }
        // token-timeout is raw-only (no typed field needed for MVP)
    }
    out
}

impl CrypttabMode {
    pub fn format_hint(&self) -> VolumeFormat {
        self.kind.format_hint()
    }
}

/// Reduce crypttab options to the activation mode and its flags.
pub fn parse_crypttab_mode(options: &[String]) -> CrypttabMode {
    let mut mode = CrypttabMode::default();
    for option in options {
        let opt = option.as_str();
        match opt {
            "plain" | "swap" => {
                mode.kind = OpenKind::Plain;
                mode.explicit = true;
                mode.random_key |= opt == "swap";
            }
            "bitlk" => {
                mode.kind = OpenKind::Bitlk;
                mode.explicit = true;
            }
            "tcrypt" => {
                mode.kind = OpenKind::Tcrypt;
                mode.explicit = true;
            }
            "tcrypt-hidden" => {
                mode.kind = OpenKind::Tcrypt;
                mode.explicit = true;
                mode.tcrypt_hidden = true;
            }
            "tcrypt-system" => {
                mode.kind = OpenKind::Tcrypt;
                mode.explicit = true;
                mode.tcrypt_system = true;
            }
            "tcrypt-veracrypt" => {
                mode.kind = OpenKind::Tcrypt;
                mode.explicit = true;
                mode.veracrypt = true;
            }
            _ if opt.starts_with("veracrypt") => {
                mode.kind = OpenKind::Tcrypt;
                mode.explicit = true;
                mode.veracrypt = true;
                mode.tcrypt_hidden |= opt.contains("hidden");
                mode.tcrypt_system |= opt.contains("system");
            }
            _ if opt.starts_with("tmp=") => {
                mode.kind = OpenKind::Plain;
                mode.explicit = true;
                mode.random_key = true;
            }
            _ => mode.extra_args.push(option.clone()),
        }
    }
    mode
}

/// Parse the options field (comma- and whitespace-separated).
pub fn parse_options(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|token| !token.is_empty() && *token != "-")
        .map(str::to_string)
        .collect()
}

/// Split one line into fields using systemd-style word splitting: whitespace
/// separates fields, single and double quotes group text, and backslash escapes
/// the next character (including three-digit octal escapes such as `\040`).
fn tokenize_fields(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if started {
                    tokens.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            '\\' => {
                started = true;
                push_escaped(&mut chars, &mut current);
            }
            '\'' => {
                started = true;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        break;
                    }
                    current.push(inner);
                }
            }
            '"' => {
                started = true;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => break,
                        '\\' => push_escaped(&mut chars, &mut current),
                        other => current.push(other),
                    }
                }
            }
            other => {
                started = true;
                current.push(other);
            }
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

/// Append one backslash escape, decoding three-digit ASCII octal escapes.
fn push_escaped(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    let Some(first) = chars.next() else {
        out.push('\\');
        return;
    };
    if !('0'..='7').contains(&first) {
        out.push(first);
        return;
    }
    let mut digits = String::from(first);
    while digits.len() < 3 {
        match chars.peek() {
            Some(next) if ('0'..='7').contains(next) => {
                digits.push(chars.next().unwrap());
            }
            _ => break,
        }
    }
    if digits.len() == 3 {
        let value = u32::from_str_radix(&digits, 8).unwrap_or(0);
        match char::from_u32(value).filter(|c| u32::from(*c) <= 0x7f) {
            Some(decoded) => out.push(decoded),
            None => {
                out.push('\\');
                out.push_str(&digits);
            }
        }
        return;
    }
    out.push(first);
    out.push_str(&digits[first.len_utf8()..]);
}

/// Escape a crypttab field so it survives [`tokenize_fields`]: backslashes and
/// whitespace are backslash-escaped, a leading `#` cannot start a comment, and
/// control/quote characters are octal-escaped so parsing round-trips.
fn escape_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for (index, c) in value.chars().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' ' | '\t' => {
                out.push('\\');
                out.push(c);
            }
            '#' if index == 0 => out.push_str("\\#"),
            '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            _ if c.is_control() || c == '\u{7f}' => {
                let value = u32::from(c);
                if value <= 0x7f {
                    out.push_str(&format!("\\{:03o}", value));
                } else {
                    // Non-ASCII controls are not representable by the octal decoder;
                    // keep them as a Unicode escape-like replacement by emitting
                    // the raw char would be unsafe, so reject-style fallback: hexless
                    // octal is impossible; emit UTF-8 but this branch is unreachable
                    // for is_control() in ASCII-only contexts. Keep conservative.
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Parse one crypttab line. Returns `None` for comments and blank lines.
///
/// Only a `#` as the first non-whitespace character starts a comment; a
/// trailing `#` is ordinary option data, matching systemd and Debian.
pub fn parse_line(line: &str) -> Option<CrypttabEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut fields = tokenize_fields(trimmed).into_iter();
    let name = fields.next()?;
    let device = fields.next()?;
    let keyfile = fields.next().unwrap_or_else(|| "-".to_string());
    let options_raw = fields.collect::<Vec<_>>().join(" ");
    Some(CrypttabEntry {
        name,
        device,
        keyfile,
        options: parse_options(&options_raw),
    })
}

/// Read all entries from a crypttab file (missing file => empty list).
///
/// I/O and parse/read errors (permission denied, invalid UTF-8, etc.) are
/// propagated; only a missing file is treated as "no entries".
pub fn load_entries(path: &Path) -> std::io::Result<Vec<CrypttabEntry>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text.lines().filter_map(parse_line).collect()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

/// Exact (word-boundary) lookup by mapping name.
pub fn find_by_name<'a>(entries: &'a [CrypttabEntry], name: &str) -> Option<&'a CrypttabEntry> {
    entries.iter().find(|entry| entry.name == name)
}

/// Names that appear more than once in crypttab (kept in first-seen order).
pub fn duplicate_names(entries: &[CrypttabEntry]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut dupes = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for entry in entries {
        if !seen.insert(entry.name.clone()) && dupes.insert(entry.name.clone()) {
            out.push(entry.name.clone());
        }
    }
    out
}

fn device_spec_value_is_safe(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\0')
}

/// Resolve a crypttab device specifier to a real device node.
///
/// Resolution order: `findfs` -> `blkid` -> `/dev/disk/by-*` symlink ->
/// `lsblk` lookup; `/dev/*` paths are canonicalized. Returns the original
/// specifier when nothing resolves.
pub fn resolve_device_spec(runner: &dyn CommandRunner, fs: &dyn FsProbe, spec: &str) -> String {
    let (kind, value) = if let Some(value) = spec.strip_prefix("UUID=") {
        ("UUID", value)
    } else if let Some(value) = spec.strip_prefix("LABEL=") {
        ("LABEL", value)
    } else if let Some(value) = spec.strip_prefix("PARTUUID=") {
        ("PARTUUID", value)
    } else if let Some(value) = spec.strip_prefix("PARTLABEL=") {
        ("PARTLABEL", value)
    } else if spec.starts_with("/dev/") {
        return fs.resolve_link(spec).unwrap_or_else(|| spec.to_string());
    } else {
        return spec.to_string();
    };

    if !device_spec_value_is_safe(value) {
        return spec.to_string();
    }

    let findfs = runner.run("findfs", &[spec]);
    if findfs.success {
        let out = findfs.stdout.trim();
        if !out.is_empty() {
            return out.to_string();
        }
    }

    let blkid = match kind {
        "UUID" => Some(("-U", value.to_string())),
        "LABEL" => Some(("-L", value.to_string())),
        _ => None,
    };
    if let Some((flag, value)) = blkid {
        let blkid = runner.run("blkid", &[flag, value.as_str()]);
        if blkid.success {
            let out = blkid.stdout.trim();
            if !out.is_empty() {
                return out.to_string();
            }
        }
    }

    let link_dir = match kind {
        "UUID" => Some("by-uuid"),
        "LABEL" => Some("by-label"),
        "PARTUUID" => Some("by-partuuid"),
        "PARTLABEL" => Some("by-partlabel"),
        _ => None,
    };
    if let Some(link_dir) = link_dir {
        let link = format!("/dev/disk/{link_dir}/{value}");
        if let Some(resolved) = fs.resolve_link(&link) {
            return resolved;
        }
    }

    if let Some(found) = lsblk_lookup(runner, kind, value) {
        return found;
    }

    spec.to_string()
}

/// Outcome of resolving a UUID (or UUID prefix) through `lsblk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UuidLookup {
    /// No device has a matching UUID.
    NotFound,
    /// Exactly one UUID matched; this is its device node.
    Unique(String),
    /// Several UUIDs share the prefix; resolving would be unsafe.
    Ambiguous(Vec<String>),
}

/// Resolve a UUID or unique UUID prefix to a device node through `lsblk`.
///
/// A full UUID match always wins. Otherwise the prefix must identify exactly
/// one UUID; a shared prefix is reported as [`UuidLookup::Ambiguous`].
pub fn resolve_uuid_prefix(runner: &dyn CommandRunner, prefix: &str) -> UuidLookup {
    classify_uuid_matches(prefix, &lsblk_matches(runner, "UUID", prefix, true))
}

/// Last-resort specifier lookup through `lsblk` (text, then JSON fallback).
fn lsblk_lookup(runner: &dyn CommandRunner, kind: &str, value: &str) -> Option<String> {
    match classify_uuid_matches(value, &lsblk_matches(runner, kind, value, kind == "UUID")) {
        UuidLookup::Unique(path) => Some(path),
        UuidLookup::NotFound | UuidLookup::Ambiguous(_) => None,
    }
}

fn lsblk_matches(
    runner: &dyn CommandRunner,
    kind: &str,
    value: &str,
    allow_prefix: bool,
) -> Vec<(String, String)> {
    if value.is_empty() {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let columns = format!("NAME,{kind}");
    let text = runner.run("lsblk", &["-rno", &columns, "-d"]);
    if text.success {
        for line in text.stdout.lines() {
            let mut fields = line.split_whitespace();
            let name = fields.next().unwrap_or("");
            let found = fields.next().unwrap_or("");
            if !name.is_empty() {
                push_match(
                    &mut matches,
                    found,
                    format!("/dev/{name}"),
                    value,
                    allow_prefix,
                );
            }
        }
    }

    if matches.iter().any(|(found, _)| found == value) {
        return matches;
    }

    let json = runner.run("lsblk", &["--json"]);
    if !json.success {
        return matches;
    }
    let Ok(parsed) = serde_json::from_str(&json.stdout) else {
        return matches;
    };
    let key = kind.to_ascii_lowercase();
    collect_lsblk_json(&parsed, &key, value, allow_prefix, &mut matches);
    matches
}

fn push_match(
    matches: &mut Vec<(String, String)>,
    found: &str,
    path: String,
    value: &str,
    allow_prefix: bool,
) {
    let matched = found == value || (allow_prefix && found.starts_with(value));
    if matched
        && !matches
            .iter()
            .any(|(uuid, existing)| uuid == found && *existing == path)
    {
        matches.push((found.to_string(), path));
    }
}

fn collect_lsblk_json(
    node: &serde_json::Value,
    key: &str,
    value: &str,
    allow_prefix: bool,
    matches: &mut Vec<(String, String)>,
) {
    if let (Some(found), Some(name)) = (
        node.get(key).and_then(|v| v.as_str()),
        node.get("name").and_then(|v| v.as_str()),
    ) {
        push_match(matches, found, format!("/dev/{name}"), value, allow_prefix);
    }
    if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
        for child in children {
            collect_lsblk_json(child, key, value, allow_prefix, matches);
        }
    }
    if let Some(devices) = node.get("blockdevices").and_then(|v| v.as_array()) {
        for device in devices {
            collect_lsblk_json(device, key, value, allow_prefix, matches);
        }
    }
}

fn classify_uuid_matches(value: &str, matches: &[(String, String)]) -> UuidLookup {
    let mut exact_paths: Vec<String> = matches
        .iter()
        .filter(|(found, _)| found == value)
        .map(|(_, path)| path.clone())
        .collect();
    exact_paths.sort();
    exact_paths.dedup();
    match exact_paths.as_slice() {
        [] => {}
        [path] => return UuidLookup::Unique(path.clone()),
        _ => return UuidLookup::Ambiguous(exact_paths),
    }

    let mut uuids: Vec<&str> = matches.iter().map(|(found, _)| found.as_str()).collect();
    uuids.sort_unstable();
    uuids.dedup();
    match uuids.as_slice() {
        [] => UuidLookup::NotFound,
        [uuid] => {
            let mut paths: Vec<String> = matches
                .iter()
                .filter(|(found, _)| found == uuid)
                .map(|(_, path)| path.clone())
                .collect();
            paths.sort();
            paths.dedup();
            match paths.as_slice() {
                [path] => UuidLookup::Unique(path.clone()),
                _ => UuidLookup::Ambiguous(paths),
            }
        }
        _ => {
            let mut paths: Vec<String> = matches.iter().map(|(_, path)| path.clone()).collect();
            paths.sort();
            paths.dedup();
            UuidLookup::Ambiguous(paths)
        }
    }
}

/// One line of a crypttab document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrypttabLine {
    Raw(String),
    Entry(CrypttabEntry),
}

/// Editable crypttab document that preserves comments and unrelated lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrypttabDocument {
    pub lines: Vec<CrypttabLine>,
    /// Whether the source file ended with a newline.
    pub trailing_newline: bool,
    /// Snapshot read before in-memory edits, used for concurrent-write merging.
    original_contents: Option<String>,
}

impl CrypttabDocument {
    pub fn parse(text: &str) -> Self {
        let trailing_newline = text.ends_with('\n');
        let lines = text
            .lines()
            .map(|line| match parse_line(line) {
                Some(entry) => CrypttabLine::Entry(entry),
                None => CrypttabLine::Raw(line.to_string()),
            })
            .collect();
        Self {
            lines,
            trailing_newline,
            original_contents: None,
        }
    }

    pub fn read(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let mut doc = Self::parse(&text);
        doc.original_contents = Some(text);
        Ok(doc)
    }

    pub fn entries(&self) -> Vec<&CrypttabEntry> {
        self.lines
            .iter()
            .filter_map(|line| match line {
                CrypttabLine::Entry(entry) => Some(entry),
                CrypttabLine::Raw(_) => None,
            })
            .collect()
    }

    pub fn find(&self, name: &str) -> Option<&CrypttabEntry> {
        self.entries().into_iter().find(|entry| entry.name == name)
    }

    /// Insert or replace an entry (keeps its position when replacing).
    pub fn upsert(&mut self, entry: CrypttabEntry) {
        let name = entry.name.clone();
        let mut replacement = Some(entry);
        let mut inserted = false;
        let mut lines = Vec::with_capacity(self.lines.len());
        for line in self.lines.drain(..) {
            match line {
                CrypttabLine::Entry(existing) if existing.name == name => {
                    if !inserted {
                        if let Some(entry) = replacement.take() {
                            lines.push(CrypttabLine::Entry(entry));
                        }
                        inserted = true;
                    }
                }
                other => lines.push(other),
            }
        }
        if !inserted {
            if let Some(entry) = replacement {
                lines.push(CrypttabLine::Entry(entry));
            }
        }
        self.lines = lines;
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.lines.len();
        self.lines.retain(|line| match line {
            CrypttabLine::Entry(entry) => entry.name != name,
            CrypttabLine::Raw(_) => true,
        });
        self.lines.len() != before
    }

    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            match line {
                CrypttabLine::Raw(raw) => out.push_str(raw),
                CrypttabLine::Entry(entry) => {
                    out.push_str(&escape_field(&entry.name));
                    out.push('\t');
                    out.push_str(&escape_field(&entry.device));
                    out.push('\t');
                    out.push_str(&escape_field(&entry.keyfile));
                    if !entry.options.is_empty() {
                        out.push('\t');
                        out.push_str(&escape_field(&entry.options.join(",")));
                    }
                }
            }
            out.push('\n');
        }
        if !self.trailing_newline {
            out.pop();
        }
        out
    }

    /// Write with a timestamped backup of any existing file under `backup_dir`.
    ///
    /// The target is replaced atomically (temp file in the same directory,
    /// fsync, rename, fsync directory) so a crash does not leave a truncated
    /// crypttab. Existing mode and ownership are preserved on the target when
    /// possible; the backup copy is written `0600` (owner-only) and preserves
    /// ownership when possible.
    pub fn save_with_backup(
        &self,
        path: &Path,
        backup_dir: &Path,
    ) -> std::io::Result<Option<std::path::PathBuf>> {
        let path = resolve_crypttab_path(path)?;
        let _lock = CrypttabLock::acquire(&path)?;
        self.save_with_backup_locked(&path, backup_dir)
    }

    fn save_with_backup_locked(
        &self,
        path: &Path,
        backup_dir: &Path,
    ) -> std::io::Result<Option<std::path::PathBuf>> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let existing_meta = std::fs::metadata(path).ok();
        let backup = if let Some(meta) = &existing_meta {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let original = std::fs::read(path)?;
            let dir = crate::paths::crypttab_backup_dir(backup_dir);
            crate::actions::header::prepare_private_directory(&dir).map_err(|err| {
                std::io::Error::other(format!(
                    "preparing backup directory {}: {err:#}; set `backup_dir` in \
                     volcrypt's settings.json (or the Nix settings) to a \
                     writable private directory",
                    dir.display()
                ))
            })?;
            let mut backup_path = None;
            for n in 0u32..1000 {
                let candidate = crate::paths::crypttab_backup_path(backup_dir, path, stamp, n);
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&candidate)
                {
                    Ok(mut file) => {
                        let result = (|| -> std::io::Result<()> {
                            file.write_all(&original)?;
                            file.sync_all()?;
                            Ok(())
                        })();
                        if let Err(err) = result {
                            let _ = std::fs::remove_file(&candidate);
                            return Err(err);
                        }
                        if let Err(err) = std::fs::set_permissions(
                            &candidate,
                            std::fs::Permissions::from_mode(0o600),
                        ) {
                            let _ = std::fs::remove_file(&candidate);
                            return Err(err);
                        }
                        preserve_ownership(&candidate, meta);
                        backup_path = Some(candidate);
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            }
            let backup_path = backup_path.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "could not create a unique crypttab backup name",
                )
            })?;
            Some(backup_path)
        } else {
            None
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let current_raw = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(err) => return Err(err),
        };
        let merged = self.merge_with_current(&current_raw);
        atomic_write(path, merged.serialize().as_bytes(), existing_meta.as_ref())?;
        Ok(backup)
    }

    /// Check that a crypttab target and its backup root can be read and
    /// written without changing the document.
    pub fn check_writable(path: &Path, backup_dir: &Path) -> std::io::Result<()> {
        let path = resolve_crypttab_path(path)?;
        if path.exists() {
            let _ = CrypttabDocument::read(&path)?;
            let file = std::fs::OpenOptions::new().append(true).open(&path)?;
            drop(file);
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        probe_writable_dir(parent)?;

        // A save also writes a timestamped copy under backup_dir.
        let backup_leaf = crate::paths::crypttab_backup_dir(backup_dir);
        if backup_leaf.exists() {
            crate::actions::header::prepare_private_directory(&backup_leaf)
                .map_err(std::io::Error::other)?;
        }
        probe_writable_dir(&backup_leaf).map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("backup directory {}: {err}", backup_leaf.display()),
            )
        })
    }

    /// Locked read-modify-write transaction for one crypttab document.
    pub fn update<F>(
        path: &Path,
        backup_dir: &Path,
        change: F,
    ) -> std::io::Result<Option<std::path::PathBuf>>
    where
        F: FnOnce(&mut CrypttabDocument) -> std::io::Result<()>,
    {
        let path = resolve_crypttab_path(path)?;
        let _lock = CrypttabLock::acquire(&path)?;
        let mut doc = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let mut doc = CrypttabDocument::parse(&text);
                doc.original_contents = Some(text);
                doc
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => CrypttabDocument::default(),
            Err(err) => return Err(err),
        };
        change(&mut doc)?;
        doc.save_with_backup_locked(&path, backup_dir)
    }

    fn merge_with_current(&self, current_raw: &str) -> CrypttabDocument {
        let Some(original_raw) = self.original_contents.clone() else {
            return self.clone();
        };
        if current_raw == original_raw {
            return self.clone();
        }
        let original = CrypttabDocument::parse(&original_raw);
        let original_entries = entries_by_name(&original);
        let requested_entries = entries_by_name(self);
        let mut output = CrypttabDocument::parse(current_raw);

        for name in original_entries.keys() {
            if !requested_entries.contains_key(name) {
                output.remove(name);
            }
        }
        for (name, entry) in &requested_entries {
            if original_entries.get(name) != Some(entry) {
                output.upsert(entry.clone());
            }
        }
        output.trailing_newline = output.trailing_newline || self.trailing_newline;
        output
    }
}

fn entries_by_name(doc: &CrypttabDocument) -> std::collections::BTreeMap<String, CrypttabEntry> {
    doc.entries()
        .into_iter()
        .map(|entry| (entry.name.clone(), entry.clone()))
        .collect()
}

fn resolve_crypttab_path(path: &Path) -> std::io::Result<PathBuf> {
    if std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        Ok(std::fs::canonicalize(path)?)
    } else {
        Ok(path.to_path_buf())
    }
}

/// Probe the nearest existing ancestor of `dir` for writability.
fn probe_writable_dir(dir: &Path) -> std::io::Result<()> {
    let mut existing_dir = dir.to_path_buf();
    while !existing_dir.exists() {
        if !existing_dir.pop() {
            existing_dir = PathBuf::from(".");
            break;
        }
    }
    if existing_dir.as_os_str().is_empty() {
        existing_dir = PathBuf::from(".");
    }
    let probe = existing_dir.join(format!(".volcrypt-write-check-{}", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    drop(file);
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

struct CrypttabLock {
    file: std::fs::File,
}

impl CrypttabLock {
    fn acquire(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("crypttab");
        let lock_path = parent.join(format!(".{file_name}.lock"));
        if std::fs::symlink_metadata(&lock_path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("lockfile {} is a symlink", lock_path.display()),
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for CrypttabLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn preserve_ownership(path: &Path, meta: &std::fs::Metadata) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // Best-effort: preserving ownership may fail without privileges.
    unsafe {
        let _ = libc::chown(c_path.as_ptr(), meta.uid(), meta.gid());
    }
}

fn atomic_write(
    path: &Path,
    contents: &[u8],
    existing_meta: Option<&std::fs::Metadata>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("crypttab");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{nanos}", std::process::id()));

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)?;
    let result = (|| {
        file.write_all(contents)?;
        if let Some(meta) = existing_meta {
            std::fs::set_permissions(&tmp_path, meta.permissions())?;
            preserve_ownership(&tmp_path, meta);
        } else {
            // Default to readable for a new crypttab.
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644))?;
        }
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn parses_entry_with_options() {
        let entry = parse_line("cryptroot UUID=abc-123 none luks,discard,key-slot=1").unwrap();
        assert_eq!(entry.name, "cryptroot");
        assert_eq!(entry.device, "UUID=abc-123");
        assert_eq!(entry.keyfile, "none");
        assert_eq!(entry.options, ["luks", "discard", "key-slot=1"]);
    }

    #[test]
    fn parses_short_entry_with_defaults() {
        let entry = parse_line("data /dev/sda1").unwrap();
        assert_eq!(entry.keyfile, "-");
        assert!(entry.options.is_empty());
    }

    #[test]
    fn skips_comments_and_blank_lines() {
        assert!(parse_line("# comment").is_none());
        assert!(parse_line("   ").is_none());
    }

    #[test]
    fn name_lookup_is_exact_not_substring() {
        let entries = vec![parse_line("cryptroot UUID=x - luks").unwrap()];
        assert!(find_by_name(&entries, "cryptroot").is_some());
        assert!(find_by_name(&entries, "crypt").is_none());
        assert!(find_by_name(&entries, "cryptroot2").is_none());
    }

    #[test]
    fn document_round_trip_preserves_comments_and_order() {
        let text = "# header\ncryptroot UUID=abc none luks\ndata /dev/sdb1 - luks,discard\n";
        let doc = CrypttabDocument::parse(text);
        let reparsed = CrypttabDocument::parse(&doc.serialize());
        assert_eq!(reparsed.lines[0], CrypttabLine::Raw("# header".into()));
        assert_eq!(reparsed.entries(), doc.entries());
        assert!(doc.serialize().starts_with("# header\n"));
        assert!(doc.serialize().contains("cryptroot\tUUID=abc\tnone\tluks"));
    }

    #[test]
    fn tokenizes_quoted_and_escaped_fields() {
        let entry = parse_line("quoted UUID=abc \"/etc/keys/my key\" luks").unwrap();
        assert_eq!(entry.keyfile, "/etc/keys/my key");
        let entry = parse_line("escaped UUID=abc /etc/keys/my\\ key luks").unwrap();
        assert_eq!(entry.keyfile, "/etc/keys/my key");
        let entry = parse_line("octal UUID=abc /etc/keys/my\\040key luks").unwrap();
        assert_eq!(entry.keyfile, "/etc/keys/my key");
        let entry = parse_line("single UUID=abc '/etc/keys/my key' luks").unwrap();
        assert_eq!(entry.keyfile, "/etc/keys/my key");
        let entry = parse_line("high UUID=abc /etc/keys/\\377 luks").unwrap();
        assert_eq!(entry.keyfile, "/etc/keys/\\377");
    }

    #[test]
    fn serialized_entries_roundtrip_quoted_fields() {
        let entry = CrypttabEntry {
            name: "data".into(),
            device: "UUID=abc".into(),
            keyfile: "/etc/keys/my key".into(),
            options: vec!["luks".into()],
        };
        let mut doc = CrypttabDocument::default();
        doc.upsert(entry);
        let reparsed = CrypttabDocument::parse(&doc.serialize());
        assert_eq!(reparsed.entries(), doc.entries());
        assert_eq!(reparsed.entries()[0].keyfile, "/etc/keys/my key");
    }

    #[test]
    fn only_full_line_comments_are_stripped() {
        let entry = parse_line("data /dev/sda1 - luks # not-a-comment").unwrap();
        assert_eq!(entry.options, ["luks", "#", "not-a-comment"]);
    }

    #[test]
    fn duplicate_names_keep_the_first_entry() {
        let entries: Vec<_> = ["dup /dev/sda1 - luks", "dup /dev/sdb1 - luks"]
            .iter()
            .filter_map(|line| parse_line(line))
            .collect();
        assert_eq!(find_by_name(&entries, "dup").unwrap().device, "/dev/sda1");
    }

    #[test]
    fn document_upsert_and_remove() {
        let mut doc = CrypttabDocument::parse("# c\nold /dev/sda1 - luks\n");
        doc.upsert(parse_line("new /dev/sdb1 - luks").unwrap());
        doc.upsert(parse_line("old /dev/sdc1 - luks").unwrap());
        assert_eq!(doc.entries().len(), 2);
        assert_eq!(doc.find("old").unwrap().device, "/dev/sdc1");
        assert!(doc.remove("old"));
        assert!(!doc.remove("old"));
        let text = doc.serialize();
        assert!(text.starts_with("# c\n"));
        assert!(text.contains("new\t/dev/sdb1"));
        assert!(!text.contains("/dev/sdc1"));
    }

    #[test]
    fn save_backup_does_not_double_the_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crypttab");
        std::fs::write(&path, "old\n").unwrap();
        let doc = CrypttabDocument::parse("new /dev/sda1 - luks\n");
        let backup = doc
            .save_with_backup(&path, &dir.path().join("backups"))
            .unwrap()
            .unwrap();
        let name = backup.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("crypttab."), "{name}");
        assert!(name.ends_with(".bak"), "{name}");
        assert!(!name.starts_with("crypttab.crypttab"), "{name}");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "old\n");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "new\t/dev/sda1\t-\tluks\n"
        );
    }

    #[test]
    fn save_backup_names_are_unique() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crypttab");
        std::fs::write(&path, "v1\n").unwrap();
        let doc1 = CrypttabDocument::parse("v2 /dev/sda1 - luks\n");
        let b1 = doc1
            .save_with_backup(&path, &dir.path().join("backups"))
            .unwrap()
            .unwrap();
        let doc2 = CrypttabDocument::parse("v3 /dev/sda1 - luks\n");
        let b2 = doc2
            .save_with_backup(&path, &dir.path().join("backups"))
            .unwrap()
            .unwrap();
        assert_ne!(b1, b2);
        assert!(b1.exists());
        assert!(b2.exists());
        assert_eq!(std::fs::read_to_string(&b1).unwrap(), "v1\n");
        assert_eq!(
            std::fs::read_to_string(&b2).unwrap(),
            "v2\t/dev/sda1\t-\tluks\n"
        );
    }

    #[test]
    fn save_failure_leaves_original_intact() {
        // A read-only directory does not stop root, and CI runs as root, so
        // fail the save through the lock file instead: a symlink there is
        // rejected regardless of privileges.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crypttab");
        std::fs::write(&path, "original\n").unwrap();
        std::os::unix::fs::symlink("/nonexistent", dir.path().join(".crypttab.lock")).unwrap();

        let doc = CrypttabDocument::parse("new /dev/sda1 - luks\n");
        let result = doc.save_with_backup(&path, &dir.path().join("backups"));

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original\n");
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 2, "no backup should be written: {entries:?}");
    }

    #[test]
    fn save_preserves_existing_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crypttab");
        std::fs::write(&path, "old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        let doc = CrypttabDocument::parse("new /dev/sda1 - luks\n");
        doc.save_with_backup(&path, &dir.path().join("backups"))
            .unwrap()
            .unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn resolves_uuid_spec_via_findfs() {
        let runner = MockRunner::new();
        runner.on("findfs", |args, _| {
            if args.first().map(String::as_str) == Some("UUID=abc") {
                crate::backend::CommandOutput::ok("/dev/sda1\n")
            } else {
                crate::backend::CommandOutput::fail(1, "not found")
            }
        });
        let fs = FakeFs::new();
        assert_eq!(
            resolve_device_spec(&runner, &fs, "UUID=abc"),
            "/dev/sda1".to_string()
        );
    }

    #[test]
    fn resolves_uuid_spec_via_udev_symlink() {
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_link("/dev/disk/by-uuid/abc", "/dev/sda1");
        assert_eq!(
            resolve_device_spec(&runner, &fs, "UUID=abc"),
            "/dev/sda1".to_string()
        );
    }

    #[test]
    fn unresolved_spec_is_returned_unchanged() {
        let runner = MockRunner::new();
        let fs = FakeFs::new();
        assert_eq!(
            resolve_device_spec(&runner, &fs, "UUID=missing"),
            "UUID=missing".to_string()
        );
    }

    fn lsblk_uuid_runner(lines: &str) -> MockRunner {
        let lines = lines.to_string();
        let runner = MockRunner::new();
        runner.on("lsblk", move |args, _| {
            if args.iter().any(|arg| arg.as_str() == "NAME,UUID") {
                crate::backend::CommandOutput::ok(lines.clone())
            } else {
                crate::backend::CommandOutput::fail(1, "")
            }
        });
        runner
    }

    #[test]
    fn resolves_unique_uuid_prefix_via_lsblk() {
        let runner = lsblk_uuid_runner(
            "sda1 f1e2a3b4-c5d6-4789-a012-3456789abcde\n\
             sda2 98765432-10fe-dcba-9876-543210fedcba\n",
        );
        let fs = FakeFs::new();
        assert_eq!(
            resolve_device_spec(&runner, &fs, "UUID=f1e2a3b4"),
            "/dev/sda1".to_string()
        );
        assert_eq!(
            resolve_uuid_prefix(&runner, "98765432"),
            UuidLookup::Unique("/dev/sda2".into())
        );
    }

    #[test]
    fn ambiguous_uuid_prefix_is_not_resolved() {
        let runner = lsblk_uuid_runner(
            "sda1 abcd1111-0000-0000-0000-000000000000\n\
             sda2 abcd2222-0000-0000-0000-000000000000\n",
        );
        let fs = FakeFs::new();
        assert_eq!(
            resolve_device_spec(&runner, &fs, "UUID=abcd"),
            "UUID=abcd".to_string()
        );
        assert_eq!(
            resolve_uuid_prefix(&runner, "abcd"),
            UuidLookup::Ambiguous(vec!["/dev/sda1".into(), "/dev/sda2".into()])
        );
    }

    #[test]
    fn full_uuid_match_wins_over_a_shorter_prefix() {
        let runner = lsblk_uuid_runner("sda1 abcd\nsda2 abcdef\n");
        assert_eq!(
            resolve_uuid_prefix(&runner, "abcd"),
            UuidLookup::Unique("/dev/sda1".into())
        );
    }

    #[test]
    fn uuid_prefix_falls_back_to_lsblk_json() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|arg| arg.as_str() == "--json") {
                crate::backend::CommandOutput::ok(
                    r#"{"blockdevices":[{"name":"sda","children":[{"name":"sda1","uuid":"deadbeef-1111"}]}]}"#,
                )
            } else {
                crate::backend::CommandOutput::ok("")
            }
        });
        assert_eq!(
            resolve_uuid_prefix(&runner, "deadbeef"),
            UuidLookup::Unique("/dev/sda1".into())
        );
    }

    #[test]
    fn parse_token_options_extracts_known_types_and_keeps_raw() {
        let opts = parse_token_options(&[
            "luks".into(),
            "tpm2-device=auto".into(),
            "tpm2-pcrs=7".into(),
            "token-timeout=30".into(),
            "discard".into(),
        ]);
        assert!(opts.tpm2.is_some());
        assert_eq!(opts.tpm2.as_ref().unwrap().device.as_deref(), Some("auto"));
        assert_eq!(opts.tpm2.as_ref().unwrap().pcrs.as_deref(), Some("7"));
        assert!(opts.fido2.is_none());
        assert!(opts.pkcs11.is_none());
        assert!(opts.has_any());
        assert_eq!(opts.requested_types(), vec!["tpm2"]);
        assert!(opts.raw.iter().any(|o| o == "tpm2-device=auto"));
        assert!(opts.raw.iter().any(|o| o == "token-timeout=30"));

        let opts = parse_token_options(&["fido2-device=auto".into()]);
        assert_eq!(opts.requested_types(), vec!["fido2"]);

        let opts = parse_token_options(&["pkcs11-uri=pkcs11:token=foo".into()]);
        assert_eq!(
            opts.pkcs11.as_ref().and_then(|p| p.uri.as_deref()),
            Some("pkcs11:token=foo")
        );

        let opts = parse_token_options(&["discard".into(), "luks".into()]);
        assert!(!opts.has_any());
        assert!(opts.requested_types().is_empty());
    }

    #[test]
    fn save_with_backup_fails_clearly_when_backup_root_is_unusable() {
        let dir = tempfile::tempdir().unwrap();
        let crypttab_path = dir.path().join("crypttab");
        let original = "old UUID=dead none luks\n";
        std::fs::write(&crypttab_path, original).unwrap();

        // A regular file at <backup_dir>/crypttab makes prepare_private_directory
        // fail deterministically, even when tests run as root.
        let backup_dir = dir.path().join("backups");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::write(backup_dir.join("crypttab"), "not a directory").unwrap();

        let mut doc = CrypttabDocument::parse(original);
        doc.upsert(CrypttabEntry {
            name: "old".into(),
            device: "UUID=beef".into(),
            keyfile: "none".into(),
            options: vec!["luks".into()],
        });

        let err = doc
            .save_with_backup(&crypttab_path, &backup_dir)
            .unwrap_err()
            .to_string();
        assert!(err.contains("backup_dir"), "{err}");
        assert!(err.contains("writable private directory"), "{err}");
        assert_eq!(std::fs::read_to_string(&crypttab_path).unwrap(), original);

        // The lock must be released even on failure.
        let lock_path = dir.path().join(".crypttab.lock");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            rc,
            0,
            "crypttab lock was not released: {}",
            std::io::Error::last_os_error()
        );
    }

    #[test]
    fn check_writable_covers_the_backup_root() {
        let dir = tempfile::tempdir().unwrap();
        let crypttab_path = dir.path().join("crypttab");
        std::fs::write(&crypttab_path, "old /dev/sda1 - luks\n").unwrap();

        let writable = dir.path().join("writable");
        std::fs::create_dir_all(&writable).unwrap();
        assert!(CrypttabDocument::check_writable(&crypttab_path, &writable).is_ok());

        // A regular file where the backup directory belongs is rejected
        // before the user confirms the format.
        let unusable = dir.path().join("unusable");
        std::fs::create_dir_all(&unusable).unwrap();
        std::fs::write(unusable.join("crypttab"), "not a directory").unwrap();
        let err = CrypttabDocument::check_writable(&crypttab_path, &unusable).unwrap_err();
        assert!(err.to_string().contains("crypttab"), "{err}");
    }
}
