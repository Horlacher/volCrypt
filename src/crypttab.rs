//! `/etc/crypttab` parsing, lookup and device-specifier resolution.

use std::path::Path;

use crate::backend::{CommandRunner, FsProbe};
use crate::model::CrypttabEntry;

/// Parse the options field (comma- and whitespace-separated).
pub fn parse_options(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|token| !token.is_empty() && *token != "-")
        .map(str::to_string)
        .collect()
}

/// Parse one crypttab line. Returns `None` for comments and blank lines.
pub fn parse_line(line: &str) -> Option<CrypttabEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut fields = trimmed.split_whitespace();
    let name = fields.next()?.to_string();
    let device = fields.next()?.to_string();
    let keyfile = fields.next().unwrap_or("-").to_string();
    let options_raw = fields.collect::<Vec<_>>().join(" ");
    Some(CrypttabEntry {
        name,
        device,
        keyfile,
        options: parse_options(&options_raw),
    })
}

/// Read all entries from a crypttab file (missing file => empty list).
pub fn load_entries(path: &Path) -> Vec<CrypttabEntry> {
    std::fs::read_to_string(path)
        .map(|text| text.lines().filter_map(parse_line).collect())
        .unwrap_or_default()
}

/// Exact (word-boundary) lookup by mapping name.
pub fn find_by_name<'a>(entries: &'a [CrypttabEntry], name: &str) -> Option<&'a CrypttabEntry> {
    entries.iter().find(|entry| entry.name == name)
}

/// Resolve a crypttab device specifier to a real device node.
///
/// Mirrors `libluks.sh::resolve_device`: `findfs` -> `blkid` ->
/// `/dev/disk/by-*` symlink -> `lsblk` lookup; `/dev/*` paths are canonicalized.
/// Returns the original specifier when nothing resolves.
pub fn resolve_device_spec(runner: &dyn CommandRunner, fs: &dyn FsProbe, spec: &str) -> String {
    let (kind, value) = if let Some(value) = spec.strip_prefix("UUID=") {
        ("UUID", value)
    } else if let Some(value) = spec.strip_prefix("LABEL=") {
        ("LABEL", value)
    } else if spec.starts_with("/dev/") {
        return fs.resolve_link(spec).unwrap_or_else(|| spec.to_string());
    } else {
        return spec.to_string();
    };

    let findfs = runner.run("findfs", &[spec]);
    if findfs.success {
        let out = findfs.stdout.trim();
        if !out.is_empty() {
            return out.to_string();
        }
    }

    let blkid_arg = format!("-{}", &kind[..1]);
    let blkid = runner.run("blkid", &[&blkid_arg, value]);
    if blkid.success {
        let out = blkid.stdout.trim();
        if !out.is_empty() {
            return out.to_string();
        }
    }

    let link_dir = if kind == "UUID" {
        "by-uuid"
    } else {
        "by-label"
    };
    let link = format!("/dev/disk/{link_dir}/{value}");
    if let Some(resolved) = fs.resolve_link(&link) {
        return resolved;
    }

    if let Some(found) = lsblk_lookup(runner, kind, value) {
        return found;
    }

    spec.to_string()
}

/// Last-resort specifier lookup through `lsblk` (text, then JSON fallback).
fn lsblk_lookup(runner: &dyn CommandRunner, kind: &str, value: &str) -> Option<String> {
    let columns = format!("NAME,{kind}");
    let text = runner.run("lsblk", &["-rno", &columns, "-d"]);
    if text.success {
        for line in text.stdout.lines() {
            let mut fields = line.split_whitespace();
            let name = fields.next().unwrap_or("");
            let found = fields.next().unwrap_or("");
            if !name.is_empty() && found == value {
                return Some(format!("/dev/{name}"));
            }
        }
    }

    let json = runner.run("lsblk", &["--json"]);
    if !json.success {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(&json.stdout).ok()?;
    let key = kind.to_ascii_lowercase();
    find_in_lsblk_json(&parsed, &key, value)
}

fn find_in_lsblk_json(node: &serde_json::Value, key: &str, value: &str) -> Option<String> {
    if let Some(found) = node.get(key).and_then(|v| v.as_str()) {
        if found == value {
            if let Some(name) = node.get("name").and_then(|v| v.as_str()) {
                return Some(format!("/dev/{name}"));
            }
        }
    }
    if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
        for child in children {
            if let Some(found) = find_in_lsblk_json(child, key, value) {
                return Some(found);
            }
        }
    }
    None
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
        }
    }

    pub fn read(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::parse(&text))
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
        for line in &mut self.lines {
            if let CrypttabLine::Entry(existing) = line {
                if existing.name == entry.name {
                    *existing = entry;
                    return;
                }
            }
        }
        self.lines.push(CrypttabLine::Entry(entry));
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
                    out.push_str(&entry.name);
                    out.push('\t');
                    out.push_str(&entry.device);
                    out.push('\t');
                    out.push_str(&entry.keyfile);
                    if !entry.options.is_empty() {
                        out.push('\t');
                        out.push_str(&entry.options.join(","));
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

    /// Write with a timestamped backup of any existing file.
    pub fn save_with_backup(&self, path: &Path) -> std::io::Result<Option<std::path::PathBuf>> {
        let backup = if path.exists() {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let file_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("crypttab");
            let backup = path.with_file_name(format!("{file_name}.{stamp}.bak"));
            std::fs::copy(path, &backup)?;
            Some(backup)
        } else {
            None
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, self.serialize())?;
        Ok(backup)
    }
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
        let backup = doc.save_with_backup(&path).unwrap().unwrap();
        let name = backup.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("crypttab."), "{name}");
        assert!(name.ends_with(".bak"), "{name}");
        assert!(!name.starts_with("crypttab.crypttab"), "{name}");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "old\n");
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
}
