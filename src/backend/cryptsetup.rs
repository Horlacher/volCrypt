//! `cryptsetup` invocation helpers and output parsers.

use std::path::{Path, PathBuf};

use crate::backend::{CommandOutput, CommandRunner, FsProbe};
use crate::model::{
    BitlkHeader, BitlkKeyslot, HeaderProbe, KeySlot, LuksHeader, LuksToken, OpenMode, TcryptHeader,
    VolumeFormat,
};

pub const TOKEN_HANDLER_ENV: &str = "VOLCRYPT_CRYPTSETUP_TOKEN_PATH";

const TOKEN_HANDLER_DIRS: &[&str] = &[
    "/run/current-system/sw/lib/cryptsetup", // NixOS
    "/usr/lib/cryptsetup",
    "/usr/lib64/cryptsetup",
    "/usr/lib/x86_64-linux-gnu/cryptsetup",
    "/usr/lib/aarch64-linux-gnu/cryptsetup",
    "/lib/cryptsetup",
    "/lib64/cryptsetup",
];

pub fn token_handler_soname(token_type: &str) -> String {
    format!("libcryptsetup-token-{token_type}.so")
}

/// Directory that contains at least one systemd LUKS2 token handler.
///
/// `VOLCRYPT_CRYPTSETUP_TOKEN_PATH` is tried first; if it does not
/// contain a handler, the well-known directories are tried in order.
pub fn systemd_token_handler_dir(fs: &dyn FsProbe) -> Option<PathBuf> {
    let env_override = std::env::var_os(TOKEN_HANDLER_ENV).map(PathBuf::from);
    systemd_token_handler_dir_in(fs, TOKEN_HANDLER_DIRS, env_override.as_deref(), None)
}

pub fn systemd_token_handler_dir_for(fs: &dyn FsProbe, token_type: &str) -> Option<PathBuf> {
    let env_override = std::env::var_os(TOKEN_HANDLER_ENV).map(PathBuf::from);
    systemd_token_handler_dir_in(
        fs,
        TOKEN_HANDLER_DIRS,
        env_override.as_deref(),
        Some(token_type),
    )
}

fn trusted_handler_dir(fs: &dyn FsProbe, dir: &Path) -> Option<PathBuf> {
    let mut path = fs.resolve_link(&dir.to_string_lossy())?;
    for _ in 0..8 {
        let meta = fs.path_metadata(&path)?;
        if meta.is_symlink {
            path = fs.resolve_link(&path)?;
            continue;
        }
        if !(meta.is_dir && meta.uid == 0 && meta.mode & 0o022 == 0 && !meta.has_posix_acl) {
            return None;
        }
        let path = PathBuf::from(path);
        return trusted_ancestors(fs, &path).then_some(path);
    }
    None
}

fn trusted_ancestors(fs: &dyn FsProbe, path: &Path) -> bool {
    path.ancestors().skip(1).all(|ancestor| {
        let Some(meta) = fs.path_metadata(&ancestor.to_string_lossy()) else {
            return false;
        };
        !meta.is_symlink
            && meta.is_dir
            && meta.uid == 0
            && (meta.mode & 0o022 == 0 || meta.mode & 0o1000 != 0)
    })
}

fn systemd_token_handler_dir_in(
    fs: &dyn FsProbe,
    dirs: &[&str],
    env_override: Option<&Path>,
    token_type: Option<&str>,
) -> Option<PathBuf> {
    let wanted: Vec<String> = match token_type {
        Some(kind) => vec![token_handler_soname(kind)],
        None => ["systemd-fido2", "systemd-tpm2", "systemd-pkcs11"]
            .iter()
            .map(|kind| token_handler_soname(kind))
            .collect(),
    };
    let contains = |dir: &Path| -> Option<PathBuf> {
        let dir = trusted_handler_dir(fs, dir)?;
        wanted
            .iter()
            .any(|name| fs.path_exists(&dir.join(name).to_string_lossy()))
            .then_some(dir)
    };
    if let Some(dir) = env_override {
        if let Some(dir) = contains(dir) {
            return Some(dir);
        }
    }
    dirs.iter()
        .map(PathBuf::from)
        .find_map(|dir| contains(&dir))
}

/// Run `cryptsetup luksDump <device>`.
pub fn luks_dump(runner: &dyn CommandRunner, device: &str) -> CommandOutput {
    if device.starts_with('-') {
        runner.run("cryptsetup", &["luksDump", "--", device])
    } else {
        runner.run("cryptsetup", &["luksDump", device])
    }
}

/// Run `cryptsetup luksDump --dump-json-metadata <device>` and parse JSON.
pub fn luks_dump_json(runner: &dyn CommandRunner, device: &str) -> Option<serde_json::Value> {
    let out = if device.starts_with('-') {
        runner.run(
            "cryptsetup",
            &["luksDump", "--dump-json-metadata", "--", device],
        )
    } else {
        runner.run("cryptsetup", &["luksDump", "--dump-json-metadata", device])
    };
    if !out.success {
        return None;
    }
    serde_json::from_str(out.stdout.trim()).ok()
}

/// Whether a handler field name carries a secret value (PIN, password, ...).
///
/// Policy flags such as `*-pin-required` are not secrets. Shared with the
/// token dialog so parse-time and display-time masking agree on the names.
pub(crate) fn is_secret_metadata_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || (lower.contains("pin") && !lower.contains("required") && !lower.contains("policy"))
}

/// Whether a rendered handler field is policy/configuration data, not a secret.
///
/// Bool, number and null JSON values render to `yes`/`no`, a decimal string or
/// `null` and are never secrets (e.g. the boolean `tpm2-pin`), regardless of the
/// field name. The token dialog only sees rendered strings, so it uses this to
/// apply the same policy as [`render_metadata_value`].
pub(crate) fn metadata_value_is_policy(value: &str) -> bool {
    matches!(value, "yes" | "no")
        || serde_json::from_str::<serde_json::Value>(value)
            .map(|parsed| !parsed.is_string())
            .unwrap_or(false)
}

pub(crate) fn truncate_metadata_string(s: &str) -> String {
    let char_count = s.chars().count();
    let is_b64ish = char_count > 24
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
        });
    if is_b64ish {
        let prefix: String = s.chars().take(16).collect();
        format!("{prefix}… ({char_count} chars)")
    } else {
        s.to_string()
    }
}

fn render_metadata_value(key: &str, v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Bool(b) => {
            if *b {
                "yes".to_string()
            } else {
                "no".to_string()
            }
        }
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::String(s) => {
            if is_secret_metadata_key(key) {
                "<redacted>".to_string()
            } else {
                truncate_metadata_string(s)
            }
        }
        serde_json::Value::Array(arr) => {
            // A secret-named array is masked whole, whatever its element
            // types, so the dialog's re-check (which only sees the rendered
            // string) agrees with this policy.
            if is_secret_metadata_key(key) {
                "<redacted>".to_string()
            } else {
                arr.iter()
                    .map(|x| match x {
                        serde_json::Value::Bool(b) => {
                            if *b {
                                "yes".to_string()
                            } else {
                                "no".to_string()
                            }
                        }
                        serde_json::Value::Number(n) => n.to_string(),
                        serde_json::Value::Null => "null".to_string(),
                        serde_json::Value::String(s) => truncate_metadata_string(s),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        other => {
            if is_secret_metadata_key(key) {
                "<redacted>".to_string()
            } else {
                other.to_string()
            }
        }
    }
}

/// Tokens from `luksDump --dump-json-metadata`, sorted by id.
pub fn tokens_from_json(json: &serde_json::Value) -> Vec<LuksToken> {
    let Some(tokens) = json.get("tokens").and_then(|value| value.as_object()) else {
        return Vec::new();
    };
    let mut out: Vec<LuksToken> = tokens
        .iter()
        .filter_map(|(id, value)| {
            let id: u32 = id.parse().ok()?;
            let kind = value
                .get("type")
                .and_then(|value| value.as_str())
                .unwrap_or("unknown")
                .to_string();
            let keyslots = value
                .get("keyslots")
                .and_then(|value| value.as_array())
                .map(|slots| {
                    slots
                        .iter()
                        .filter_map(|slot| {
                            slot.as_str()
                                .and_then(|slot| slot.parse().ok())
                                .or_else(|| slot.as_u64().map(|slot| slot as u32))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut metadata = std::collections::BTreeMap::new();
            if let Some(obj) = value.as_object() {
                for (k, v) in obj {
                    if k == "type" || k == "keyslots" {
                        continue;
                    }
                    metadata.insert(k.clone(), render_metadata_value(k, v));
                }
            }
            Some(LuksToken {
                id,
                kind,
                keyslots,
                metadata,
            })
        })
        .collect();
    out.sort_by_key(|token| token.id);
    out
}

/// Parse the text-dump `0:systemd-fido2` token string.
pub fn parse_token_string(raw: &str) -> Option<LuksToken> {
    let (id, kind) = raw.split_once(':')?;
    Some(LuksToken {
        id: id.trim().parse().ok()?,
        kind: kind.trim().to_string(),
        keyslots: Vec::new(),
        metadata: std::collections::BTreeMap::new(),
    })
}

/// Token list from JSON metadata, falling back to the text dump.
pub fn luks_tokens(runner: &dyn CommandRunner, device: &str) -> Vec<LuksToken> {
    if let Some(json) = luks_dump_json(runner, device) {
        return tokens_from_json(&json);
    }
    let output = luks_dump(runner, device);
    if !output.success {
        return Vec::new();
    }
    parse_luks_dump(&output.stdout)
        .map(|header| header.tokens)
        .unwrap_or_default()
}

/// Run `cryptsetup bitlkDump <device>`. Metadata is readable without a key.
pub fn bitlk_dump(runner: &dyn CommandRunner, device: &str) -> CommandOutput {
    if device.starts_with('-') {
        runner.run("cryptsetup", &["bitlkDump", "--", device])
    } else {
        runner.run("cryptsetup", &["bitlkDump", device])
    }
}

/// Run `cryptsetup tcryptDump <device>` with a key file. The TCRYPT header is
/// encrypted, so this only works with a valid key.
pub fn tcrypt_dump(runner: &dyn CommandRunner, device: &str, key_file: &Path) -> CommandOutput {
    let key_file = key_file.to_string_lossy();
    if device.starts_with('-') {
        runner.run(
            "cryptsetup",
            &["tcryptDump", "--key-file", &key_file, "--", device],
        )
    } else {
        runner.run(
            "cryptsetup",
            &["tcryptDump", device, "--key-file", &key_file],
        )
    }
}

/// Run `cryptsetup luksUUID <device>` and return the trimmed UUID.
pub fn luks_uuid(runner: &dyn CommandRunner, device: &str) -> Option<String> {
    let out = if device.starts_with('-') {
        runner.run("cryptsetup", &["luksUUID", "--", device])
    } else {
        runner.run("cryptsetup", &["luksUUID", device])
    };
    if !out.success {
        return None;
    }
    let uuid = out.stdout.trim();
    if uuid.is_empty() {
        None
    } else {
        Some(uuid.to_string())
    }
}

/// Read the LUKS2 label through `cryptsetup config --label-get`.
pub fn config_label(runner: &dyn CommandRunner, device: &str) -> Option<String> {
    let out = if device.starts_with('-') {
        runner.run("cryptsetup", &["config", "--label-get", "--", device])
    } else {
        runner.run("cryptsetup", &["config", "--label-get", device])
    };
    if !out.success {
        return None;
    }
    let label = out.stdout.trim();
    if label.is_empty() || is_unset_placeholder(label) {
        None
    } else {
        Some(label.to_string())
    }
}

/// Read the LUKS2 subsystem through `cryptsetup config --subsystem-get`.
pub fn config_subsystem(runner: &dyn CommandRunner, device: &str) -> Option<String> {
    let out = if device.starts_with('-') {
        runner.run("cryptsetup", &["config", "--subsystem-get", "--", device])
    } else {
        runner.run("cryptsetup", &["config", "--subsystem-get", device])
    };
    if !out.success {
        return None;
    }
    let subsystem = out.stdout.trim();
    if subsystem.is_empty() || is_unset_placeholder(subsystem) {
        None
    } else {
        Some(subsystem.to_string())
    }
}

/// Probe a path for a supported volume header (LUKS first, then BitLocker when
/// the filesystem type or a crypttab hint identifies it).
pub fn probe_header(runner: &dyn CommandRunner, fs: &dyn FsProbe, device: &str) -> HeaderProbe {
    detect_format(runner, fs, device, None)
}

/// Detect the on-disk format of a device.
///
/// `hint` comes from crypttab (or an active mapping). Plain and TrueCrypt
/// cannot be probed without a key, so their hint is trusted as-is; LUKS is
/// always probed, and BitLocker falls back to `bitlkDump` only when the
/// filesystem type suggests it (to avoid a subprocess per ordinary partition).
pub fn detect_format(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
    device: &str,
    hint: Option<VolumeFormat>,
) -> HeaderProbe {
    if !(fs.is_block_device(device) || fs.is_regular_file(device)) {
        return HeaderProbe::Na;
    }
    match hint {
        Some(VolumeFormat::Plain) => return HeaderProbe::Plain,
        Some(VolumeFormat::Tcrypt) => return HeaderProbe::Tcrypt(TcryptHeader::default()),
        _ => {}
    }

    let dump = luks_dump(runner, device);
    if dump.success {
        let text = &dump.stdout;
        return match parse_luks_dump(text) {
            Some(mut header) => {
                if header.version == 2 {
                    // Only fall back to `config` when the dump lacks the field entirely;
                    // "(no label)/(no subsystem)" means the field is present but unset.
                    if get_field(text, "Label").is_none() {
                        header.label = config_label(runner, device);
                    }
                    if get_field(text, "Subsystem").is_none() {
                        header.subsystem = config_subsystem(runner, device);
                    }
                }
                HeaderProbe::Valid(header)
            }
            None => HeaderProbe::Invalid,
        };
    }

    let fstype =
        crate::backend::lsblk::fs_identity(runner, device).map(|fs| fs.fstype.to_ascii_lowercase());
    let bitlk_suspected = matches!(hint, Some(VolumeFormat::Bitlk))
        || fstype
            .as_deref()
            .is_some_and(|fstype| fstype.contains("bitlocker"));
    if bitlk_suspected {
        let dump = bitlk_dump(runner, device);
        if dump.success {
            if let Some(header) = parse_bitlk_dump(&dump.stdout) {
                return HeaderProbe::Bitlk(header);
            }
        }
        if matches!(hint, Some(VolumeFormat::Bitlk)) {
            return HeaderProbe::Invalid;
        }
    }
    HeaderProbe::Invalid
}

/// Parse a BitLocker `bitlkDump` blob.
pub fn parse_bitlk_dump(text: &str) -> Option<BitlkHeader> {
    let lower = text.to_ascii_lowercase();
    if !lower.contains("bitlk") && !lower.contains("bitlocker") {
        return None;
    }
    let mut header = BitlkHeader {
        version: get_field(text, "Version"),
        guid: get_field(text, "GUID"),
        description: get_field(text, "Description"),
        cipher: bitlk_cipher(text),
        key_size: get_field(text, "Key size"),
        created: get_field(text, "Creation time").or_else(|| get_field(text, "Created")),
        keyslots: Vec::new(),
    };
    let mut in_slots = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.to_ascii_lowercase().starts_with("key slots") {
            in_slots = true;
            continue;
        }
        if !in_slots {
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        let Some((id, protection)) = trimmed.split_once(':') else {
            continue;
        };
        let id = id.trim();
        if id.is_empty() || id.chars().any(char::is_whitespace) {
            continue;
        }
        header.keyslots.push(BitlkKeyslot {
            id: id.to_string(),
            protection: {
                let protection = protection.trim();
                (!protection.is_empty()).then(|| protection.to_string())
            },
        });
    }
    Some(header)
}

fn bitlk_cipher(text: &str) -> Option<String> {
    get_field(text, "Cipher")
        .or_else(|| get_field(text, "Encryption type"))
        .or_else(|| {
            let name = get_field(text, "Cipher name")?;
            Some(match get_field(text, "Cipher mode") {
                Some(mode) => format!("{name}-{mode}"),
                None => name,
            })
        })
}

/// Parse a TrueCrypt/VeraCrypt `tcryptDump` blob (requires a valid key).
pub fn parse_tcrypt_dump(text: &str) -> Option<TcryptHeader> {
    let lower = text.to_ascii_lowercase();
    if !lower.contains("tcrypt") && !lower.contains("truecrypt") && !lower.contains("veracrypt") {
        return None;
    }
    let header_type = get_field(text, "Header type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let hidden = header_type.contains("hidden") || field_is_yes(text, "Hidden");
    let system = header_type.contains("system") || field_is_yes(text, "System");
    Some(TcryptHeader {
        cipher: match (get_field(text, "Cipher"), get_field(text, "Cipher mode")) {
            (Some(name), Some(mode)) => Some(format!("{name}-{mode}")),
            (cipher, _) => cipher.or_else(|| get_field(text, "Cipher name")),
        },
        key_size: get_field(text, "Key size"),
        veracrypt: lower.contains("veracrypt"),
        hidden,
        system,
    })
}

fn field_is_yes(text: &str, key: &str) -> bool {
    get_field(text, key)
        .map(|value| value.eq_ignore_ascii_case("yes") || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Parse a LUKS1/LUKS2 `luksDump` blob.
pub fn parse_luks_dump(text: &str) -> Option<LuksHeader> {
    let version: u8 = get_field(text, "Version")?.trim().parse().ok()?;
    let uuid = get_field(text, "UUID").unwrap_or_default();
    let label = get_optional_field(text, "Label");
    let mut header = LuksHeader {
        version,
        uuid,
        label,
        subsystem: None,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
        requirements: Vec::new(),
    };
    match version {
        1 => parse_luks1(text, &mut header),
        2 => parse_luks2(text, &mut header),
        _ => {}
    }
    // LUKS2 may expose reencryption requirements.
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("Requirements:") {
            let value = value.trim();
            if !value.is_empty() && value != "(none)" {
                header.requirements = value
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
            }
        }
    }
    Some(header)
}

fn parse_luks1(text: &str, header: &mut LuksHeader) {
    let cipher_name = get_field(text, "Cipher name");
    let cipher_mode = get_field(text, "Cipher mode");
    header.cipher = match (cipher_name, cipher_mode) {
        (Some(name), Some(mode)) => Some(format!("{name}-{mode}")),
        (Some(name), None) => Some(name),
        _ => None,
    };
    header.key_size = get_field(text, "MK bits").map(|bits| format!("{bits} bits"));
    let hash = get_field(text, "Hash spec");
    let iterations = get_field(text, "MK iterations");
    header.pbkdf = match (hash, iterations) {
        (Some(hash), Some(iters)) => Some(format!("pbkdf2-{hash}, {iters} iterations")),
        (hash, _) => hash.map(|hash| format!("pbkdf2-{hash}")),
    };

    let mut current: Option<KeySlot> = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("Key Slot ") {
            if let Some(slot) = current.take() {
                header.keyslots.push(slot);
            }
            if let Some((id, state)) = rest.split_once(':') {
                if let Ok(id) = id.trim().parse::<u32>() {
                    if state.trim().starts_with("ENABLED") {
                        current = Some(KeySlot {
                            id,
                            kind: "luks1".to_string(),
                            enabled: true,
                            pbkdf: None,
                            iterations: None,
                            memory_kib: None,
                            threads: None,
                        });
                    }
                }
            }
        } else if let Some(slot) = current.as_mut() {
            if let Some(value) = trimmed.strip_prefix("Iterations:") {
                slot.iterations = value.trim().parse().ok();
            }
        }
    }
    if let Some(slot) = current {
        header.keyslots.push(slot);
    }
}

fn parse_luks2(text: &str, header: &mut LuksHeader) {
    header.subsystem = get_optional_field(text, "Subsystem");
    header.cipher = get_field(text, "Cipher").or_else(|| get_field(text, "cipher"));
    header.key_size = get_field(text, "Cipher key").or_else(|| get_field(text, "Key"));
    let pbkdf = get_field(text, "PBKDF");
    let time_cost = get_field(text, "Time cost");
    let memory = get_field(text, "Memory");
    let threads = get_field(text, "Threads");
    header.pbkdf = pbkdf.map(|pbkdf| match (&time_cost, &memory, &threads) {
        (Some(t), Some(m), Some(p)) => {
            format!("{pbkdf} (time cost {t}, memory {m}, threads {p})")
        }
        _ => pbkdf,
    });

    let mut in_keyslots = false;
    let mut in_tokens = false;
    let mut current: Option<KeySlot> = None;
    let mut current_token: Option<LuksToken> = None;

    for line in text.lines() {
        let trimmed = line.trim_start();
        // Inside Tokens an indented `Keyslot(s):` line belongs to the token
        // above it; only outside does `Keyslots:` start a section.
        if trimmed.starts_with("Keyslots:") && !in_tokens {
            if let Some(slot) = current.take() {
                header.keyslots.push(slot);
            }
            if let Some(token) = current_token.take() {
                header.tokens.push(token);
            }
            in_keyslots = true;
            in_tokens = false;
            continue;
        }
        if trimmed.starts_with("Tokens:") {
            if let Some(slot) = current.take() {
                header.keyslots.push(slot);
            }
            in_keyslots = false;
            in_tokens = true;
            continue;
        }
        if trimmed.starts_with("Digests:") || trimmed.starts_with("Data segments:") {
            if let Some(slot) = current.take() {
                header.keyslots.push(slot);
            }
            if let Some(token) = current_token.take() {
                header.tokens.push(token);
            }
            in_keyslots = false;
            in_tokens = false;
            continue;
        }

        if in_keyslots {
            if let Some((key, value)) = trimmed.split_once(':') {
                let key = key.trim();
                let value = value.trim();
                if let Ok(id) = key.parse::<u32>() {
                    if let Some(slot) = current.take() {
                        header.keyslots.push(slot);
                    }
                    current = Some(KeySlot {
                        id,
                        kind: value.to_string(),
                        enabled: true,
                        pbkdf: None,
                        iterations: None,
                        memory_kib: None,
                        threads: None,
                    });
                } else if let Some(slot) = current.as_mut() {
                    match key {
                        "PBKDF" => slot.pbkdf = Some(value.to_string()),
                        "Time cost" => slot.iterations = value.parse().ok(),
                        "Memory" => slot.memory_kib = value.parse().ok(),
                        "Threads" => slot.threads = value.parse().ok(),
                        "Iterations" => slot.iterations = value.parse().ok(),
                        _ => {}
                    }
                }
            }
        } else if in_tokens {
            if let Some((key, value)) = trimmed.split_once(':') {
                let key = key.trim();
                let value = value.trim();
                if let Ok(id) = key.parse::<u32>() {
                    if let Some(token) = current_token.take() {
                        header.tokens.push(token);
                    }
                    current_token = Some(LuksToken {
                        id,
                        kind: value.to_string(),
                        keyslots: Vec::new(),
                        metadata: std::collections::BTreeMap::new(),
                    });
                } else if let Some(token) = current_token.as_mut() {
                    if key == "Keyslot" || key == "Keyslots" {
                        // cryptsetup prints one `Keyslot:` line per link (and
                        // older dumps may use one comma-separated line), so
                        // every line contributes.
                        token.keyslots.extend(
                            value
                                .split([',', ' '])
                                .filter(|s| !s.trim().is_empty())
                                .filter_map(|s| s.trim().parse::<u32>().ok()),
                        );
                    }
                }
            }
        }
    }
    if let Some(slot) = current {
        header.keyslots.push(slot);
    }
    if let Some(token) = current_token {
        header.tokens.push(token);
    }
    for token in &mut header.tokens {
        token.keyslots.sort_unstable();
        token.keyslots.dedup();
    }
}

/// First `key: value` line in a dump (mirrors `_dump_get`).
pub fn get_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("{key}:");
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(value) = trimmed.strip_prefix(&needle) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// First `key: value` line, treating cryptsetup's `(no ...)` placeholders as unset.
fn get_optional_field(text: &str, key: &str) -> Option<String> {
    get_field(text, key).filter(|value| !is_unset_placeholder(value))
}

/// cryptsetup prints `(no label)` / `(no subsystem)` when a LUKS2 field is unset.
fn is_unset_placeholder(value: &str) -> bool {
    value == "(none)" || (value.starts_with("(no ") && value.ends_with(')'))
}

/// Parsed `cryptsetup status <mapper>` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptsetupStatus {
    pub device: Option<String>,
    /// Backing file from the `loop:` line, when the mapper is loop-backed.
    pub loop_backing: Option<String>,
    pub r#type: Option<String>,
    pub cipher: Option<String>,
    pub keysize: Option<String>,
    pub mode: Option<String>,
    pub status: Option<String>,
}

impl CryptsetupStatus {
    pub fn open_mode(&self) -> OpenMode {
        OpenMode {
            cipher: self.cipher.clone(),
            key_size: self.keysize.clone(),
            device: self.device.clone(),
            loop_backing: self.loop_backing.clone(),
            r#type: self.r#type.clone(),
            read_only: self
                .mode
                .as_deref()
                .map(|mode| mode.contains("read-only"))
                .unwrap_or(false),
        }
    }
}

/// Parse `cryptsetup status <mapper>`.
pub fn parse_status(text: &str) -> CryptsetupStatus {
    let mut status = CryptsetupStatus::default();
    for line in text.lines() {
        let Some((key, value)) = line.trim_start().split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "device" => status.device = Some(value.to_string()),
            "loop" => status.loop_backing = Some(value.to_string()),
            "type" => status.r#type = Some(value.to_string()),
            "cipher" => status.cipher = Some(value.to_string()),
            "keysize" => status.keysize = Some(value.to_string()),
            "mode" => status.mode = Some(value.to_string()),
            "status" => status.status = Some(value.to_string()),
            _ => {}
        }
    }
    status
}

/// Query `cryptsetup status <mapper>`.
pub fn status(runner: &dyn CommandRunner, mapper: &str) -> CryptsetupStatus {
    let out = if mapper.starts_with('-') {
        runner.run("cryptsetup", &["status", "--", mapper])
    } else {
        runner.run("cryptsetup", &["status", mapper])
    };
    if !out.success {
        return CryptsetupStatus::default();
    }
    parse_status(&out.stdout)
}

/// The backing device reported by `cryptsetup status` (the `device:` line).
pub fn status_device(runner: &dyn CommandRunner, mapper: &str) -> Option<String> {
    status(runner, mapper).device
}

/// Container to display for an open mapper: the backing file for loop-backed
/// mappers, otherwise the backing device.
pub fn status_container(runner: &dyn CommandRunner, mapper: &str) -> Option<String> {
    let status = status(runner, mapper);
    status.loop_backing.or(status.device)
}

/// One line of `cryptsetup reencrypt` progress output.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReencryptProgress {
    /// Parsed percentage, when the line clearly carries one.
    pub percent: Option<f64>,
    /// The line as printed, kept because the format is not a stable API.
    pub raw: String,
}

/// Parse one reencryption progress line.
///
/// Never trust the percentage for correctness: keep the raw line and extract
/// a number only when it is unambiguous (0-100, followed by `%`).
pub fn parse_reencrypt_progress(line: &str) -> ReencryptProgress {
    let percent = json_percent(line).or_else(|| text_percent(line));
    ReencryptProgress {
        percent,
        raw: line.to_string(),
    }
}

fn json_percent(line: &str) -> Option<f64> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let percent = value.get("percent")?;
    let percent = match percent {
        serde_json::Value::Number(number) => number.as_f64()?,
        serde_json::Value::String(text) => text.trim().trim_end_matches('%').parse().ok()?,
        _ => return None,
    };
    (0.0..=100.0).contains(&percent).then_some(percent)
}

fn text_percent(line: &str) -> Option<f64> {
    let bytes = line.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'%' {
            continue;
        }
        let mut start = index;
        while start > 0
            && (bytes[start - 1].is_ascii_digit()
                || bytes[start - 1] == b'.'
                || bytes[start - 1] == b'-')
        {
            start -= 1;
        }
        if start == index {
            continue;
        }
        if let Ok(percent) = line[start..index].parse::<f64>() {
            if (0.0..=100.0).contains(&percent) {
                return Some(percent);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const LUKS1: &str = "\
LUKS1 header:
  Version:        1
  UUID:           uuid-1-42
  Label:          dump-one-label
  Cipher name:    aes
  Cipher mode:    xts-plain64
  MK bits:        256
  Hash spec:      sha512
  MK iterations:  1000
Key Slot 0: ENABLED
\tIterations:      1234
Key Slot 1: ENABLED
Key Slot 2: DISABLED
";

    const LUKS2: &str = "\
LUKS2 header:
  Version:        2
  UUID:           uuid-2-42
  Label:          l2-label
  Subsystem:      crypt
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id
  Time cost:      4
  Memory:         1048576
  Threads:        4
  Keyslots:
    0: luks2
\tPBKDF:      argon2id
\tTime cost:  8
\tMemory:     1048576
\tThreads:    4
    1: luks2
\tPBKDF:      argon2i
\tTime cost:  3
\tMemory:     524288
\tThreads:    2
  Tokens:
    0: systemd-fido2
";

    #[test]
    fn parses_luks1_header() {
        let header = parse_luks_dump(LUKS1).unwrap();
        assert_eq!(header.version, 1);
        assert_eq!(header.uuid, "uuid-1-42");
        assert_eq!(header.label.as_deref(), Some("dump-one-label"));
        assert_eq!(header.subsystem, None);
        assert_eq!(header.cipher.as_deref(), Some("aes-xts-plain64"));
        assert_eq!(header.key_size.as_deref(), Some("256 bits"));
        assert_eq!(
            header.pbkdf.as_deref(),
            Some("pbkdf2-sha512, 1000 iterations")
        );
        assert_eq!(header.keyslots.len(), 2);
        assert_eq!(header.keyslots[0].iterations, Some(1234));
    }

    #[test]
    fn parses_luks2_header_and_slots() {
        let header = parse_luks_dump(LUKS2).unwrap();
        assert_eq!(header.version, 2);
        assert_eq!(header.uuid, "uuid-2-42");
        assert_eq!(header.label.as_deref(), Some("l2-label"));
        assert_eq!(header.subsystem.as_deref(), Some("crypt"));
        assert_eq!(header.cipher.as_deref(), Some("aes-xts-plain64"));
        assert_eq!(header.key_size.as_deref(), Some("256 bits"));
        assert_eq!(
            header.pbkdf.as_deref(),
            Some("argon2id (time cost 4, memory 1048576, threads 4)")
        );
        assert_eq!(header.keyslots.len(), 2);
        assert_eq!(header.keyslots[0].pbkdf.as_deref(), Some("argon2id"));
        assert_eq!(header.keyslots[0].iterations, Some(8));
        assert_eq!(header.keyslots[0].memory_kib, Some(1048576));
        assert_eq!(header.keyslots[0].threads, Some(4));
        assert_eq!(header.keyslots[1].pbkdf.as_deref(), Some("argon2i"));
        assert_eq!(header.tokens.len(), 1);
        assert_eq!(header.tokens[0].id, 0);
        assert_eq!(header.tokens[0].kind, "systemd-fido2");
    }

    #[test]
    fn parses_status_with_custom_mapper() {
        let text = "\
/dev/mapper/cryptroot:
  type:    LUKS2
  cipher:  aes-xts-plain64
  keysize: 512 bits
  key location: keyring
  device:  /dev/sda2
  sector size:  512
  offset:  32768 sectors
  size:    1953125 sectors
  mode:    read/write
";
        let status = parse_status(text);
        assert_eq!(status.device.as_deref(), Some("/dev/sda2"));
        assert_eq!(status.cipher.as_deref(), Some("aes-xts-plain64"));
        assert_eq!(status.keysize.as_deref(), Some("512 bits"));
        assert_eq!(status.r#type.as_deref(), Some("LUKS2"));
        assert!(!status.open_mode().read_only);

        let ro = parse_status("  mode:    read-only\n");
        assert!(ro.open_mode().read_only);
    }

    #[test]
    fn parses_loop_backing_from_status() {
        let text = "\
container is active.
  type:    LUKS2
  cipher:  aes-xts-plain64
  keysize: 512 bits
  device:  /dev/loop0
  loop:    /home/user/container.img
  mode:    read/write
";
        let status = parse_status(text);
        assert_eq!(status.device.as_deref(), Some("/dev/loop0"));
        assert_eq!(
            status.loop_backing.as_deref(),
            Some("/home/user/container.img")
        );
        assert_eq!(
            status.open_mode().loop_backing.as_deref(),
            Some("/home/user/container.img")
        );
    }

    #[test]
    fn parses_truncated_or_garbage_luks_dump_without_panicking() {
        let truncated = "LUKS header information\nVersion:        2\n";
        let header = parse_luks_dump(truncated).expect("minimal versioned header should parse");
        assert_eq!(header.version, 2);
        assert!(header.keyslots.is_empty());

        let garbage = "not a luks dump at all";
        assert!(parse_luks_dump(garbage).is_none());
    }

    #[test]
    fn tokens_from_json_reads_type_and_keyslot_links_sorted_by_id() {
        let json = serde_json::json!({
            "tokens": {
                "1": {"type": "systemd-fido2", "keyslots": ["0", "2"]},
                "0": {"type": "systemd-tpm2", "keyslots": [1]}
            }
        });
        let tokens = tokens_from_json(&json);
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].id, 0);
        assert_eq!(tokens[0].kind, "systemd-tpm2");
        assert_eq!(tokens[0].keyslots, vec![1]);
        assert_eq!(tokens[1].kind, "systemd-fido2");
        assert_eq!(tokens[1].keyslots, vec![0, 2]);
        assert!(tokens_from_json(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn policy_renderings_are_recognized_without_a_field_name() {
        for value in ["yes", "no", "null", "0", "1000", "-2", "1.5"] {
            assert!(metadata_value_is_policy(value), "{value}");
        }
        for value in ["", "io.systemd.cryptsetup", "<redacted>", "abc123", "0, 7"] {
            assert!(!metadata_value_is_policy(value), "{value}");
        }
    }

    #[test]
    fn parse_token_string_reads_text_dump_entries() {
        let token = parse_token_string("0:systemd-fido2").unwrap();
        assert_eq!(token.id, 0);
        assert_eq!(token.kind, "systemd-fido2");
        assert!(token.keyslots.is_empty());
        assert!(parse_token_string("garbage").is_none());
    }

    #[test]
    fn reencrypt_progress_reads_a_text_percentage() {
        let progress = parse_reencrypt_progress("Reencryption:  42.5%, ETA 00:10:00");
        assert_eq!(progress.percent, Some(42.5));
        assert_eq!(progress.raw, "Reencryption:  42.5%, ETA 00:10:00");

        assert_eq!(parse_reencrypt_progress("  7% done").percent, Some(7.0));
        assert_eq!(parse_reencrypt_progress("100%").percent, Some(100.0));
    }

    #[test]
    fn reencrypt_progress_rejects_garbage_and_out_of_range() {
        assert_eq!(parse_reencrypt_progress("no percentage here").percent, None);
        assert_eq!(parse_reencrypt_progress("%").percent, None);
        assert_eq!(parse_reencrypt_progress("101%").percent, None);
        assert_eq!(parse_reencrypt_progress("-5%").percent, None);
        assert_eq!(parse_reencrypt_progress("").percent, None);
    }

    #[test]
    fn reencrypt_progress_reads_json_progress() {
        let progress = parse_reencrypt_progress(r#"{"percent": 12.5, "raw": "x"}"#);
        assert_eq!(progress.percent, Some(12.5));
        assert_eq!(
            parse_reencrypt_progress(r#"{"percent": "33%"}"#).percent,
            Some(33.0)
        );
        assert_eq!(parse_reencrypt_progress(r#"{"foo": 1}"#).percent, None);
        assert_eq!(
            parse_reencrypt_progress(r#"{"percent": 250}"#).percent,
            None
        );
        assert_eq!(parse_reencrypt_progress("{not json").percent, None);
    }

    #[test]
    fn detect_format_skips_config_when_dump_reports_no_label_or_subsystem() {
        use crate::testkit::{FakeFs, MockRunner};
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1");
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("luksDump") {
                return CommandOutput::ok(
                    "\
LUKS2 header:
  Version:        2
  UUID:           uuid-2
  Label:          (no label)
  Subsystem:      (no subsystem)
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id
  Keyslots:
    0: luks2
",
                );
            }
            if args.first().map(String::as_str) == Some("config") {
                panic!("config should not be called when dump reports label/subsystem as unset");
            }
            CommandOutput::ok("")
        });
        let header = detect_format(&runner, &fs, "/dev/sda1", None);
        let HeaderProbe::Valid(h) = header else {
            panic!("expected valid header");
        };
        assert_eq!(h.label, None);
        assert_eq!(h.subsystem, None);
        let config_calls: Vec<_> = runner
            .calls_for("cryptsetup")
            .into_iter()
            .filter(|c| c.args.first().map(String::as_str) == Some("config"))
            .collect();
        assert!(
            config_calls.is_empty(),
            "unexpected config calls: {config_calls:?}"
        );
    }

    #[test]
    fn detect_format_calls_config_when_label_or_subsystem_line_missing() {
        use crate::testkit::{FakeFs, MockRunner};
        let runner = MockRunner::new();
        let fs = FakeFs::new().with_block("/dev/sda1");
        runner.on("cryptsetup", |args, _| {
            match args.first().map(String::as_str) {
                Some("luksDump") => CommandOutput::ok(
                    "\
LUKS2 header:
  Version:        2
  UUID:           uuid-2
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id
  Keyslots:
    0: luks2
",
                ),
                Some("config") if args.iter().any(|a| a == "--label-get") => {
                    CommandOutput::ok("mylabel\n")
                }
                Some("config") if args.iter().any(|a| a == "--subsystem-get") => {
                    CommandOutput::ok("mysub\n")
                }
                _ => CommandOutput::ok(""),
            }
        });
        let header = detect_format(&runner, &fs, "/dev/sda1", None);
        let HeaderProbe::Valid(h) = header else {
            panic!("expected valid header");
        };
        assert_eq!(h.label.as_deref(), Some("mylabel"));
        assert_eq!(h.subsystem.as_deref(), Some("mysub"));
        let config_calls: Vec<_> = runner
            .calls_for("cryptsetup")
            .into_iter()
            .filter(|c| c.args.first().map(String::as_str) == Some("config"))
            .collect();
        assert_eq!(
            config_calls.len(),
            2,
            "expected label+subsystem config calls: {config_calls:?}"
        );
    }

    fn trusted_dir_meta() -> crate::backend::PathMetadata {
        crate::backend::PathMetadata {
            is_symlink: false,
            is_dir: true,
            mode: 0o755,
            uid: 0,
            has_posix_acl: false,
        }
    }

    fn trusted_chain(mut fs: crate::testkit::FakeFs, path: &str) -> crate::testkit::FakeFs {
        fs = fs.with_link(path, path);
        for ancestor in std::path::Path::new(path).ancestors() {
            fs = fs.with_metadata(ancestor.to_string_lossy(), trusted_dir_meta());
        }
        fs
    }

    #[test]
    fn token_handler_dir_finds_first_existing_directory() {
        let fs = trusted_chain(
            crate::testkit::FakeFs::new()
                .with_exists("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so"),
            "/usr/lib/cryptsetup",
        );
        let dir = systemd_token_handler_dir_in(
            &fs,
            &[
                "/run/current-system/sw/lib/cryptsetup",
                "/usr/lib/cryptsetup",
            ],
            None,
            None,
        );
        assert_eq!(dir, Some(std::path::PathBuf::from("/usr/lib/cryptsetup")));
    }

    #[test]
    fn token_handler_dir_returns_none_when_no_handler_exists() {
        let fs = trusted_chain(
            trusted_chain(crate::testkit::FakeFs::new(), "/usr/lib/cryptsetup"),
            "/lib/cryptsetup",
        );
        let dir = systemd_token_handler_dir_in(
            &fs,
            &["/usr/lib/cryptsetup", "/lib/cryptsetup"],
            None,
            None,
        );
        assert_eq!(dir, None);
    }

    #[test]
    fn token_handler_dir_finds_real_soname() {
        let fs = trusted_chain(
            crate::testkit::FakeFs::new()
                .with_exists("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so"),
            "/usr/lib/cryptsetup",
        );
        let dir = systemd_token_handler_dir_in(&fs, &["/usr/lib/cryptsetup"], None, None);
        assert_eq!(dir, Some(std::path::PathBuf::from("/usr/lib/cryptsetup")));
    }

    #[test]
    fn token_handler_dir_rejects_short_name() {
        let fs = trusted_chain(
            crate::testkit::FakeFs::new().with_exists("/usr/lib/cryptsetup/systemd-fido2.so"),
            "/usr/lib/cryptsetup",
        );
        let dir = systemd_token_handler_dir_in(&fs, &["/usr/lib/cryptsetup"], None, None);
        assert_eq!(dir, None);
    }

    #[test]
    fn env_override_must_contain_a_real_handler() {
        let fs = trusted_chain(
            trusted_chain(
                crate::testkit::FakeFs::new()
                    .with_exists("/opt/override/systemd-fido2.so")
                    .with_exists("/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so"),
                "/opt/override",
            ),
            "/usr/lib/cryptsetup",
        );
        let dir = systemd_token_handler_dir_in(
            &fs,
            &["/usr/lib/cryptsetup"],
            Some(std::path::Path::new("/opt/override")),
            None,
        );
        assert_eq!(dir, Some(std::path::PathBuf::from("/usr/lib/cryptsetup")));
    }

    #[test]
    fn handler_dir_accepts_root_owned_directory() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/usr/lib/cryptsetup");
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/usr/lib/cryptsetup")),
            Some(std::path::PathBuf::from("/usr/lib/cryptsetup"))
        );
    }

    #[test]
    fn handler_dir_rejects_user_owned_directory() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/usr/lib/cryptsetup").with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 1000,
                has_posix_acl: false,
            },
        );
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/usr/lib/cryptsetup")),
            None
        );
    }

    #[test]
    fn handler_dir_rejects_world_writable_directory() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/usr/lib/cryptsetup").with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o777,
                uid: 0,
                has_posix_acl: false,
            },
        );
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/usr/lib/cryptsetup")),
            None
        );
    }

    #[test]
    fn handler_dir_returns_the_resolved_symlink_target() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/usr/lib/cryptsetup")
            .with_metadata(
                "/opt/link",
                crate::backend::PathMetadata {
                    is_symlink: true,
                    is_dir: false,
                    mode: 0o777,
                    uid: 1000,
                    has_posix_acl: false,
                },
            )
            .with_link("/opt/link", "/usr/lib/cryptsetup");
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/opt/link")),
            Some(std::path::PathBuf::from("/usr/lib/cryptsetup"))
        );
    }

    #[test]
    fn handler_dir_rejects_symlink_to_untrusted_directory() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/tmp/bad")
            .with_metadata(
                "/tmp/bad",
                crate::backend::PathMetadata {
                    is_symlink: false,
                    is_dir: true,
                    mode: 0o755,
                    uid: 1000,
                    has_posix_acl: false,
                },
            )
            .with_metadata(
                "/opt/link",
                crate::backend::PathMetadata {
                    is_symlink: true,
                    is_dir: false,
                    mode: 0o777,
                    uid: 0,
                    has_posix_acl: false,
                },
            )
            .with_link("/opt/link", "/tmp/bad");
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/opt/link")),
            None
        );
    }

    #[test]
    fn handler_dir_rejects_trusted_dir_under_user_owned_parent() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/home/user/cryptsetup")
            .with_metadata(
                "/home/user",
                crate::backend::PathMetadata {
                    is_symlink: false,
                    is_dir: true,
                    mode: 0o755,
                    uid: 1000,
                    has_posix_acl: false,
                },
            );
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/home/user/cryptsetup")),
            None
        );
    }

    #[test]
    fn handler_dir_accepts_sticky_writable_ancestor() {
        let fs = trusted_chain(
            crate::testkit::FakeFs::new(),
            "/nix/store/abc/lib/cryptsetup",
        )
        .with_metadata(
            "/nix/store",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o1775,
                uid: 0,
                has_posix_acl: false,
            },
        );
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/nix/store/abc/lib/cryptsetup")),
            Some(std::path::PathBuf::from("/nix/store/abc/lib/cryptsetup"))
        );
    }

    #[test]
    fn handler_dir_rejects_acl_directory() {
        let fs = trusted_chain(crate::testkit::FakeFs::new(), "/usr/lib/cryptsetup").with_metadata(
            "/usr/lib/cryptsetup",
            crate::backend::PathMetadata {
                is_symlink: false,
                is_dir: true,
                mode: 0o755,
                uid: 0,
                has_posix_acl: true,
            },
        );
        assert_eq!(
            trusted_handler_dir(&fs, std::path::Path::new("/usr/lib/cryptsetup")),
            None
        );
    }
}
