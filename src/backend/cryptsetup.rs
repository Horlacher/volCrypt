//! `cryptsetup` invocation helpers and output parsers.

use crate::backend::{CommandOutput, CommandRunner, FsProbe};
use crate::model::{HeaderProbe, KeySlot, LuksHeader, OpenMode};

/// Run `cryptsetup luksDump <device>`.
pub fn luks_dump(runner: &dyn CommandRunner, device: &str) -> CommandOutput {
    runner.run("cryptsetup", &["luksDump", device])
}

/// Run `cryptsetup luksUUID <device>` and return the trimmed UUID.
pub fn luks_uuid(runner: &dyn CommandRunner, device: &str) -> Option<String> {
    let out = runner.run("cryptsetup", &["luksUUID", device]);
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
    let out = runner.run("cryptsetup", &["config", "--label-get", device]);
    if !out.success {
        return None;
    }
    let label = out.stdout.trim();
    if label.is_empty() {
        None
    } else {
        Some(label.to_string())
    }
}

/// Probe a path for a LUKS header, mirroring `luks_inspect`: block device or
/// regular file, `luksDump` success gate, label fallback.
pub fn probe_header(runner: &dyn CommandRunner, fs: &dyn FsProbe, device: &str) -> HeaderProbe {
    if !(fs.is_block_device(device) || fs.is_regular_file(device)) {
        return HeaderProbe::Na;
    }
    let dump = luks_dump(runner, device);
    if !dump.success {
        return HeaderProbe::Invalid;
    }
    let mut header = match parse_luks_dump(&dump.stdout) {
        Some(header) => header,
        None => return HeaderProbe::Invalid,
    };
    if header.label.is_none() {
        header.label = config_label(runner, device);
    }
    HeaderProbe::Valid(header)
}

/// Parse a LUKS1/LUKS2 `luksDump` blob.
pub fn parse_luks_dump(text: &str) -> Option<LuksHeader> {
    let version: u8 = get_field(text, "Version")?.trim().parse().ok()?;
    let uuid = get_field(text, "UUID").unwrap_or_default();
    let label = get_field(text, "Label");
    let mut header = LuksHeader {
        version,
        uuid,
        label,
        cipher: None,
        key_size: None,
        pbkdf: None,
        keyslots: Vec::new(),
        tokens: Vec::new(),
    };
    match version {
        1 => parse_luks1(text, &mut header),
        2 => parse_luks2(text, &mut header),
        _ => {}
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

    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Keyslots:") {
            if let Some(slot) = current.take() {
                header.keyslots.push(slot);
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
                        _ => {}
                    }
                }
            }
        } else if in_tokens {
            if let Some((key, value)) = trimmed.split_once(':') {
                if key.trim().parse::<u32>().is_ok() {
                    header
                        .tokens
                        .push(format!("{}:{}", key.trim(), value.trim()));
                }
            }
        }
    }
    if let Some(slot) = current {
        header.keyslots.push(slot);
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

/// Parsed `cryptsetup status <mapper>` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptsetupStatus {
    pub device: Option<String>,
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
    let out = runner.run("cryptsetup", &["status", mapper]);
    if !out.success {
        return CryptsetupStatus::default();
    }
    parse_status(&out.stdout)
}

/// The backing device reported by `cryptsetup status` (the `device:` line).
pub fn status_device(runner: &dyn CommandRunner, mapper: &str) -> Option<String> {
    status(runner, mapper).device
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
        assert_eq!(header.tokens, ["0:systemd-fido2"]);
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
    fn parses_truncated_or_garbage_luks_dump_without_panicking() {
        let truncated = "LUKS header information\nVersion:        2\n";
        let header = parse_luks_dump(truncated).expect("minimal versioned header should parse");
        assert_eq!(header.version, 2);
        assert!(header.keyslots.is_empty());

        let garbage = "not a luks dump at all";
        assert!(parse_luks_dump(garbage).is_none());
    }
}
