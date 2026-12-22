//! LUKS2 reencryption plans.

use std::path::PathBuf;

use anyhow::{bail, Result};

use super::{CommandPlan, HeaderSource};

/// Requested LUKS2 parameter changes for a reencryption.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReencryptRequest {
    pub cipher: Option<String>,
    pub key_size: Option<u32>,
    pub sector_size: Option<u64>,
}

impl ReencryptRequest {
    pub fn is_empty(&self) -> bool {
        self.cipher.is_none() && self.key_size.is_none() && self.sector_size.is_none()
    }
}

/// One `cryptsetup reencrypt` invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReencryptOptions {
    pub device: String,
    pub cipher: Option<String>,
    pub key_size: Option<u32>,
    pub sector_size: Option<u64>,
    pub key_file: Option<PathBuf>,
    pub active_name: Option<String>,
    pub resume_only: bool,
}

/// Build the `cryptsetup reencrypt` command for a start or a resume.
pub fn reencrypt_plan(options: &ReencryptOptions) -> CommandPlan {
    let mut args = vec!["reencrypt".to_string()];
    let mut extra: Vec<String> = Vec::new();
    if options.resume_only {
        extra.push("--resume-only".into());
    }
    if let Some(name) = &options.active_name {
        extra.push("--active-name".into());
        extra.push(name.clone());
    }
    if let Some(cipher) = &options.cipher {
        extra.push("--cipher".into());
        extra.push(cipher.clone());
    }
    if let Some(key_size) = options.key_size {
        extra.push("--key-size".into());
        extra.push(key_size.to_string());
    }
    if let Some(sector_size) = options.sector_size {
        extra.push("--sector-size".into());
        extra.push(sector_size.to_string());
    }
    if let Some(key_file) = &options.key_file {
        extra.push("--key-file".into());
        extra.push(key_file.to_string_lossy().into_owned());
    }
    if options.device.starts_with('-') {
        args.extend(extra);
        args.push("--".into());
        args.push(options.device.clone());
    } else {
        args.push(options.device.clone());
        args.extend(extra);
    }
    CommandPlan::new("cryptsetup", args).with_note(
        "long-running and resumable: reencrypts the volume in place; do not interrupt the device and keep the header backup",
    )
}

/// Resume an interrupted LUKS2 reencryption.
pub fn resume_reencrypt_plan(
    device: &str,
    active_name: Option<&str>,
    header: &HeaderSource,
) -> CommandPlan {
    let mut plan = reencrypt_plan(&ReencryptOptions {
        device: device.to_string(),
        active_name: active_name.map(str::to_string),
        resume_only: true,
        ..Default::default()
    })
    .with_note(
        "resumes an interrupted LUKS2 reencryption; do not interrupt and do not restore an old header over it",
    );
    header.apply(&mut plan);
    plan
}

/// Facts gathered before starting an offline reencryption.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReencryptPreflight {
    pub device: String,
    pub uuid: String,
    pub cipher: Option<String>,
    pub key_size: Option<String>,
    pub sector_size: Option<u64>,
    pub data_offset: Option<u64>,
    pub device_size: Option<String>,
    pub in_use: Vec<String>,
    pub requirements: Vec<String>,
}

/// Validate a closed LUKS2 volume before starting a reencryption.
pub fn preflight_reencryption(
    ctx: &crate::gather::Context<'_>,
    device: &str,
    header: &HeaderSource,
    request: &ReencryptRequest,
) -> Result<ReencryptPreflight> {
    if request.is_empty() {
        bail!("nothing to change: pass --cipher, --key-size and/or --sector-size");
    }
    if request
        .cipher
        .as_deref()
        .is_some_and(|cipher| cipher.trim().is_empty())
    {
        bail!("--cipher must not be empty");
    }
    if request.key_size == Some(0) {
        bail!("--key-size must be positive");
    }
    if request.sector_size == Some(0) {
        bail!("--sector-size must be positive");
    }

    let header_target = header.probe_target(device);
    let luks = match crate::backend::cryptsetup::probe_header(ctx.runner, ctx.fs, &header_target) {
        crate::model::HeaderProbe::Valid(luks) => luks,
        crate::model::HeaderProbe::Bitlk(_) => {
            bail!("{device} is a BitLocker volume; only LUKS2 can be reencrypted")
        }
        crate::model::HeaderProbe::Tcrypt(_) => {
            bail!("{device} is a TrueCrypt/VeraCrypt volume; only LUKS2 can be reencrypted")
        }
        crate::model::HeaderProbe::Plain => {
            bail!("{device} is a plain (non-LUKS) volume; only LUKS2 can be reencrypted")
        }
        crate::model::HeaderProbe::Invalid | crate::model::HeaderProbe::Na => {
            bail!("{device} is not a readable LUKS header; repair or restore it first")
        }
    };
    match luks.version {
        2 => {}
        1 => bail!("{device} is LUKS1; convert it to LUKS2 first: volcrypt convert {device}"),
        version => bail!("unsupported LUKS header version {version}"),
    }
    if luks
        .requirements
        .iter()
        .any(|requirement| requirement.contains("online-reencrypt"))
    {
        bail!(
            "reencryption is already in progress on {device}; resume it instead: volcrypt reencrypt --resume {device} (do not restore an old header over it)"
        );
    }

    let in_use = super::in_place_guard_reasons(ctx.runner, ctx.fs, device);
    if !in_use.is_empty() {
        bail!(
            "device is in use ({}); close/unmount it before reencrypting",
            in_use.join(", ")
        );
    }

    let json = crate::backend::cryptsetup::luks_dump_json(ctx.runner, &header_target);
    let current_sector_size = json.as_ref().and_then(luks2_sector_size);
    let data_offset = json.as_ref().and_then(super::luks2_payload_offset);

    let current_key_size = luks.key_size.as_deref().and_then(parse_key_size_bits);
    let mut unchanged = Vec::new();
    if let Some(cipher) = &request.cipher {
        if luks.cipher.as_deref() == Some(cipher.as_str()) {
            unchanged.push(format!("cipher {cipher}"));
        }
    }
    if let Some(key_size) = request.key_size {
        if current_key_size == Some(key_size) {
            unchanged.push(format!("key size {key_size}"));
        }
    }
    if let Some(sector_size) = request.sector_size {
        if current_sector_size == Some(sector_size) {
            unchanged.push(format!("sector size {sector_size}"));
        }
    }
    let requested = [
        request.cipher.is_some(),
        request.key_size.is_some(),
        request.sector_size.is_some(),
    ]
    .iter()
    .filter(|requested| **requested)
    .count();
    if unchanged.len() == requested {
        bail!(
            "nothing to change: {} already match{}",
            unchanged.join(", "),
            if unchanged.len() == 1 { "es" } else { "" }
        );
    }

    let device_size = ctx
        .fs
        .file_size(device)
        .map(super::format_container_size)
        .or_else(|| crate::backend::lsblk::device_size(ctx.runner, ctx.fs, device));

    Ok(ReencryptPreflight {
        device: device.to_string(),
        uuid: luks.uuid.clone(),
        cipher: luks.cipher.clone(),
        key_size: luks.key_size.clone(),
        sector_size: current_sector_size,
        data_offset,
        device_size,
        in_use,
        requirements: luks.requirements.clone(),
    })
}

fn luks2_sector_size(json: &serde_json::Value) -> Option<u64> {
    let value = json.get("segments")?.get("0")?.get("sector_size")?;
    match value {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn parse_key_size_bits(value: &str) -> Option<u32> {
    value.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn resume_reencrypt_plan_basic() {
        let plan = resume_reencrypt_plan("/dev/sda2", None, &HeaderSource::default());
        assert_eq!(plan.args, vec!["reencrypt", "/dev/sda2", "--resume-only"]);
    }

    #[test]
    fn resume_reencrypt_plan_active_name() {
        let plan = resume_reencrypt_plan("/dev/sda2", Some("vault"), &HeaderSource::default());
        assert_eq!(
            plan.args,
            vec![
                "reencrypt",
                "/dev/sda2",
                "--resume-only",
                "--active-name",
                "vault"
            ]
        );
    }

    #[test]
    fn resume_reencrypt_plan_detached_header() {
        let header = HeaderSource::from_path(Some("/mnt/usb/hdr.img"));
        let plan = resume_reencrypt_plan("/dev/sda2", None, &header);
        assert_eq!(
            plan.args,
            vec![
                "reencrypt",
                "/dev/sda2",
                "--resume-only",
                "--header",
                "/mnt/usb/hdr.img"
            ]
        );
    }

    #[test]
    fn resume_reencrypt_plan_dash_device() {
        let header = HeaderSource::from_path(Some("/mnt/usb/hdr.img"));
        let plan = resume_reencrypt_plan("-bad", Some("vault"), &header);
        assert_eq!(
            plan.args,
            vec![
                "reencrypt",
                "--resume-only",
                "--active-name",
                "vault",
                "--header",
                "/mnt/usb/hdr.img",
                "--",
                "-bad"
            ]
        );
    }

    #[test]
    fn reencrypt_plan_cipher_only() {
        let plan = reencrypt_plan(&ReencryptOptions {
            device: "/dev/sda2".into(),
            cipher: Some("aes-xts-plain64".into()),
            ..Default::default()
        });
        assert_eq!(
            plan.args,
            ["reencrypt", "/dev/sda2", "--cipher", "aes-xts-plain64"]
        );
    }

    #[test]
    fn reencrypt_plan_carries_every_option() {
        let plan = reencrypt_plan(&ReencryptOptions {
            device: "/dev/sda2".into(),
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some(512),
            sector_size: Some(4096),
            key_file: Some("/run/keys/sda2.key".into()),
            ..Default::default()
        });
        assert_eq!(
            plan.args,
            [
                "reencrypt",
                "/dev/sda2",
                "--cipher",
                "aes-xts-plain64",
                "--key-size",
                "512",
                "--sector-size",
                "4096",
                "--key-file",
                "/run/keys/sda2.key"
            ]
        );
        assert!(plan.note.as_deref().unwrap().contains("resumable"));
    }

    #[test]
    fn reencrypt_plan_keeps_options_before_the_terminator() {
        let plan = reencrypt_plan(&ReencryptOptions {
            device: "-disk.img".into(),
            sector_size: Some(4096),
            ..Default::default()
        });
        assert_eq!(
            plan.args,
            ["reencrypt", "--sector-size", "4096", "--", "-disk.img"]
        );
    }

    const LUKS2_CLEAN_DUMP: &str = "\
LUKS header information
Version:        2
UUID:           uuid-2-42
Label:          (no label)

Data segments:
  0: crypt
\toffset: 16777216 [bytes]
\tcipher: aes-xts-plain64
\tsector: 512 [bytes]

Keyslots:
  0: luks2
\tCipher key: 512 bits
\tPBKDF:      argon2id
";

    fn reencrypt_host(runner: &MockRunner, dump: &'static str, json: Option<serde_json::Value>) {
        runner.on("cryptsetup", move |args, _| {
            if args.first().map(String::as_str) == Some("luksDump") {
                if args.iter().any(|arg| arg == "--dump-json-metadata") {
                    return match &json {
                        Some(json) => CommandOutput::ok(json.to_string()),
                        None => CommandOutput::fail(1, "no json"),
                    };
                }
                return CommandOutput::ok(dump);
            }
            CommandOutput::fail(1, "unexpected")
        });
        runner.on("findmnt", |_, _| CommandOutput::ok(""));
        runner.on("lsblk", |_, _| CommandOutput::ok(""));
        runner.on("dmsetup", |_, _| CommandOutput::ok(""));
        runner.on("losetup", |_, _| CommandOutput::ok(""));
    }

    fn sector_json(sector_size: u64) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            // cryptsetup writes the offset in bytes: 16 MiB.
            "segments": {"0": {"offset": "16777216", "sector_size": sector_size}}
        }))
    }

    #[test]
    fn preflight_requires_a_requested_change() {
        let runner = MockRunner::new();
        let fs = FakeFs::new();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let err = preflight_reencryption(
            &ctx,
            "/dev/sda2",
            &HeaderSource::default(),
            &ReencryptRequest::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("nothing to change"));
    }

    #[test]
    fn preflight_refuses_luks1() {
        let runner = MockRunner::new();
        reencrypt_host(&runner, "Version:        1\nUUID:           uuid-1\n", None);
        let fs = FakeFs::new().with_block("/dev/sda2");
        let ctx = crate::gather::Context::new(&runner, &fs);
        let request = ReencryptRequest {
            cipher: Some("aes-xts-plain64".into()),
            ..Default::default()
        };
        let err = preflight_reencryption(&ctx, "/dev/sda2", &HeaderSource::default(), &request)
            .unwrap_err();
        assert!(err.to_string().contains("convert it to LUKS2 first"));
    }

    #[test]
    fn preflight_refuses_an_unreadable_header() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |_, _| {
            CommandOutput::fail(1, "not a luks device")
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let ctx = crate::gather::Context::new(&runner, &fs);
        let request = ReencryptRequest {
            key_size: Some(512),
            ..Default::default()
        };
        let err = preflight_reencryption(&ctx, "/dev/sda2", &HeaderSource::default(), &request)
            .unwrap_err();
        assert!(err.to_string().contains("not a readable LUKS header"));
    }

    #[test]
    fn preflight_refuses_an_in_progress_reencryption() {
        let runner = MockRunner::new();
        reencrypt_host(
            &runner,
            "Version:        2\nUUID:           uuid-2-42\nRequirements:   online-reencrypt-v2\n",
            None,
        );
        let fs = FakeFs::new().with_block("/dev/sda2");
        let ctx = crate::gather::Context::new(&runner, &fs);
        let request = ReencryptRequest {
            cipher: Some("aes-xts-plain64".into()),
            ..Default::default()
        };
        let err = preflight_reencryption(&ctx, "/dev/sda2", &HeaderSource::default(), &request)
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("already in progress"), "{message}");
        assert!(message.contains("reencrypt --resume"), "{message}");
    }

    #[test]
    fn preflight_refuses_a_no_op_request() {
        let runner = MockRunner::new();
        reencrypt_host(&runner, LUKS2_CLEAN_DUMP, sector_json(512));
        let fs = FakeFs::new().with_block("/dev/sda2");
        let ctx = crate::gather::Context::new(&runner, &fs);
        let request = ReencryptRequest {
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some(512),
            sector_size: Some(512),
        };
        let err = preflight_reencryption(&ctx, "/dev/sda2", &HeaderSource::default(), &request)
            .unwrap_err();
        assert!(err.to_string().contains("nothing to change"));
    }

    #[test]
    fn preflight_accepts_a_parameter_change_and_reports_facts() {
        let runner = MockRunner::new();
        reencrypt_host(&runner, LUKS2_CLEAN_DUMP, sector_json(512));
        let fs = FakeFs::new()
            .with_block("/dev/sda2")
            .with_file_size("/dev/sda2", 1_000_000);
        let ctx = crate::gather::Context::new(&runner, &fs);
        let request = ReencryptRequest {
            cipher: Some("aes-xts-plain64".into()),
            key_size: Some(1024),
            sector_size: Some(4096),
        };
        let preflight =
            preflight_reencryption(&ctx, "/dev/sda2", &HeaderSource::default(), &request).unwrap();
        assert_eq!(preflight.device, "/dev/sda2");
        assert_eq!(preflight.uuid, "uuid-2-42");
        assert_eq!(preflight.cipher.as_deref(), Some("aes-xts-plain64"));
        assert_eq!(preflight.key_size.as_deref(), Some("512 bits"));
        assert_eq!(preflight.sector_size, Some(512));
        assert_eq!(preflight.data_offset, Some(32768));
        assert!(preflight.device_size.is_some());
        assert!(preflight.in_use.is_empty());
        assert!(preflight.requirements.is_empty());
    }

    fn luks2_reencrypt_dump() -> &'static str {
        "\
LUKS header information\n\
Version:       \t2\n\
Epoch:         \t3\n\
Metadata area: \t16384 [bytes]\n\
Keyslots area: \t16744448 [bytes]\n\
UUID:          \tuuid-2-42\n\
Label:         \t(no label)\n\
Subsystem:     \t(no subsystem)\n\
Flags:         \t(no flags)\n\
\n\
Data segments:\n\
  0: crypt\n\
\toffset: 16777216 [bytes]\n\
\tlength: (whole device)\n\
\tcipher: aes-xts-plain64\n\
\tsector: 512 [bytes]\n\
\n\
Keyslots:\n\
  0: luks2\n\
\tKey:        512 bits\n\
\tPriority:   normal\n\
\tCipher:     aes-xts-plain64\n\
\tCipher key: 512 bits\n\
\tPBKDF:      argon2id\n\
\tTime cost:  4\n\
\tMemory:     1048576\n\
\tThreads:    4\n\
\tSalt:       aa\n\
\tAF stripes: 4000\n\
\tAF hash:    sha256\n\
\tArea offset:32768 [bytes]\n\
\tArea length:258048 [bytes]\n\
\tDigest ID:  0\n\
Tokens:\n\
Digests:\n\
  0: pbkdf2\n\
\tHash:       sha256\n\
\tIterations: 1000\n\
\tSalt:       bb\n\
\tDigest:     cc\n\
Requirements:\tonline-reencrypt-v2\n"
    }

    #[test]
    fn ensure_no_reencryption_blocks_in_progress_volume() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("luksDump") {
                return CommandOutput::ok(luks2_reencrypt_dump());
            }
            CommandOutput::fail(1, "no")
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let ctx = crate::gather::Context::new(&runner, &fs);
        let err =
            crate::actions::ensure_no_reencryption(&ctx, "/dev/sda2", "/dev/sda2").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("reencryption is in progress"), "{msg}");
        assert!(
            msg.contains("volcrypt reencrypt --resume /dev/sda2"),
            "{msg}"
        );
        assert!(msg.contains("do not restore an old header"), "{msg}");
    }

    #[test]
    fn ensure_no_reencryption_allows_clean_volume() {
        let runner = MockRunner::new();
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("luksDump") {
                return CommandOutput::ok(
                    "\
LUKS header information\n\
Version:       \t2\n\
UUID:          \tuuid-2-42\n\
Label:         \t(no label)\n\
Subsystem:     \t(no subsystem)\n\
Cipher:        \taes-xts-plain64\n\
Cipher key:    \t512 bits\n\
PBKDF:         \targon2id\n\
Time cost:     \t4\n\
Memory:        \t1048576\n\
Threads:       \t4\n\
Keyslots:\n\
  0: luks2\n\
\tKey:        512 bits\n\
\tPriority:   normal\n\
\tCipher:     aes-xts-plain64\n\
\tCipher key: 512 bits\n\
\tPBKDF:      argon2id\n\
\tTime cost:  4\n\
\tMemory:     1048576\n\
\tThreads:    4\n\
\tSalt:       aa\n\
\tAF stripes: 4000\n\
\tAF hash:    sha256\n\
\tArea offset:32768 [bytes]\n\
\tArea length:258048 [bytes]\n\
\tDigest ID:  0\n\
Tokens:\n",
                );
            }
            CommandOutput::fail(1, "no")
        });
        let fs = FakeFs::new().with_block("/dev/sda2");
        let ctx = crate::gather::Context::new(&runner, &fs);
        crate::actions::ensure_no_reencryption(&ctx, "/dev/sda2", "/dev/sda2").unwrap();
    }
}
