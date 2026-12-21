//! Hardware token enrollment planning (`systemd-cryptenroll`).

use std::path::Path;

use crate::actions::CommandPlan;
use crate::backend::{CommandRunner, FsProbe};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum HardwareTokenKind {
    Fido2,
    Tpm2,
    Pkcs11,
}

impl HardwareTokenKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Fido2 => "fido2",
            Self::Tpm2 => "tpm2",
            Self::Pkcs11 => "pkcs11",
        }
    }

    pub fn token_type_prefix(self) -> &'static str {
        match self {
            Self::Fido2 => "systemd-fido2",
            Self::Tpm2 => "systemd-tpm2",
            Self::Pkcs11 => "systemd-pkcs11",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fido2EnrollOptions {
    pub device: String,
    pub with_client_pin: bool,
    pub with_user_presence: bool,
    pub with_user_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2EnrollOptions {
    pub device: String,
    pub pcrs: String,
    pub with_pin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs11EnrollOptions {
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardwareEnrollOptions {
    Fido2(Fido2EnrollOptions),
    Tpm2(Tpm2EnrollOptions),
    Pkcs11(Pkcs11EnrollOptions),
}

impl HardwareEnrollOptions {
    pub fn kind(&self) -> HardwareTokenKind {
        match self {
            Self::Fido2(_) => HardwareTokenKind::Fido2,
            Self::Tpm2(_) => HardwareTokenKind::Tpm2,
            Self::Pkcs11(_) => HardwareTokenKind::Pkcs11,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Fido2(options) => {
                let mut parts = vec![format!("device={}", options.device)];
                parts.push(format!("client-pin={}", yes_no(options.with_client_pin)));
                parts.push(format!(
                    "user-presence={}",
                    yes_no(options.with_user_presence)
                ));
                parts.push(format!(
                    "user-verification={}",
                    yes_no(options.with_user_verification)
                ));
                parts.join(", ")
            }
            Self::Tpm2(options) => {
                let mut parts = vec![format!("device={}", options.device)];
                let pcrs = if options.pcrs.is_empty() {
                    "<none>".to_string()
                } else {
                    options.pcrs.clone()
                };
                parts.push(format!("pcrs={pcrs}"));
                parts.push(format!("pin={}", yes_no(options.with_pin)));
                parts.join(", ")
            }
            Self::Pkcs11(options) => format!("uri={}", options.uri),
        }
    }

    pub fn needs_pin(&self) -> bool {
        match self {
            Self::Fido2(options) => options.with_client_pin,
            Self::Tpm2(options) => options.with_pin,
            Self::Pkcs11(_) => false,
        }
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

pub const FIDO2_CREDENTIAL_NAME: &str = "cryptenroll.fido2-pin";
pub const TPM2_CREDENTIAL_NAME: &str = "cryptenroll.new-tpm2-pin";

pub fn credential_name(options: &HardwareEnrollOptions) -> &'static str {
    match options {
        HardwareEnrollOptions::Fido2(_) => FIDO2_CREDENTIAL_NAME,
        HardwareEnrollOptions::Tpm2(_) => TPM2_CREDENTIAL_NAME,
        HardwareEnrollOptions::Pkcs11(_) => "cryptenroll.pkcs11-pin",
    }
}

pub fn resolve_systemd_cryptenroll(fs: &dyn FsProbe) -> Option<String> {
    const CANDIDATES: &[&str] = &[
        "/usr/bin/systemd-cryptenroll",
        "/bin/systemd-cryptenroll",
        "/usr/sbin/systemd-cryptenroll",
        "/sbin/systemd-cryptenroll",
        "/run/current-system/sw/bin/systemd-cryptenroll",
    ];
    for candidate in CANDIDATES {
        if fs.path_exists(candidate) {
            return Some((*candidate).to_string());
        }
    }
    None
}

pub fn parse_systemd_cryptenroll_version(output: &str) -> Option<u32> {
    let line = output.lines().next()?.trim();
    let rest = line.strip_prefix("systemd ")?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

pub fn systemd_cryptenroll_version(runner: &dyn CommandRunner, program: &str) -> Option<u32> {
    let out = runner.run(program, &["--version"]);
    if !out.success {
        return None;
    }
    parse_systemd_cryptenroll_version(&out.stdout)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockSource {
    KeyFile(std::path::PathBuf),
    Fido2 { device: String },
    Tpm2 { device: String },
}

impl UnlockSource {
    pub fn describe(&self) -> String {
        match self {
            Self::KeyFile(path) => format!("key file {}", path.display()),
            Self::Fido2 { device } => format!("fido2 device {device}"),
            Self::Tpm2 { device } => format!("tpm2 device {device}"),
        }
    }

    pub fn is_hardware(&self) -> bool {
        !matches!(self, Self::KeyFile(_))
    }
}

pub fn systemd_cryptenroll_wipe_slot_plan(
    program: &str,
    device: &str,
    slot: u32,
    unlock: &UnlockSource,
) -> CommandPlan {
    let mut args: Vec<String> = vec![format!("--wipe-slot={slot}")];
    match unlock {
        UnlockSource::KeyFile(path) => {
            args.push("--unlock-key-file".into());
            args.push(path.to_string_lossy().into_owned());
        }
        UnlockSource::Fido2 { device } => args.push(format!("--unlock-fido2-device={device}")),
        UnlockSource::Tpm2 { device } => args.push(format!("--unlock-tpm2-device={device}")),
    }
    if device.starts_with('-') {
        args.push("--".into());
    }
    args.push(device.to_string());
    let mut plan =
        CommandPlan::new(program, args).with_note("wipe a LUKS keyslot using a hardware token");
    if unlock.is_hardware() {
        plan.interactive = true;
    }
    plan
}

pub fn systemd_cryptenroll_plan(
    program: &str,
    device: &str,
    options: &HardwareEnrollOptions,
    unlock: &UnlockSource,
    credentials_dir: Option<&Path>,
) -> CommandPlan {
    let mut args: Vec<String> = match unlock {
        UnlockSource::KeyFile(path) => vec![
            "--unlock-key-file".into(),
            path.to_string_lossy().into_owned(),
        ],
        UnlockSource::Fido2 { device } => vec![format!("--unlock-fido2-device={device}")],
        UnlockSource::Tpm2 { device } => vec![format!("--unlock-tpm2-device={device}")],
    };
    match options {
        HardwareEnrollOptions::Fido2(options) => {
            args.push(format!("--fido2-device={}", options.device));
            args.push(format!(
                "--fido2-with-client-pin={}",
                yes_no(options.with_client_pin)
            ));
            args.push(format!(
                "--fido2-with-user-presence={}",
                yes_no(options.with_user_presence)
            ));
            args.push(format!(
                "--fido2-with-user-verification={}",
                yes_no(options.with_user_verification)
            ));
        }
        HardwareEnrollOptions::Tpm2(options) => {
            args.push(format!("--tpm2-device={}", options.device));
            args.push(format!("--tpm2-pcrs={}", options.pcrs));
            args.push(format!("--tpm2-with-pin={}", yes_no(options.with_pin)));
        }
        HardwareEnrollOptions::Pkcs11(options) => {
            args.push(format!("--pkcs11-token-uri={}", options.uri));
        }
    }
    if device.starts_with('-') {
        args.push("--".into());
    }
    args.push(device.to_string());
    let mut plan = CommandPlan::new(program, args)
        .with_note(format!("enroll {} token", options.kind().label()));
    if let Some(dir) = credentials_dir {
        plan = plan.with_env("CREDENTIALS_DIRECTORY", dir.to_string_lossy().into_owned());
    }
    if unlock.is_hardware() {
        plan.interactive = true;
    }
    plan
}

pub fn crypttab_token_options(options: &HardwareEnrollOptions) -> Vec<String> {
    match options {
        HardwareEnrollOptions::Fido2(options) => {
            vec![format!("fido2-device={}", options.device)]
        }
        HardwareEnrollOptions::Tpm2(options) => {
            let mut out = vec![format!("tpm2-device={}", options.device)];
            if !options.pcrs.is_empty() {
                out.push(format!("tpm2-pcrs={}", options.pcrs));
            }
            if options.with_pin {
                out.push("tpm2-pin=yes".into());
            }
            out
        }
        HardwareEnrollOptions::Pkcs11(options) => {
            vec![format!("pkcs11-uri={}", options.uri)]
        }
    }
}

fn option_key(option: &str) -> &str {
    option.split_once('=').map(|(key, _)| key).unwrap_or(option)
}

fn is_replaced_key(key: &str) -> bool {
    matches!(
        key,
        "fido2-device" | "tpm2-device" | "tpm2-pcrs" | "pkcs11-uri"
    )
}

pub fn merge_token_options(existing: &[String], additions: &[String]) -> Vec<String> {
    let mut merged = existing.to_vec();
    for addition in additions {
        let add_key = option_key(addition);
        if is_replaced_key(add_key) {
            if let Some(pos) = merged
                .iter()
                .position(|existing| option_key(existing) == add_key)
            {
                merged[pos] = addition.clone();
                continue;
            }
        } else if merged.iter().any(|existing| existing == addition) {
            continue;
        }
        merged.push(addition.clone());
    }
    merged
}

pub fn is_valid_device_path(value: &str) -> bool {
    value == "auto"
        || (value.starts_with('/')
            && !value.starts_with('-')
            && !value
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control() || ch == ','))
}

pub fn is_valid_pcrs(value: &str) -> bool {
    !value.starts_with('-')
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == ',')
}

pub fn is_valid_pin(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|ch| ch == '\0' || ch == '\n' || ch == '\r')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::MockRunner;
    use std::path::PathBuf;

    #[test]
    fn version_parser_handles_common_forms() {
        assert_eq!(
            parse_systemd_cryptenroll_version("systemd 252 (252.5-2ubuntu3)"),
            Some(252)
        );
        assert_eq!(
            parse_systemd_cryptenroll_version("systemd 255 (255.4-1)"),
            Some(255)
        );
        assert_eq!(
            parse_systemd_cryptenroll_version("systemd 256~rc1"),
            Some(256)
        );
        assert_eq!(parse_systemd_cryptenroll_version("garbage"), None);
        assert_eq!(parse_systemd_cryptenroll_version("systemd "), None);
        assert_eq!(parse_systemd_cryptenroll_version(""), None);
    }

    #[test]
    fn version_command_parses_stdout() {
        let runner = MockRunner::new();
        runner.on("systemd-cryptenroll", |args, _| {
            assert_eq!(args, ["--version"]);
            CommandOutput::ok("systemd 256 (256-1)\n")
        });
        assert_eq!(
            systemd_cryptenroll_version(&runner, "systemd-cryptenroll"),
            Some(256)
        );
    }

    #[test]
    fn fido2_plan_builds_expected_argv() {
        let plan = systemd_cryptenroll_plan(
            "systemd-cryptenroll",
            "/dev/sdX",
            &HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
                device: "auto".into(),
                with_client_pin: true,
                with_user_presence: false,
                with_user_verification: true,
            }),
            &UnlockSource::KeyFile(PathBuf::from("/run/key")),
            Some(Path::new("/run/cred")),
        );
        assert_eq!(
            plan.args,
            vec![
                "--unlock-key-file",
                "/run/key",
                "--fido2-device=auto",
                "--fido2-with-client-pin=yes",
                "--fido2-with-user-presence=no",
                "--fido2-with-user-verification=yes",
                "/dev/sdX",
            ]
        );
        assert_eq!(plan.program, "systemd-cryptenroll");
        assert_eq!(
            plan.env,
            vec![("CREDENTIALS_DIRECTORY".to_string(), "/run/cred".to_string())]
        );
    }

    #[test]
    fn tpm2_plan_handles_empty_pcrs_and_dashed_device() {
        let plan = systemd_cryptenroll_plan(
            "systemd-cryptenroll",
            "-dev",
            &HardwareEnrollOptions::Tpm2(Tpm2EnrollOptions {
                device: "/dev/tpmrm0".into(),
                pcrs: String::new(),
                with_pin: false,
            }),
            &UnlockSource::KeyFile(PathBuf::from("/run/key")),
            None,
        );
        assert_eq!(
            plan.args,
            vec![
                "--unlock-key-file",
                "/run/key",
                "--tpm2-device=/dev/tpmrm0",
                "--tpm2-pcrs=",
                "--tpm2-with-pin=no",
                "--",
                "-dev",
            ]
        );
        assert!(plan.env.is_empty());
    }

    #[test]
    fn plan_shell_line_never_contains_pin() {
        let plan = systemd_cryptenroll_plan(
            "systemd-cryptenroll",
            "/dev/sdX",
            &HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
                device: "auto".into(),
                with_client_pin: true,
                with_user_presence: true,
                with_user_verification: false,
            }),
            &UnlockSource::KeyFile(PathBuf::from("/run/key")),
            Some(Path::new("/run/cred")),
        );
        let line = plan.shell_line();
        assert!(!line.contains("supersecret"));
        assert!(!line.contains("CREDENTIALS_DIRECTORY"));
    }

    #[test]
    fn crypttab_options_and_merge() {
        let opts = HardwareEnrollOptions::Tpm2(Tpm2EnrollOptions {
            device: "auto".into(),
            pcrs: "7+11".into(),
            with_pin: true,
        });
        assert_eq!(
            crypttab_token_options(&opts),
            vec![
                "tpm2-device=auto".to_string(),
                "tpm2-pcrs=7+11".to_string(),
                "tpm2-pin=yes".to_string()
            ]
        );
        let merged = merge_token_options(
            &[
                "discard".into(),
                "tpm2-device=/dev/tpmrm0".into(),
                "nofail".into(),
            ],
            &["tpm2-device=auto".into(), "tpm2-pcrs=7".into()],
        );
        assert_eq!(
            merged,
            vec![
                "discard".to_string(),
                "tpm2-device=auto".to_string(),
                "nofail".to_string(),
                "tpm2-pcrs=7".to_string()
            ]
        );
    }

    #[test]
    fn merge_does_not_duplicate_plain_options() {
        let merged = merge_token_options(&["discard".into()], &["discard".into(), "nofail".into()]);
        assert_eq!(merged, vec!["discard".to_string(), "nofail".to_string()]);
    }

    #[test]
    fn device_and_pcr_validation() {
        assert!(is_valid_device_path("auto"));
        assert!(is_valid_device_path("/dev/hidraw1"));
        assert!(!is_valid_device_path("-bad"));
        assert!(!is_valid_device_path("bad path"));
        assert!(!is_valid_device_path(""));
        assert!(!is_valid_device_path("/dev/has space"));
        assert!(!is_valid_device_path("/dev/\nnewline"));
        assert!(!is_valid_device_path("relative/path"));
        assert!(!is_valid_device_path("/dev/hidraw,1"));
        assert!(!is_valid_device_path("/dev/tpmrm0,extra"));
        assert!(is_valid_pcrs("7"));
        assert!(is_valid_pcrs("7+11"));
        assert!(is_valid_pcrs("7:sha256"));
        assert!(is_valid_pcrs(""));
        assert!(!is_valid_pcrs("-7"));
        assert!(!is_valid_pcrs("7 11"));
        assert!(!is_valid_pcrs("7\t11"));
        assert!(!is_valid_pcrs("7\n11"));
        assert!(!is_valid_pcrs("7,11"));
        assert!(!is_valid_pcrs("7=sha256,deadbeef"));
    }

    #[test]
    fn pin_validation() {
        assert!(is_valid_pin("1234"));
        assert!(is_valid_pin("pass phrase with spaces"));
        assert!(is_valid_pin("unicode-✓"));
        assert!(!is_valid_pin(""));
        assert!(!is_valid_pin("has\0nul"));
        assert!(!is_valid_pin("has\nnewline"));
        assert!(!is_valid_pin("has\rreturn"));
    }

    #[test]
    fn credential_names_match_systemd_contract() {
        // Verified against systemd v256+ man page and systemd source
        // (src/cryptenroll/cryptenroll-tpm2.c get_pin() uses
        //  credential = "cryptenroll.new-tpm2-pin" for enrollment; unlock uses
        //  "cryptenroll.tpm2-pin"). See
        //  https://www.freedesktop.org/software/systemd/man/systemd-cryptenroll.html
        //  "Credentials" section.
        assert_eq!(TPM2_CREDENTIAL_NAME, "cryptenroll.new-tpm2-pin");
        assert_eq!(FIDO2_CREDENTIAL_NAME, "cryptenroll.fido2-pin");
        let tpm2 = HardwareEnrollOptions::Tpm2(Tpm2EnrollOptions {
            device: "auto".into(),
            pcrs: String::new(),
            with_pin: true,
        });
        let fido2 = HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
            device: "auto".into(),
            with_client_pin: true,
            with_user_presence: true,
            with_user_verification: false,
        });
        assert_eq!(credential_name(&tpm2), "cryptenroll.new-tpm2-pin");
        assert_eq!(credential_name(&fido2), "cryptenroll.fido2-pin");
    }

    #[test]
    fn crypttab_token_options_fido2_and_tpm2() {
        let fido2 = HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
            device: "auto".into(),
            with_client_pin: false,
            with_user_presence: true,
            with_user_verification: false,
        });
        assert_eq!(
            crypttab_token_options(&fido2),
            vec!["fido2-device=auto".to_string()]
        );

        let fido2_explicit = HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
            device: "/dev/hidraw1".into(),
            with_client_pin: true,
            with_user_presence: false,
            with_user_verification: true,
        });
        assert_eq!(
            crypttab_token_options(&fido2_explicit),
            vec!["fido2-device=/dev/hidraw1".to_string()]
        );

        let tpm2_empty_pcrs = HardwareEnrollOptions::Tpm2(Tpm2EnrollOptions {
            device: "auto".into(),
            pcrs: String::new(),
            with_pin: false,
        });
        assert_eq!(
            crypttab_token_options(&tpm2_empty_pcrs),
            vec!["tpm2-device=auto".to_string()]
        );

        let tpm2_pcrs_pin = HardwareEnrollOptions::Tpm2(Tpm2EnrollOptions {
            device: "/dev/tpmrm0".into(),
            pcrs: "7+14".into(),
            with_pin: true,
        });
        assert_eq!(
            crypttab_token_options(&tpm2_pcrs_pin),
            vec![
                "tpm2-device=/dev/tpmrm0".to_string(),
                "tpm2-pcrs=7+14".to_string(),
                "tpm2-pin=yes".to_string()
            ]
        );

        let pkcs11 = HardwareEnrollOptions::Pkcs11(Pkcs11EnrollOptions {
            uri: "pkcs11:token=YubiKey".into(),
        });
        assert_eq!(
            crypttab_token_options(&pkcs11),
            vec!["pkcs11-uri=pkcs11:token=YubiKey".to_string()]
        );
    }

    #[test]
    fn systemd_cryptenroll_plan_pkcs11() {
        let options = HardwareEnrollOptions::Pkcs11(Pkcs11EnrollOptions {
            uri: "pkcs11:token=YubiKey".into(),
        });
        let plan = systemd_cryptenroll_plan(
            "/usr/bin/systemd-cryptenroll",
            "/dev/sda1",
            &options,
            &UnlockSource::KeyFile(PathBuf::from("/tmp/key")),
            None,
        );
        assert_eq!(
            plan.args,
            vec![
                "--unlock-key-file",
                "/tmp/key",
                "--pkcs11-token-uri=pkcs11:token=YubiKey",
                "/dev/sda1",
            ]
        );
        assert!(!plan.shell_line().contains("pkcs11-uri="));
        assert!(plan.shell_line().contains("--pkcs11-token-uri="));
    }

    #[test]
    fn merge_token_options_replaces_and_preserves_order() {
        let merged = merge_token_options(
            &[
                "discard".into(),
                "fido2-device=/dev/old".into(),
                "nofail".into(),
            ],
            &["fido2-device=auto".into()],
        );
        assert_eq!(
            merged,
            vec![
                "discard".to_string(),
                "fido2-device=auto".to_string(),
                "nofail".to_string(),
            ]
        );

        let merged = merge_token_options(
            &["discard".into(), "tpm2-pcrs=1".into(), "nofail".into()],
            &["tpm2-pcrs=7+11".into()],
        );
        assert_eq!(
            merged,
            vec![
                "discard".to_string(),
                "tpm2-pcrs=7+11".to_string(),
                "nofail".to_string(),
            ]
        );

        // Exact duplicate not appended.
        let merged = merge_token_options(
            &["discard".into(), "tpm2-pin=yes".into()],
            &["tpm2-pin=yes".into()],
        );
        assert_eq!(
            merged,
            vec!["discard".to_string(), "tpm2-pin=yes".to_string()]
        );
    }

    #[test]
    fn describe_and_plan_do_not_leak_pin() {
        let secret = "supersecret-pin-value";
        let opts = HardwareEnrollOptions::Tpm2(Tpm2EnrollOptions {
            device: "auto".into(),
            pcrs: "7".into(),
            with_pin: true,
        });
        let desc = opts.describe();
        assert!(!desc.contains(secret));
        assert!(desc.contains("pin=yes"));

        let plan = systemd_cryptenroll_plan(
            "systemd-cryptenroll",
            "/dev/sdX",
            &opts,
            &UnlockSource::KeyFile(PathBuf::from("/run/key")),
            Some(Path::new("/run/cred")),
        );
        let line = plan.shell_line();
        assert!(!line.contains(secret));
        assert!(!line.contains("CREDENTIALS_DIRECTORY"));
        assert!(!line.contains("new-tpm2-pin"));
    }

    #[test]
    fn version_command_none_on_failure() {
        let runner = MockRunner::new();
        runner.on("systemd-cryptenroll", |args, _| {
            assert_eq!(args, ["--version"]);
            CommandOutput::fail(1, "boom")
        });
        assert_eq!(
            systemd_cryptenroll_version(&runner, "systemd-cryptenroll"),
            None
        );
    }

    #[test]
    fn cryptenroll_plan_is_interactive_for_hardware_unlock() {
        let plan = systemd_cryptenroll_plan(
            "systemd-cryptenroll",
            "/dev/sdX",
            &HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
                device: "auto".into(),
                with_client_pin: false,
                with_user_presence: true,
                with_user_verification: false,
            }),
            &UnlockSource::Fido2 {
                device: "/dev/hidraw0".into(),
            },
            None,
        );
        assert!(plan.interactive);
    }

    #[test]
    fn cryptenroll_plan_is_not_interactive_for_keyfile_unlock() {
        let plan = systemd_cryptenroll_plan(
            "systemd-cryptenroll",
            "/dev/sdX",
            &HardwareEnrollOptions::Fido2(Fido2EnrollOptions {
                device: "auto".into(),
                with_client_pin: false,
                with_user_presence: true,
                with_user_verification: false,
            }),
            &UnlockSource::KeyFile(PathBuf::from("/run/key")),
            None,
        );
        assert!(!plan.interactive);
    }

    #[test]
    fn wipe_slot_plan_is_interactive_for_hardware_unlock() {
        let plan = systemd_cryptenroll_wipe_slot_plan(
            "systemd-cryptenroll",
            "/dev/sdX",
            2,
            &UnlockSource::Fido2 {
                device: "auto".into(),
            },
        );
        assert!(plan.interactive);
    }
}
