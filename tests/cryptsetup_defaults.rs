//! Guard against `cryptsetup` changing behavior volcrypt depends on.
//!
//! volcrypt builds `luksFormat` arguments from [`FormatOptions::defaults`], so
//! cryptsetup's compiled-in defaults are the reference. The fixture and help
//! tests always run; the drift tests format disposable images and are marked
//! `#[ignore]` because they need a real cryptsetup and a few seconds each.
//! Run them on cryptsetup version bumps:
//!
//! ```console
//! cargo test --test cryptsetup_defaults -- --ignored
//! ```

use std::io::Write as _;
use std::process::{Command, Stdio};

use volcrypt::actions::{format_plan, CommandPlan, FormatOptions, FormatPbkdf, LuksVersion};
use volcrypt::app::Settings;
use volcrypt::backend::cryptsetup::parse_luks_dump;

/// cryptsetup translates its output; the assertions parse English markers.
fn cryptsetup_command() -> Command {
    let mut command = Command::new("cryptsetup");
    command.env("LC_ALL", "C");
    command
}

/// Excerpt of `cryptsetup --help` from cryptsetup 2.8.8.
const CRYPTSETUP_HELP_FIXTURE: &str = "\
cryptsetup 2.8.8 flags: UDEV BLKID KEYRING KERNEL_CAPI HW_OPAL
Usage: cryptsetup [OPTION...] <action> <action-specific>

Default compiled-in key and passphrase parameters:
\tMaximum keyfile size: 8192kB, Maximum interactive passphrase length 512 (characters)
Default PBKDF for LUKS1: pbkdf2, iteration time: 2000 (ms)
Default PBKDF for LUKS2: argon2id
\tIteration time: 2000, Memory required: 1048576kB, Parallel threads: 4

Default compiled-in device cipher parameters:
\tloop-AES: aes, Key 256 bits
\tplain: aes-xts-plain64, Key: 256 bits, Password hashing: sha256
\tLUKS: aes-xts-plain64, Key: 256 bits, LUKS header hashing: sha256, RNG: /dev/urandom
\tLUKS: Default keysize with XTS mode (two internal keys) will be doubled.
";

/// Compiled-in defaults parsed from `cryptsetup --help`.
#[derive(Debug, PartialEq, Eq)]
struct CompiledDefaults {
    luks1_pbkdf: String,
    luks1_iter_time_ms: u64,
    luks2_pbkdf: String,
    luks2_iter_time_ms: u64,
    luks2_memory_kib: u64,
    luks2_threads: u32,
    luks_cipher: String,
    luks_key_bits: u64,
    luks_header_hash: String,
}

fn number_after(text: &str, marker: &str) -> Option<u64> {
    let rest = text.split_once(marker)?.1;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn value_before_comma(text: &str, marker: &str) -> Option<String> {
    let rest = text.split_once(marker)?.1;
    Some(rest.split(',').next()?.trim().to_string())
}

fn parse_compiled_defaults(help: &str) -> Option<CompiledDefaults> {
    let line = |prefix: &str| {
        help.lines()
            .find(|line| line.trim_start().starts_with(prefix))
    };
    let luks1 = line("Default PBKDF for LUKS1:")?;
    let luks2 = line("Default PBKDF for LUKS2:")?;
    let luks2_detail = line("Iteration time:")?;
    let luks = help
        .lines()
        .find(|line| line.trim_start().starts_with("LUKS:") && line.contains("Key:"))?;
    Some(CompiledDefaults {
        luks1_pbkdf: value_before_comma(luks1, "LUKS1: ")?,
        luks1_iter_time_ms: number_after(luks1, "iteration time: ")?,
        luks2_pbkdf: luks2.split_once("LUKS2: ")?.1.trim().to_string(),
        luks2_iter_time_ms: number_after(luks2_detail, "Iteration time: ")?,
        luks2_memory_kib: number_after(luks2_detail, "Memory required: ")?,
        luks2_threads: number_after(luks2_detail, "Parallel threads: ")? as u32,
        luks_cipher: value_before_comma(luks, "LUKS: ")?,
        luks_key_bits: number_after(luks, "Key: ")?,
        luks_header_hash: value_before_comma(luks, "LUKS header hashing: ")?,
    })
}

fn compare_with_volcrypt_defaults(defaults: &CompiledDefaults) {
    let luks2 = FormatOptions::defaults("/dev/null", LuksVersion::Luks2);
    assert_eq!(
        defaults.luks2_pbkdf, "argon2id",
        "cryptsetup changed its LUKS2 PBKDF default; revisit FormatOptions::defaults"
    );
    match &luks2.pbkdf {
        FormatPbkdf::Argon2id {
            memory_kib,
            iter_time_ms,
            threads,
        } => {
            assert_eq!(
                *iter_time_ms, defaults.luks2_iter_time_ms,
                "cryptsetup changed its LUKS2 iteration time; revisit FormatOptions::defaults"
            );
            assert_eq!(
                *memory_kib, defaults.luks2_memory_kib,
                "cryptsetup changed its LUKS2 memory cost; revisit FormatOptions::defaults"
            );
            assert_eq!(
                *threads, defaults.luks2_threads,
                "cryptsetup changed its LUKS2 parallel threads; revisit FormatOptions::defaults"
            );
        }
        other => panic!("LUKS2 should default to argon2id, got {other:?}"),
    }
    assert_eq!(
        luks2.cipher, defaults.luks_cipher,
        "cryptsetup changed its default LUKS cipher; revisit FormatOptions::defaults"
    );
    // cryptsetup reports the size of one internal key; XTS uses two.
    assert_eq!(
        u64::from(luks2.key_size),
        defaults.luks_key_bits * 2,
        "cryptsetup changed its default LUKS key size; revisit FormatOptions::defaults"
    );
    assert_eq!(
        defaults.luks_header_hash, "sha256",
        "cryptsetup changed its LUKS header hash default; volcrypt does not pass --hash, \
         so decide whether to follow or pin it"
    );

    // volcrypt pins LUKS1 PBKDF2 iterations instead of cryptsetup's time-based
    // calibration; keep the target in sync with cryptsetup's iteration time.
    let luks1 = FormatOptions::defaults("/dev/null", LuksVersion::Luks1);
    assert!(
        matches!(luks1.pbkdf, FormatPbkdf::Pbkdf2 { .. }),
        "LUKS1 should default to PBKDF2"
    );
    assert_eq!(
        defaults.luks1_pbkdf, "pbkdf2",
        "cryptsetup changed its LUKS1 PBKDF default; revisit FormatOptions::defaults"
    );
    assert_eq!(
        Settings::default().target_unlock_secs * 1000.0,
        defaults.luks1_iter_time_ms as f64,
        "cryptsetup changed its LUKS1 iteration time; revisit the pinned iterations \
         and target_unlock_secs"
    );
}

/// `cryptsetup --help` output, or `None` when cryptsetup is absent or mocked.
fn cryptsetup_help() -> Option<String> {
    let output = cryptsetup_command().arg("--help").output().ok()?;
    let help = String::from_utf8_lossy(&output.stdout).into_owned();
    help.contains("Default compiled-in").then_some(help)
}

#[test]
fn fixture_defaults_match_our_format_defaults() {
    let defaults = parse_compiled_defaults(CRYPTSETUP_HELP_FIXTURE).expect("parse fixture");
    compare_with_volcrypt_defaults(&defaults);
}

#[test]
fn installed_cryptsetup_defaults_match_our_format_defaults() {
    let Some(help) = cryptsetup_help() else {
        eprintln!("skipping: a real cryptsetup is not installed");
        return;
    };
    let defaults = parse_compiled_defaults(&help).expect("parse cryptsetup --help");
    compare_with_volcrypt_defaults(&defaults);
}

fn run_plan(plan: &CommandPlan) -> std::process::Output {
    let mut command = Command::new(&plan.program);
    // Plans invoke cryptsetup, whose output the tests parse in English.
    command.env("LC_ALL", "C");
    command.args(&plan.args);
    let Some(stdin) = &plan.stdin else {
        return command.output().expect("run cryptsetup");
    };
    command.stdin(Stdio::piped());
    let mut child = command.spawn().expect("spawn cryptsetup");
    let mut pipe = child.stdin.take().expect("cryptsetup stdin");
    pipe.write_all(stdin).expect("write stdin");
    drop(pipe);
    child.wait_with_output().expect("wait for cryptsetup")
}

fn sparse_image(dir: &tempfile::TempDir, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let image = dir.path().join(name);
    let file = std::fs::File::create(&image).expect("create image");
    file.set_len(32 * 1024 * 1024).expect("size image");
    let key = dir.path().join("keyfile");
    std::fs::write(&key, [7u8; 64]).expect("write keyfile");
    (image, key)
}

fn luks_dump(device: &std::path::Path, args: &[&str]) -> std::process::Output {
    let output = cryptsetup_command()
        .arg("luksDump")
        .args(args)
        .arg(device)
        .output()
        .expect("run cryptsetup luksDump");
    assert!(
        output.status.success(),
        "cryptsetup luksDump failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
#[ignore = "upstream drift: needs a real cryptsetup; run on cryptsetup version bumps"]
fn real_cryptsetup_headers_match_our_format_defaults() {
    if cryptsetup_help().is_none() {
        eprintln!("skipping: a real cryptsetup is not installed");
        return;
    }
    let dir = tempfile::TempDir::new().expect("temp dir");

    let (image, key) = sparse_image(&dir, "luks2.img");
    let mut options =
        FormatOptions::defaults(image.to_string_lossy().into_owned(), LuksVersion::Luks2);
    options.key_file = Some(key);
    let output = run_plan(&format_plan(&options));
    assert!(
        output.status.success(),
        "cryptsetup luksFormat (LUKS2) failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let dump = luks_dump(&image, &["--dump-json-metadata"]);
    let json: serde_json::Value =
        serde_json::from_slice(&dump.stdout).expect("LUKS2 JSON metadata");
    let kdf = &json["keyslots"]["0"]["kdf"];
    assert_eq!(
        kdf["type"].as_str(),
        Some("argon2id"),
        "cryptsetup changed its LUKS2 PBKDF default; revisit FormatOptions::defaults"
    );
    // --pbkdf-memory and --pbkdf-parallel are ceilings: cryptsetup calibrates
    // the effective cost down to the requested time on slower machines.
    let memory = kdf["memory"].as_u64().expect("argon2 memory");
    assert!(
        (1..=1_048_576).contains(&memory),
        "argon2 memory {memory} outside our 1048576 KiB ceiling; \
         cryptsetup changed its LUKS2 memory cost, revisit FormatOptions::defaults"
    );
    let cpus = kdf["cpus"].as_u64().expect("argon2 cpus");
    assert!(
        (1..=4).contains(&cpus),
        "argon2 cpus {cpus} outside our parallel-thread default; \
         cryptsetup changed its LUKS2 parallel threads, revisit FormatOptions::defaults"
    );
    let time_cost = kdf["time"].as_u64().expect("argon2 time cost");
    assert!(
        time_cost >= 4,
        "cryptsetup lowered its minimum argon2 time cost; revisit FormatOptions::defaults"
    );
    assert_eq!(
        json["keyslots"]["0"]["key_size"].as_u64(),
        Some(64),
        "cryptsetup changed the volume key size; revisit FormatOptions::defaults"
    );
    assert_eq!(
        json["segments"]["0"]["encryption"].as_str(),
        Some("aes-xts-plain64"),
        "cryptsetup changed its default LUKS cipher; revisit FormatOptions::defaults"
    );
    assert_eq!(
        json["segments"]["0"]["sector_size"].as_u64(),
        Some(4096),
        "cryptsetup changed its default LUKS2 sector size; volcrypt does not pass \
         --sector-size, so decide whether to follow or pin it"
    );
    assert_eq!(
        json["keyslots"]["0"]["af"]["hash"].as_str(),
        Some("sha256"),
        "cryptsetup changed its LUKS header hash default; volcrypt does not pass --hash"
    );

    let (image, key) = sparse_image(&dir, "luks1.img");
    let mut options =
        FormatOptions::defaults(image.to_string_lossy().into_owned(), LuksVersion::Luks1);
    options.key_file = Some(key);
    let output = run_plan(&format_plan(&options));
    assert!(
        output.status.success(),
        "cryptsetup luksFormat (LUKS1) failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let dump = luks_dump(&image, &[]);
    let header = parse_luks_dump(&String::from_utf8_lossy(&dump.stdout)).expect("parse LUKS1 dump");
    assert_eq!(header.version, 1);
    assert_eq!(header.cipher.as_deref(), Some("aes-xts-plain64"));
    assert_eq!(header.key_size.as_deref(), Some("512 bits"));
    let slot = header
        .keyslots
        .iter()
        .find(|slot| slot.enabled)
        .expect("enabled LUKS1 key slot");
    assert_eq!(
        slot.iterations,
        Some(100_000),
        "cryptsetup no longer honors --pbkdf-force-iterations; revisit FormatOptions::defaults"
    );
}

#[test]
#[ignore = "upstream drift: needs a real cryptsetup; run on cryptsetup version bumps"]
fn real_cryptsetup_benchmark_output_still_parses() {
    if cryptsetup_help().is_none() {
        eprintln!("skipping: a real cryptsetup is not installed");
        return;
    }
    let output = cryptsetup_command()
        .args(["benchmark", "--pbkdf", "argon2id"])
        .output()
        .expect("run cryptsetup benchmark");
    assert!(
        output.status.success(),
        "cryptsetup benchmark failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bench = volcrypt::benchmark::parse(&String::from_utf8_lossy(&output.stdout));
    let argon = bench
        .argon2id
        .expect("parse the argon2id line; cryptsetup changed its benchmark output");
    assert!(argon.iterations_per_sec > 0.0);
    assert!(argon.memory_kib > 0);
    assert!(argon.threads > 0);
}
