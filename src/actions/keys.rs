//! Key-slot planning.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::backend::{cryptsetup, CommandRunner};
use crate::model::{KeySlot, LuksHeader};

use super::{CommandPlan, PlanStep, TokenAuthorize};

/// Computed removal set for a token/keyslot compound removal.
///
/// All slot/token ids are enabled/real only (stale links ignored) and sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPathRemoval {
    /// Enabled slots that would be removed.
    pub slots_to_remove: Vec<u32>,
    /// Tokens that would be removed.
    pub tokens_to_remove: Vec<u32>,
    /// Slots kept because another token also references them: (slot, other token ids).
    pub kept_slots: Vec<(u32, Vec<u32>)>,
    /// Tokens kept because they also unlock another enabled slot: (token, other slot ids).
    pub kept_tokens: Vec<(u32, Vec<u32>)>,
}

fn enabled_slot_set(header: &LuksHeader) -> BTreeSet<u32> {
    header.enabled_slots().iter().map(|s| s.id).collect()
}

fn token_enabled_links(header: &LuksHeader, token_id: u32) -> BTreeSet<u32> {
    let enabled = enabled_slot_set(header);
    header
        .tokens
        .iter()
        .find(|t| t.id == token_id)
        .map(|t| {
            t.keyslots
                .iter()
                .copied()
                .filter(|s| enabled.contains(s))
                .collect()
        })
        .unwrap_or_default()
}

/// Compute the removal set when removing key slot `slot`.
///
/// Tokens whose enabled-linked set is exactly `{slot}` are removed with it.
/// Tokens that also unlock other enabled slots are kept and reported.
pub fn removal_from_slot(header: &LuksHeader, slot: u32) -> UnlockPathRemoval {
    let enabled = enabled_slot_set(header);
    let slots_to_remove = if enabled.contains(&slot) {
        vec![slot]
    } else {
        Vec::new()
    };

    let mut tokens_to_remove = Vec::new();
    let mut kept_tokens = Vec::new();
    for token in &header.tokens {
        let linked: BTreeSet<u32> = token
            .keyslots
            .iter()
            .copied()
            .filter(|s| enabled.contains(s))
            .collect();
        if !linked.contains(&slot) {
            continue;
        }
        let others: Vec<u32> = linked.iter().copied().filter(|s| *s != slot).collect();
        if others.is_empty() {
            tokens_to_remove.push(token.id);
        } else {
            kept_tokens.push((token.id, others));
        }
    }
    tokens_to_remove.sort();
    tokens_to_remove.dedup();
    kept_tokens.sort_by_key(|(id, _)| *id);

    UnlockPathRemoval {
        slots_to_remove,
        tokens_to_remove,
        kept_slots: Vec::new(),
        kept_tokens,
    }
}

/// Compute the removal set when removing token `token_id`.
///
/// Enabled slots linked only by this token are removed with it. Slots also
/// referenced by another token are kept and reported. A token with no enabled
/// links removes no slots.
pub fn removal_from_token(header: &LuksHeader, token_id: u32) -> UnlockPathRemoval {
    let enabled = enabled_slot_set(header);
    let mine = token_enabled_links(header, token_id);

    let mut slots_to_remove = Vec::new();
    let mut kept_slots = Vec::new();
    for slot in &mine {
        let other_tokens: Vec<u32> = header
            .tokens
            .iter()
            .filter(|t| t.id != token_id)
            .filter(|t| t.keyslots.iter().any(|s| s == slot && enabled.contains(s)))
            .map(|t| t.id)
            .collect();
        if other_tokens.is_empty() {
            slots_to_remove.push(*slot);
        } else {
            let mut others = other_tokens;
            others.sort();
            others.dedup();
            kept_slots.push((*slot, others));
        }
    }
    slots_to_remove.sort();
    slots_to_remove.dedup();
    kept_slots.sort_by_key(|(id, _)| *id);

    let tokens_to_remove = if header.tokens.iter().any(|t| t.id == token_id) {
        vec![token_id]
    } else {
        // Token already absent: nothing to remove; keep computation harmless.
        Vec::new()
    };

    UnlockPathRemoval {
        slots_to_remove,
        tokens_to_remove,
        kept_slots,
        kept_tokens: Vec::new(),
    }
}

/// Whether applying `removal` would leave no usable (enabled) key slot.
pub fn removal_guard_refuses(header: &LuksHeader, removal: &UnlockPathRemoval) -> bool {
    if removal.slots_to_remove.is_empty() {
        return false;
    }
    let enabled = enabled_slot_set(header);
    let remove: BTreeSet<u32> = removal.slots_to_remove.iter().copied().collect();
    let remaining = enabled.difference(&remove).count();
    remaining == 0
}

pub fn verify_key_plan(device: &str, key_file: &Path) -> CommandPlan {
    let mut args = vec![
        "open".into(),
        "--test-passphrase".into(),
        "--key-file".into(),
        key_file.to_string_lossy().into_owned(),
    ];
    if device.starts_with('-') {
        args.push("--".into());
    }
    args.push(device.to_string());
    CommandPlan::new("cryptsetup", args).with_note("verify the key unlocks the device")
}

pub fn verify_key_plan_with_secret(device: &str, key: &[u8]) -> CommandPlan {
    let mut args = vec![
        "open".into(),
        "--test-passphrase".into(),
        "--key-file=-".into(),
    ];
    if device.starts_with('-') {
        args.push("--".into());
    }
    args.push(device.to_string());
    CommandPlan::new("cryptsetup", args)
        .with_stdin(key.to_vec())
        .with_note("verify the key unlocks the device")
}

/// Verify a key against one specific key slot.
pub fn verify_key_plan_for_slot(device: &str, key_file: &Path, slot: u32) -> CommandPlan {
    let mut args = vec![
        "open".into(),
        "--test-passphrase".into(),
        "--key-slot".into(),
        slot.to_string(),
        "--key-file".into(),
        key_file.to_string_lossy().into_owned(),
    ];
    if device.starts_with('-') {
        args.push("--".into());
    }
    args.push(device.to_string());
    CommandPlan::new("cryptsetup", args).with_note(format!("verify the key unlocks keyslot {slot}"))
}

/// Slot and key-derivation settings for creating a key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySlotOptions {
    pub slot: Option<u32>,
    pub pbkdf: KeySlotPbkdf,
}

/// Key derivation passed to `luksAddKey`; `Default` keeps cryptsetup's
/// defaults, optionally with a time cost that applies to the implicit PBKDF.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum KeySlotPbkdf {
    Default {
        iter_time_ms: Option<u64>,
    },
    Argon2id {
        iter_time_ms: Option<u64>,
        memory_kib: Option<u64>,
        threads: Option<u32>,
    },
    Argon2i {
        iter_time_ms: Option<u64>,
        memory_kib: Option<u64>,
        threads: Option<u32>,
    },
    Pbkdf2 {
        iterations: Option<u64>,
    },
}

impl Default for KeySlotPbkdf {
    fn default() -> Self {
        Self::Default { iter_time_ms: None }
    }
}

fn append_iter_time(args: &mut Vec<String>, iter_time_ms: Option<u64>) {
    if let Some(iter_time_ms) = iter_time_ms {
        args.push("--iter-time".into());
        args.push(iter_time_ms.to_string());
    }
}

fn append_argon2_args(
    args: &mut Vec<String>,
    name: &str,
    iter_time_ms: Option<u64>,
    memory_kib: Option<u64>,
    threads: Option<u32>,
) {
    args.extend(["--pbkdf".into(), name.into()]);
    append_iter_time(args, iter_time_ms);
    if let Some(memory_kib) = memory_kib {
        args.push("--pbkdf-memory".into());
        args.push(memory_kib.to_string());
    }
    if let Some(threads) = threads {
        args.push("--pbkdf-parallel".into());
        args.push(threads.to_string());
    }
}

fn append_pbkdf_args(args: &mut Vec<String>, pbkdf: &KeySlotPbkdf) {
    args.extend(pbkdf_args(pbkdf));
}

/// The PBKDF argv fragment for a key slot, in a stable order.
pub fn pbkdf_args(pbkdf: &KeySlotPbkdf) -> Vec<String> {
    let mut args = Vec::new();
    match pbkdf {
        KeySlotPbkdf::Default { iter_time_ms } => append_iter_time(&mut args, *iter_time_ms),
        KeySlotPbkdf::Argon2id {
            iter_time_ms,
            memory_kib,
            threads,
        } => append_argon2_args(&mut args, "argon2id", *iter_time_ms, *memory_kib, *threads),
        KeySlotPbkdf::Argon2i {
            iter_time_ms,
            memory_kib,
            threads,
        } => append_argon2_args(&mut args, "argon2i", *iter_time_ms, *memory_kib, *threads),
        KeySlotPbkdf::Pbkdf2 { iterations } => {
            args.extend(["--pbkdf".into(), "pbkdf2".into()]);
            if let Some(iterations) = iterations {
                args.push("--pbkdf-force-iterations".into());
                args.push(iterations.to_string());
            }
        }
    }
    args
}

fn append_key_slot_args(args: &mut Vec<String>, options: &KeySlotOptions) {
    if let Some(slot) = options.slot {
        args.push("--key-slot".into());
        args.push(slot.to_string());
    }
    append_pbkdf_args(args, &options.pbkdf);
}

pub fn add_key_plan(
    device: &str,
    existing_key: &Path,
    new_key: &Path,
    options: &KeySlotOptions,
) -> CommandPlan {
    let existing = existing_key.to_string_lossy().into_owned();
    let new = new_key.to_string_lossy().into_owned();
    if device.starts_with('-') || new.starts_with('-') {
        let mut args = vec!["luksAddKey".into(), "--key-file".into(), existing];
        append_key_slot_args(&mut args, options);
        args.push("--".into());
        args.push(device.to_string());
        args.push(new);
        CommandPlan::new("cryptsetup", args)
    } else {
        let mut args = vec![
            "luksAddKey".into(),
            device.to_string(),
            new,
            "--key-file".into(),
            existing,
        ];
        append_key_slot_args(&mut args, options);
        CommandPlan::new("cryptsetup", args)
    }
}

pub fn add_key_plan_with_new_secret(
    device: &str,
    existing_key: &Path,
    new_key: &[u8],
    options: &KeySlotOptions,
) -> CommandPlan {
    let existing = existing_key.to_string_lossy().into_owned();
    let mut args = vec!["luksAddKey".into(), "--key-file".into(), existing];
    append_key_slot_args(&mut args, options);
    args.push("--".into());
    args.push(device.to_string());
    args.push("-".into());
    CommandPlan::new("cryptsetup", args)
        .with_stdin(new_key.to_vec())
        .with_note("new key supplied on stdin; existing key read from a path")
}

pub fn add_key_plan_token_only(
    device: &str,
    new_key: &Path,
    options: &KeySlotOptions,
    authorize: &TokenAuthorize,
) -> CommandPlan {
    let new = new_key.to_string_lossy().into_owned();
    let plan = if device.starts_with('-') || new.starts_with('-') {
        let mut args = vec!["luksAddKey".into(), "--token-only".into()];
        append_key_slot_args(&mut args, options);
        args.push("--".into());
        args.push(device.to_string());
        args.push(new);
        CommandPlan::new("cryptsetup", args)
    } else {
        let mut args = vec![
            "luksAddKey".into(),
            "--token-only".into(),
            device.to_string(),
            new,
        ];
        append_key_slot_args(&mut args, options);
        CommandPlan::new("cryptsetup", args)
    };
    authorize.apply(plan)
}

pub fn add_key_plan_with_new_secret_token_only(
    device: &str,
    new_key: &[u8],
    options: &KeySlotOptions,
    authorize: &TokenAuthorize,
) -> CommandPlan {
    let mut args = vec!["luksAddKey".into(), "--token-only".into()];
    append_key_slot_args(&mut args, options);
    args.push("--".into());
    args.push(device.to_string());
    args.push("-".into());
    let plan = CommandPlan::new("cryptsetup", args)
        .with_stdin(new_key.to_vec())
        .with_note("new key supplied on stdin; existing key unlocked by token");
    authorize.apply(plan)
}

pub fn verify_key_plan_token_only(device: &str, authorize: &TokenAuthorize) -> CommandPlan {
    let args = if device.starts_with('-') {
        vec![
            "open".into(),
            "--test-passphrase".into(),
            "--token-only".into(),
            "--".into(),
            device.to_string(),
        ]
    } else {
        vec![
            "open".into(),
            "--test-passphrase".into(),
            "--token-only".into(),
            device.to_string(),
        ]
    };
    let plan = CommandPlan::new("cryptsetup", args).with_note("verify token unlocks the device");
    authorize.apply(plan)
}

/// Verify-then-add workflow: verify existing key, add, verify new key.
pub fn add_key_steps(
    device: &str,
    existing_key: &Path,
    new_key: &Path,
    options: &KeySlotOptions,
) -> Vec<PlanStep> {
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_key_plan(device, existing_key),
        },
        PlanStep {
            label: "add new key".into(),
            plan: add_key_plan(device, existing_key, new_key, options),
        },
        PlanStep {
            label: "verify new key".into(),
            plan: verify_key_plan(device, new_key),
        },
    ]
}

/// Verify-then-add workflow with the new key supplied on stdin.
pub fn add_key_steps_with_new_secret(
    device: &str,
    existing_key: &Path,
    new_key: &[u8],
    options: &KeySlotOptions,
) -> Vec<PlanStep> {
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_key_plan(device, existing_key),
        },
        PlanStep {
            label: "add new key".into(),
            plan: add_key_plan_with_new_secret(device, existing_key, new_key, options),
        },
        PlanStep {
            label: "verify new key".into(),
            plan: verify_key_plan_with_secret(device, new_key),
        },
    ]
}

/// Best-effort count of enabled key slots (None when the header is unreadable).
pub fn enabled_slot_count(runner: &dyn CommandRunner, device: &str) -> Option<usize> {
    let out = crate::backend::cryptsetup::luks_dump(runner, device);
    if !out.success {
        return None;
    }
    crate::backend::cryptsetup::parse_luks_dump(&out.stdout)
        .map(|header| header.enabled_slots().len())
}

/// One-line description of a keyslot's current KDF parameters.
pub fn describe_slot(slot: &KeySlot) -> String {
    let mut parts = vec![slot.pbkdf.clone().unwrap_or_else(|| "unknown".into())];
    if let Some(memory) = slot.memory_kib {
        parts.push(format!("m={memory} KiB"));
    }
    if let Some(iterations) = slot.iterations {
        parts.push(format!("t={iterations}"));
    }
    if let Some(threads) = slot.threads {
        parts.push(format!("p={threads}"));
    }
    parts.join(", ")
}

/// One-line description of requested PBKDF parameters.
pub fn describe_pbkdf(pbkdf: &KeySlotPbkdf) -> String {
    match pbkdf {
        KeySlotPbkdf::Default { iter_time_ms } => match iter_time_ms {
            Some(time) => format!("cryptsetup default (iter-time {time} ms)"),
            None => "cryptsetup default".into(),
        },
        KeySlotPbkdf::Argon2id {
            iter_time_ms,
            memory_kib,
            threads,
        } => format!(
            "argon2id (m={} KiB, t={}, p={})",
            memory_kib
                .map(|v| v.to_string())
                .unwrap_or_else(|| "default".into()),
            iter_time_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "default".into()),
            threads
                .map(|v| v.to_string())
                .unwrap_or_else(|| "default".into()),
        ),
        KeySlotPbkdf::Argon2i {
            iter_time_ms,
            memory_kib,
            threads,
        } => format!(
            "argon2i (m={} KiB, t={}, p={})",
            memory_kib
                .map(|v| v.to_string())
                .unwrap_or_else(|| "default".into()),
            iter_time_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "default".into()),
            threads
                .map(|v| v.to_string())
                .unwrap_or_else(|| "default".into()),
        ),
        KeySlotPbkdf::Pbkdf2 { iterations } => format!(
            "pbkdf2 ({})",
            iterations
                .map(|v| format!("{v} iterations"))
                .unwrap_or_else(|| "default iterations".into())
        ),
    }
}
/// Map a benchmark to Argon2id keyslot parameters, keeping explicit overrides.
pub fn recommend_convert_key_pbkdf(
    bench: &crate::benchmark::Benchmark,
    target_secs: f64,
    requested: &KeySlotPbkdf,
) -> KeySlotPbkdf {
    let (memory_kib, iter_time_ms, threads) = match requested {
        KeySlotPbkdf::Argon2id {
            memory_kib,
            iter_time_ms,
            threads,
        } => (*memory_kib, *iter_time_ms, *threads),
        _ => (None, None, None),
    };
    let argon = bench
        .argon2id
        .clone()
        .unwrap_or(crate::benchmark::Argon2Speed {
            iterations_per_sec: 3.0,
            memory_kib: 1_048_576,
            threads: 4,
        });
    match crate::benchmark::recommend_argon2id(&argon, target_secs, memory_kib, threads) {
        crate::benchmark::Recommendation::Argon2id {
            memory_kib,
            threads,
            estimated_secs,
            ..
        } => KeySlotPbkdf::Argon2id {
            iter_time_ms: iter_time_ms.or(Some(estimated_secs.max(1) * 1000)),
            memory_kib: Some(memory_kib),
            threads: Some(threads),
        },
        _ => unreachable!(),
    }
}
/// `cryptsetup luksConvertKey` for one slot; the passphrase is unchanged.
pub fn convert_key_plan(
    device: &str,
    key_file: &Path,
    slot: u32,
    pbkdf: &KeySlotPbkdf,
) -> CommandPlan {
    let key = key_file.to_string_lossy().into_owned();
    let mut args = vec!["luksConvertKey".to_string()];
    if device.starts_with('-') {
        args.push("--key-slot".into());
        args.push(slot.to_string());
        args.extend(pbkdf_args(pbkdf));
        args.extend(["--key-file".into(), key]);
        args.push("--".into());
        args.push(device.to_string());
    } else {
        args.push(device.to_string());
        args.push("--key-slot".into());
        args.push(slot.to_string());
        args.extend(pbkdf_args(pbkdf));
        args.extend(["--key-file".into(), key]);
    }
    CommandPlan::new("cryptsetup", args).with_note(format!(
        "re-derives keyslot {slot}; the passphrase does not change"
    ))
}

/// Verify the key on this slot, convert, verify again.
pub fn convert_key_steps(
    device: &str,
    key_file: &Path,
    slot: u32,
    pbkdf: &KeySlotPbkdf,
    header: &super::HeaderSource,
) -> Vec<PlanStep> {
    let mut verify_before = verify_key_plan_for_slot(device, key_file, slot);
    header.apply(&mut verify_before);
    let mut convert = convert_key_plan(device, key_file, slot, pbkdf);
    header.apply(&mut convert);
    let mut verify_after = verify_key_plan_for_slot(device, key_file, slot);
    header.apply(&mut verify_after);
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_before,
        },
        PlanStep {
            label: "convert keyslot".into(),
            plan: convert,
        },
        PlanStep {
            label: "verify converted key".into(),
            plan: verify_after,
        },
    ]
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ConvertKeyPreflight {
    pub device: String,
    pub slot: Option<KeySlot>,
    pub is_last_enabled_slot: bool,
    /// The requested parameters are not stronger than the current ones.
    pub already_modern: bool,
}

fn requested_is_stronger(current: &KeySlot, requested: &KeySlotPbkdf) -> bool {
    match requested {
        KeySlotPbkdf::Default { iter_time_ms } => {
            iter_time_ms.is_some_and(|time| current.iterations.map_or(true, |cost| time > cost))
        }
        KeySlotPbkdf::Argon2id {
            iter_time_ms,
            memory_kib,
            threads,
        } => {
            let already_argon2id = current
                .pbkdf
                .as_deref()
                .is_some_and(|pbkdf| pbkdf.eq_ignore_ascii_case("argon2id"));
            !already_argon2id
                || iter_time_ms
                    .is_some_and(|time| current.iterations.map_or(true, |cost| time > cost))
                || memory_kib
                    .is_some_and(|memory| current.memory_kib.map_or(true, |cost| memory > cost))
                || threads
                    .is_some_and(|threads| current.threads.map_or(true, |cost| threads > cost))
        }
        KeySlotPbkdf::Argon2i { .. } | KeySlotPbkdf::Pbkdf2 { .. } => false,
    }
}

pub fn preflight_key_conversion(
    runner: &dyn CommandRunner,
    device: &str,
    header: &super::HeaderSource,
    slot_id: u32,
    requested: &KeySlotPbkdf,
) -> Result<ConvertKeyPreflight> {
    let header_target = match &header.detached {
        Some(path) => path.to_string_lossy().into_owned(),
        None => device.to_string(),
    };
    let dump = cryptsetup::luks_dump(runner, &header_target);
    if !dump.success {
        let reason = dump
            .stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("cryptsetup luksDump failed");
        bail!("cannot read a LUKS header on {device}: {reason}");
    }
    let Some(header) = cryptsetup::parse_luks_dump(&dump.stdout) else {
        bail!("{device} is not a readable LUKS header");
    };
    if header.version != 2 {
        bail!("keyslot PBKDF conversion requires LUKS2; convert the header to LUKS2 first");
    }
    let enabled: Vec<u32> = header.enabled_slots().iter().map(|slot| slot.id).collect();
    let Some(slot) = header
        .keyslots
        .iter()
        .find(|slot| slot.enabled && slot.id == slot_id)
        .cloned()
    else {
        bail!(
            "keyslot {slot_id} is not enabled; enabled slots: {}",
            if enabled.is_empty() {
                "-".to_string()
            } else {
                enabled
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            }
        );
    };
    let already_modern = slot
        .pbkdf
        .as_deref()
        .is_some_and(|pbkdf| pbkdf.eq_ignore_ascii_case("argon2id"))
        && !requested_is_stronger(&slot, requested);
    Ok(ConvertKeyPreflight {
        device: device.to_string(),
        already_modern,
        is_last_enabled_slot: enabled.len() <= 1,
        slot: Some(slot),
    })
}

#[derive(Debug, Clone, Default)]
pub struct ConvertKeyOutcome {
    pub backup: PathBuf,
    pub before: Option<KeySlot>,
    pub after: Option<KeySlot>,
    pub step_results: Vec<(String, crate::backend::CommandOutput)>,
    pub problems: Vec<String>,
}

fn compare_converted_slot(
    before: Option<&KeySlot>,
    after: Option<&KeySlot>,
    requested: &KeySlotPbkdf,
) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(after) = after else {
        problems.push("keyslot is missing after conversion".into());
        return problems;
    };
    if !after.enabled {
        problems.push("keyslot is disabled after conversion".into());
    }
    match requested {
        KeySlotPbkdf::Argon2id {
            iter_time_ms,
            memory_kib,
            threads,
        } => {
            if !after
                .pbkdf
                .as_deref()
                .is_some_and(|pbkdf| pbkdf.eq_ignore_ascii_case("argon2id"))
            {
                problems.push(format!(
                    "keyslot PBKDF is {:?} after conversion (expected argon2id)",
                    after.pbkdf
                ));
            }
            for (label, requested, actual) in [
                ("memory", *memory_kib, after.memory_kib),
                ("time cost", *iter_time_ms, after.iterations),
                (
                    "threads",
                    threads.map(u64::from),
                    after.threads.map(u64::from),
                ),
            ] {
                if let Some(requested) = requested {
                    if actual != Some(requested) {
                        problems.push(format!(
                            "keyslot {label} is {actual:?} after conversion (requested {requested})"
                        ));
                    }
                }
            }
        }
        KeySlotPbkdf::Pbkdf2 { iterations } => {
            if after
                .pbkdf
                .as_deref()
                .is_some_and(|pbkdf| pbkdf.eq_ignore_ascii_case("argon2id"))
            {
                problems.push("keyslot PBKDF is still argon2id after conversion".into());
            }
            if let Some(iterations) = iterations {
                if after.iterations != Some(*iterations) {
                    problems.push(format!(
                        "keyslot iterations are {:?} after conversion (requested {iterations})",
                        after.iterations
                    ));
                }
            }
        }
        KeySlotPbkdf::Default { iter_time_ms } => {
            if let Some(iter_time) = iter_time_ms {
                if after.iterations != Some(*iter_time) {
                    problems.push(format!(
                        "keyslot time cost is {:?} after conversion (requested {iter_time})",
                        after.iterations
                    ));
                }
            }
        }
        KeySlotPbkdf::Argon2i { .. } => {
            if before.is_some_and(|before| {
                before.pbkdf == after.pbkdf
                    && before.memory_kib == after.memory_kib
                    && before.iterations == after.iterations
                    && before.threads == after.threads
            }) {
                problems.push("keyslot parameters did not change".into());
            }
        }
    }
    problems
}

/// Backup (unique path), verify the backup, verify-convert-verify the slot,
/// then compare the slot parameters.
#[allow(clippy::too_many_arguments)]
pub fn run_key_conversion(
    runner: &dyn CommandRunner,
    device: &str,
    header: &super::HeaderSource,
    slot: u32,
    requested: &KeySlotPbkdf,
    key_file: &Path,
    backup: &Path,
    force: bool,
) -> Result<ConvertKeyOutcome> {
    let preflight = preflight_key_conversion(runner, device, header, slot, requested)?;
    if preflight.already_modern && !force {
        bail!(
            "keyslot {slot} already uses argon2id ({}); pass explicit stronger parameters or --force",
            preflight
                .slot
                .as_ref()
                .map(describe_slot)
                .unwrap_or_default()
        );
    }
    if preflight.is_last_enabled_slot && !force {
        bail!(
            "keyslot {slot} is the last enabled keyslot; a failed conversion could lock you out. Pass --force after taking the backup"
        );
    }

    let mut outcome = ConvertKeyOutcome {
        backup: backup.to_path_buf(),
        before: preflight.slot.clone(),
        ..Default::default()
    };
    let header_target = match &header.detached {
        Some(path) => path.to_string_lossy().into_owned(),
        None => device.to_string(),
    };
    let backup_output = super::run_header_backup_with_header(runner, device, backup, header)?;
    if !backup_output.success {
        bail!("header backup failed; keyslot conversion was not started");
    }
    let check = super::verify_header_backup(runner, &header_target, backup);
    if check.verdict != crate::model::HeaderBackupVerdict::Match {
        bail!(
            "backup verification failed ({}); keyslot conversion was not started. Backup: {}",
            super::summarize_backup_check(&check),
            backup.display()
        );
    }

    let steps = convert_key_steps(device, key_file, slot, requested, header);
    match super::run_steps(runner, &steps) {
        Ok(results) => outcome.step_results = results,
        Err(err) => {
            bail!(
                "{err}\nBackup: {}. Restore the header backup if the slot no longer opens.",
                backup.display()
            );
        }
    }

    let dump = cryptsetup::luks_dump(runner, &header_target);
    if dump.success {
        if let Some(header) = cryptsetup::parse_luks_dump(&dump.stdout) {
            outcome.after = header
                .keyslots
                .into_iter()
                .find(|candidate| candidate.id == slot);
        }
    }
    outcome.problems =
        compare_converted_slot(outcome.before.as_ref(), outcome.after.as_ref(), requested);
    Ok(outcome)
}

pub fn remove_key_plan(device: &str, key_file: &Path, slot: u32) -> CommandPlan {
    let keyfile = key_file.to_string_lossy().into_owned();
    if device.starts_with('-') {
        CommandPlan::new(
            "cryptsetup",
            vec![
                "luksKillSlot".into(),
                "--key-file".into(),
                keyfile,
                "--".into(),
                device.to_string(),
                slot.to_string(),
            ],
        )
    } else {
        CommandPlan::new(
            "cryptsetup",
            vec![
                "luksKillSlot".into(),
                device.to_string(),
                slot.to_string(),
                "--key-file".into(),
                keyfile,
            ],
        )
    }
}

pub fn wipe_plan(device: &str) -> CommandPlan {
    let mut args = vec!["luksErase".into(), "--batch-mode".into()];
    if device.starts_with('-') {
        args.push("--".into());
    }
    args.push(device.to_string());
    CommandPlan::new("cryptsetup", args).with_note("DESTRUCTIVE: erases all key slots")
}

pub fn confirm_token(expected: &str, typed: &str) -> bool {
    typed.trim() == expected
}

pub fn confirm_token_matches(typed: &str, accepted: &[&str]) -> bool {
    let typed = typed.trim();
    accepted.contains(&typed)
}

pub fn change_key_plan(
    device: &str,
    old_key: &Path,
    new_key: &Path,
    slot: Option<u32>,
) -> CommandPlan {
    let old = old_key.to_string_lossy().into_owned();
    let new = new_key.to_string_lossy().into_owned();
    if device.starts_with('-') || new.starts_with('-') {
        let mut args = vec!["luksChangeKey".into(), "--key-file".into(), old];
        if let Some(slot) = slot {
            args.push("--key-slot".into());
            args.push(slot.to_string());
        }
        args.push("--".into());
        args.push(device.to_string());
        args.push(new);
        CommandPlan::new("cryptsetup", args)
    } else {
        let mut args = vec![
            "luksChangeKey".into(),
            device.to_string(),
            new,
            "--key-file".into(),
            old,
        ];
        if let Some(slot) = slot {
            args.push("--key-slot".into());
            args.push(slot.to_string());
        }
        CommandPlan::new("cryptsetup", args)
    }
}

pub fn change_key_plan_with_new_secret(
    device: &str,
    old_key: &Path,
    new_key: &[u8],
    slot: Option<u32>,
) -> CommandPlan {
    let old = old_key.to_string_lossy().into_owned();
    let mut args = vec!["luksChangeKey".into(), "--key-file".into(), old];
    if let Some(slot) = slot {
        args.push("--key-slot".into());
        args.push(slot.to_string());
    }
    args.push("--".into());
    args.push(device.to_string());
    args.push("-".into());
    CommandPlan::new("cryptsetup", args)
        .with_stdin(new_key.to_vec())
        .with_note("new key supplied on stdin; existing key read from a path")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::MockRunner;

    const LUKS2_DUMP: &str = "\
Version:        2
UUID:           uuid-2

Keyslots:
  0: luks2
\tPBKDF:      argon2id
\tTime cost:  8
\tMemory:     1048576
\tThreads:    4
  1: luks2
\tPBKDF:      pbkdf2
\tIterations: 100000
";

    fn slot_runner(dump: &'static str) -> MockRunner {
        let runner = MockRunner::new();
        runner.on("cryptsetup", move |args, _| {
            if args.iter().any(|arg| arg == "luksDump") {
                CommandOutput::ok(dump)
            } else {
                CommandOutput::ok("")
            }
        });
        runner
    }

    #[test]
    fn pbkdf_args_cover_every_variant() {
        assert_eq!(
            pbkdf_args(&KeySlotPbkdf::Default {
                iter_time_ms: Some(1500)
            }),
            ["--iter-time", "1500"]
        );
        assert_eq!(
            pbkdf_args(&KeySlotPbkdf::Argon2id {
                iter_time_ms: None,
                memory_kib: Some(65536),
                threads: Some(2),
            }),
            [
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "65536",
                "--pbkdf-parallel",
                "2"
            ]
        );
        assert_eq!(
            pbkdf_args(&KeySlotPbkdf::Pbkdf2 {
                iterations: Some(250_000)
            }),
            ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "250000"]
        );
    }

    #[test]
    fn convert_key_plan_argv_normal_and_dashed() {
        let pbkdf = KeySlotPbkdf::Argon2id {
            iter_time_ms: None,
            memory_kib: Some(65536),
            threads: None,
        };
        let plan = convert_key_plan("/dev/sda1", Path::new("/k"), 1, &pbkdf);
        assert_eq!(
            plan.args,
            [
                "luksConvertKey",
                "/dev/sda1",
                "--key-slot",
                "1",
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "65536",
                "--key-file",
                "/k",
            ]
        );
        let dashed = convert_key_plan("-disk.img", Path::new("/k"), 1, &pbkdf);
        assert_eq!(
            dashed.args,
            [
                "luksConvertKey",
                "--key-slot",
                "1",
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "65536",
                "--key-file",
                "/k",
                "--",
                "-disk.img",
            ]
        );
    }

    #[test]
    fn convert_steps_are_verify_convert_verify() {
        let steps = convert_key_steps(
            "/dev/sda1",
            Path::new("/k"),
            1,
            &KeySlotPbkdf::Argon2id {
                iter_time_ms: None,
                memory_kib: Some(1024),
                threads: None,
            },
            &crate::actions::HeaderSource::default(),
        );
        assert_eq!(
            steps
                .iter()
                .map(|step| step.label.as_str())
                .collect::<Vec<_>>(),
            [
                "verify existing key",
                "convert keyslot",
                "verify converted key"
            ]
        );
        for step in [&steps[0], &steps[2]] {
            assert!(step.plan.args.contains(&"--test-passphrase".to_string()));
            assert!(step
                .plan
                .args
                .windows(2)
                .any(|w| w[0] == "--key-slot" && w[1] == "1"));
        }
        assert_eq!(steps[1].plan.args[0], "luksConvertKey");
    }

    #[test]
    fn verify_key_plan_argv_normal_and_dashed() {
        let plan = verify_key_plan("/dev/sda1", Path::new("/k"));
        assert_eq!(
            plan.args,
            ["open", "--test-passphrase", "--key-file", "/k", "/dev/sda1"]
        );

        let dashed = verify_key_plan("-disk.img", Path::new("/k"));
        let terminator = dashed.args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(dashed.args[terminator + 1], "-disk.img");
        assert!(dashed.args[..terminator]
            .windows(2)
            .any(|w| w[0] == "--key-file" && w[1] == "/k"));
    }

    #[test]
    fn verify_key_plan_with_secret_uses_stdin_and_keeps_it_out_of_argv() {
        let plan = verify_key_plan_with_secret("/dev/sda1", b"hunter2");
        assert_eq!(
            plan.args,
            ["open", "--test-passphrase", "--key-file=-", "/dev/sda1"]
        );
        assert_eq!(plan.stdin.as_deref(), Some(b"hunter2".as_slice()));
        assert!(!plan.args.iter().any(|arg| arg.contains("hunter2")));
        assert!(!plan.shell_line().contains("hunter2"));
    }

    #[test]
    fn verify_key_plan_for_slot_names_the_slot() {
        let plan = verify_key_plan_for_slot("/dev/sda1", Path::new("/k"), 3);
        assert!(plan.args.iter().any(|arg| arg == "--test-passphrase"));
        assert!(plan
            .args
            .windows(2)
            .any(|w| w[0] == "--key-slot" && w[1] == "3"));
        assert_eq!(plan.args.last().map(String::as_str), Some("/dev/sda1"));
    }

    #[test]
    fn add_key_steps_stop_before_adding_when_the_existing_key_is_rejected() {
        let steps = add_key_steps(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &KeySlotOptions::default(),
        );
        let mut executed = Vec::new();
        let err = crate::actions::run_steps_with(&steps, |plan| {
            executed.push(plan.args[0].clone());
            CommandOutput::fail(2, "No key available with this passphrase.")
        })
        .unwrap_err()
        .to_string();
        assert_eq!(executed, ["open"]);
        assert!(err.contains("verify existing key"), "{err}");
        assert!(err.contains("No key available"), "{err}");
        assert!(!err.contains("completed steps"), "{err}");
    }

    #[test]
    fn add_key_steps_report_the_added_key_when_the_new_key_check_fails() {
        let steps = add_key_steps(
            "/dev/sda1",
            Path::new("/old.key"),
            Path::new("/new.key"),
            &KeySlotOptions::default(),
        );
        let mut executed = Vec::new();
        let mut opens = 0;
        let err = crate::actions::run_steps_with(&steps, |plan| {
            executed.push(plan.args[0].clone());
            if plan.args[0] == "open" {
                opens += 1;
                if opens == 2 {
                    return CommandOutput::fail(1, "device busy");
                }
            }
            CommandOutput::ok("")
        })
        .unwrap_err()
        .to_string();
        assert_eq!(executed, ["open", "luksAddKey", "open"]);
        assert!(err.contains("verify new key"), "{err}");
        assert!(
            err.contains("completed steps before failure: verify existing key, add new key"),
            "{err}"
        );
        assert!(err.contains("inspect before retrying"), "{err}");
    }

    #[test]
    fn convert_key_steps_stop_before_convert_when_the_existing_key_is_rejected() {
        let steps = convert_key_steps(
            "/dev/sda1",
            Path::new("/k"),
            1,
            &KeySlotPbkdf::default(),
            &crate::actions::HeaderSource::default(),
        );
        let mut executed = Vec::new();
        let err = crate::actions::run_steps_with(&steps, |plan| {
            executed.push(plan.args[0].clone());
            CommandOutput::fail(2, "No key available with this passphrase.")
        })
        .unwrap_err()
        .to_string();
        assert_eq!(executed, ["open"]);
        assert!(err.contains("verify existing key"), "{err}");
    }

    #[test]
    fn preflight_refuses_luks1_and_missing_slots() {
        let luks1 = slot_runner("Version:        1\nUUID:           uuid-1\n");
        let err = preflight_key_conversion(
            &luks1,
            "/dev/sda1",
            &crate::actions::HeaderSource::default(),
            0,
            &KeySlotPbkdf::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("LUKS2"), "{err}");

        let runner = slot_runner(LUKS2_DUMP);
        let err = preflight_key_conversion(
            &runner,
            "/dev/sda1",
            &crate::actions::HeaderSource::default(),
            9,
            &KeySlotPbkdf::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not enabled"), "{err}");
        assert!(err.to_string().contains("0,1"), "{err}");
    }

    #[test]
    fn preflight_flags_last_slot_and_already_modern() {
        let runner = slot_runner(LUKS2_DUMP);
        let weak = preflight_key_conversion(
            &runner,
            "/dev/sda1",
            &crate::actions::HeaderSource::default(),
            0,
            &KeySlotPbkdf::Argon2id {
                iter_time_ms: None,
                memory_kib: Some(2048),
                threads: None,
            },
        )
        .unwrap();
        assert!(weak.already_modern);
        assert!(!weak.is_last_enabled_slot);

        let stronger = preflight_key_conversion(
            &runner,
            "/dev/sda1",
            &crate::actions::HeaderSource::default(),
            0,
            &KeySlotPbkdf::Argon2id {
                iter_time_ms: None,
                memory_kib: Some(2_097_152),
                threads: None,
            },
        )
        .unwrap();
        assert!(!stronger.already_modern);

        let one_slot = slot_runner(
            "Version:        2\nUUID:           uuid-2\n\nKeyslots:\n  0: luks2\n\tPBKDF:      pbkdf2\n",
        );
        let last = preflight_key_conversion(
            &one_slot,
            "/dev/sda1",
            &crate::actions::HeaderSource::default(),
            0,
            &KeySlotPbkdf::default(),
        )
        .unwrap();
        assert!(last.is_last_enabled_slot);
    }

    #[test]
    fn compare_flags_missing_slot_and_wrong_parameters() {
        let before = Some(KeySlot {
            id: 0,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("pbkdf2".into()),
            iterations: Some(100_000),
            memory_kib: None,
            threads: None,
        });
        assert!(
            compare_converted_slot(before.as_ref(), None, &KeySlotPbkdf::default())
                .iter()
                .any(|problem| problem.contains("missing"))
        );

        let after = KeySlot {
            id: 0,
            kind: "luks2".into(),
            enabled: true,
            pbkdf: Some("argon2id".into()),
            iterations: Some(8),
            memory_kib: Some(1024),
            threads: Some(4),
        };
        let requested = KeySlotPbkdf::Argon2id {
            iter_time_ms: None,
            memory_kib: Some(2048),
            threads: None,
        };
        let problems = compare_converted_slot(before.as_ref(), Some(&after), &requested);
        assert!(problems.iter().any(|problem| problem.contains("memory")));

        let matching = KeySlotPbkdf::Argon2id {
            iter_time_ms: Some(8),
            memory_kib: Some(1024),
            threads: Some(4),
        };
        assert!(compare_converted_slot(before.as_ref(), Some(&after), &matching).is_empty());
    }

    fn rm_header(slots: &[u32], tokens: &[(u32, &[u32])]) -> crate::model::LuksHeader {
        crate::model::LuksHeader {
            version: 2,
            uuid: "uuid".into(),
            label: None,
            subsystem: None,
            cipher: None,
            key_size: None,
            pbkdf: None,
            keyslots: slots
                .iter()
                .map(|id| crate::model::KeySlot {
                    id: *id,
                    kind: "luks2".into(),
                    enabled: true,
                    pbkdf: None,
                    iterations: None,
                    memory_kib: None,
                    threads: None,
                })
                .collect(),
            tokens: tokens
                .iter()
                .map(|(id, ks)| crate::model::LuksToken {
                    id: *id,
                    kind: "systemd-tpm2".into(),
                    keyslots: ks.to_vec(),
                    metadata: std::collections::BTreeMap::new(),
                })
                .collect(),
            requirements: Vec::new(),
        }
    }

    fn disabled_slot(id: u32) -> crate::model::KeySlot {
        crate::model::KeySlot {
            id,
            kind: "luks2".into(),
            enabled: false,
            pbkdf: None,
            iterations: None,
            memory_kib: None,
            threads: None,
        }
    }

    #[test]
    fn removal_from_slot_one_to_one() {
        let h = rm_header(&[0, 1], &[(0, &[1])]);
        let r = removal_from_slot(&h, 1);
        assert_eq!(r.slots_to_remove, vec![1]);
        assert_eq!(r.tokens_to_remove, vec![0]);
        assert!(r.kept_slots.is_empty());
        assert!(r.kept_tokens.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_token_one_token_two_slots() {
        let h = rm_header(&[0, 1, 2], &[(0, &[1, 2])]);
        let r = removal_from_token(&h, 0);
        assert_eq!(r.slots_to_remove, vec![1, 2]);
        assert_eq!(r.tokens_to_remove, vec![0]);
        assert!(r.kept_slots.is_empty());
        assert!(r.kept_tokens.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_token_two_tokens_one_slot() {
        let h = rm_header(&[0, 1], &[(0, &[1]), (1, &[1])]);
        let r = removal_from_token(&h, 0);
        assert!(r.slots_to_remove.is_empty());
        assert_eq!(r.tokens_to_remove, vec![0]);
        assert_eq!(r.kept_slots, vec![(1, vec![1])]);
        assert!(r.kept_tokens.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_token_shared_and_exclusive_slots() {
        let h = rm_header(&[0, 1, 2], &[(0, &[1, 2]), (2, &[2])]);
        let r = removal_from_token(&h, 0);
        assert_eq!(r.slots_to_remove, vec![1]);
        assert_eq!(r.tokens_to_remove, vec![0]);
        assert_eq!(r.kept_slots, vec![(2, vec![2])]);
        assert!(r.kept_tokens.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_token_missing_slot_only() {
        let h = rm_header(&[0], &[(0, &[9])]);
        let r = removal_from_token(&h, 0);
        assert!(r.slots_to_remove.is_empty());
        assert_eq!(r.tokens_to_remove, vec![0]);
        assert!(r.kept_slots.is_empty());
        assert!(r.kept_tokens.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_token_no_slots() {
        let h = rm_header(&[0], &[(0, &[])]);
        let r = removal_from_token(&h, 0);
        assert!(r.slots_to_remove.is_empty());
        assert_eq!(r.tokens_to_remove, vec![0]);
        assert!(r.kept_slots.is_empty());
        assert!(r.kept_tokens.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_slot_shared_token_kept() {
        let h = rm_header(&[0, 2, 3], &[(0, &[0, 2]), (1, &[2, 3])]);
        let r = removal_from_slot(&h, 2);
        assert_eq!(r.slots_to_remove, vec![2]);
        assert!(r.tokens_to_remove.is_empty());
        assert!(r.kept_slots.is_empty());
        assert_eq!(r.kept_tokens, vec![(0, vec![0]), (1, vec![3])]);
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_from_slot_shared_token_kept_real() {
        let h = rm_header(&[0, 1, 2], &[(0, &[1, 2]), (1, &[2])]);
        let r = removal_from_slot(&h, 2);
        assert_eq!(r.slots_to_remove, vec![2]);
        assert_eq!(r.tokens_to_remove, vec![1]);
        assert!(r.kept_slots.is_empty());
        assert_eq!(r.kept_tokens, vec![(0, vec![1])]);
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_guard_refuses_when_last_enabled_slot_removed() {
        let h = rm_header(&[1], &[(0, &[1])]);
        let r = removal_from_token(&h, 0);
        assert_eq!(r.slots_to_remove, vec![1]);
        assert!(removal_guard_refuses(&h, &r));
    }

    #[test]
    fn removal_ignores_disabled_slots() {
        let mut h = rm_header(&[0, 1], &[(0, &[1, 2])]);
        h.keyslots.push(disabled_slot(2));
        let r = removal_from_token(&h, 0);
        assert_eq!(r.slots_to_remove, vec![1]);
        assert!(r.kept_slots.is_empty());
        assert!(!removal_guard_refuses(&h, &r));
    }

    #[test]
    fn token_only_verify_plan_uses_token_only_flag() {
        let plan = verify_key_plan_token_only("/dev/sda1", &TokenAuthorize::default());
        assert_eq!(plan.program, "cryptsetup");
        assert_eq!(
            plan.args,
            vec!["open", "--test-passphrase", "--token-only", "/dev/sda1"]
        );
        assert!(plan.shell_line().contains("--token-only"));
        assert!(!plan.shell_line().contains("--key-file"));
    }

    #[test]
    fn token_only_add_key_plan_uses_token_only_flag() {
        let plan = add_key_plan_token_only(
            "/dev/sda1",
            Path::new("/tmp/new.key"),
            &KeySlotOptions::default(),
            &TokenAuthorize::default(),
        );
        assert_eq!(
            plan.args,
            vec!["luksAddKey", "--token-only", "/dev/sda1", "/tmp/new.key"]
        );
        assert!(!plan.shell_line().contains("--key-file"));
    }

    #[test]
    fn token_only_add_key_plan_with_new_secret_uses_stdin() {
        let plan = add_key_plan_with_new_secret_token_only(
            "/dev/sda1",
            b"secret",
            &KeySlotOptions::default(),
            &TokenAuthorize::default(),
        );
        assert_eq!(
            plan.args,
            vec!["luksAddKey", "--token-only", "--", "/dev/sda1", "-"]
        );
        assert_eq!(plan.stdin.as_deref(), Some(b"secret".as_slice()));
        assert!(!plan.shell_line().contains("secret"));
    }

    #[test]
    fn interactive_plan_with_stdin_passes_secret_to_runner() {
        let runner = crate::testkit::MockRunner::new();
        runner.on("cryptsetup", |_, _| crate::backend::CommandOutput::ok(""));
        let plan = add_key_plan_with_new_secret_token_only(
            "/dev/sda1",
            b"secret",
            &KeySlotOptions::default(),
            &TokenAuthorize {
                token_type: Some("systemd-fido2".into()),
                token_id: Some(1),
                handler_dir: Some(PathBuf::from("/run/current-system/sw/lib/cryptsetup")),
            },
        );
        let output = plan.run(&runner);
        assert!(output.success);
        let calls = runner.calls_for("cryptsetup");
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.stdin.as_deref(), Some(b"secret".as_slice()));
        assert!(call.args.iter().any(|a| a == "--token-type=systemd-fido2"));
        assert!(call.args.iter().any(|a| a == "--token-id=1"));
        assert!(call
            .env
            .iter()
            .any(|(k, v)| k == "LD_LIBRARY_PATH" && v == "/run/current-system/sw/lib/cryptsetup"));
    }

    #[test]
    fn token_only_verify_plan_applies_token_type() {
        let plan = verify_key_plan_token_only(
            "/dev/sda1",
            &TokenAuthorize {
                token_type: Some("systemd-fido2".into()),
                token_id: None,
                handler_dir: Some(PathBuf::from("/run/current-system/sw/lib/cryptsetup")),
            },
        );
        assert!(plan.args.iter().any(|a| a == "--token-type=systemd-fido2"));
        assert!(plan.args.iter().any(|a| a == "--token-only"));
        assert!(plan
            .env
            .iter()
            .any(|(k, v)| k == "LD_LIBRARY_PATH" && v == "/run/current-system/sw/lib/cryptsetup"));
    }

    #[test]
    fn token_only_verify_plan_applies_token_id() {
        let plan = verify_key_plan_token_only(
            "/dev/sda1",
            &TokenAuthorize {
                token_type: Some("systemd-tpm2".into()),
                token_id: Some(7),
                handler_dir: None,
            },
        );
        assert!(plan.args.iter().any(|a| a == "--token-type=systemd-tpm2"));
        assert!(plan.args.iter().any(|a| a == "--token-id=7"));
    }

    #[test]
    fn token_only_add_key_plan_applies_authorize_options() {
        let authorize = TokenAuthorize {
            token_type: Some("systemd-fido2".into()),
            token_id: Some(3),
            handler_dir: Some(PathBuf::from("/usr/lib/cryptsetup")),
        };
        let plan = add_key_plan_token_only(
            "/dev/sda1",
            Path::new("/tmp/new.key"),
            &KeySlotOptions::default(),
            &authorize,
        );
        assert!(plan.args.iter().any(|a| a == "--token-type=systemd-fido2"));
        assert!(plan.args.iter().any(|a| a == "--token-id=3"));
        assert!(plan.env.iter().any(|(k, _)| k == "LD_LIBRARY_PATH"));

        let plan2 = add_key_plan_with_new_secret_token_only(
            "/dev/sda1",
            b"secret",
            &KeySlotOptions::default(),
            &authorize,
        );
        assert!(plan2.args.iter().any(|a| a == "--token-type=systemd-fido2"));
        assert!(plan2.args.iter().any(|a| a == "--token-id=3"));
        assert!(plan2.env.iter().any(|(k, _)| k == "LD_LIBRARY_PATH"));
    }

    #[test]
    fn token_only_plan_keeps_options_before_terminator() {
        let plan = verify_key_plan_token_only(
            "-bad",
            &TokenAuthorize {
                token_type: Some("systemd-fido2".into()),
                token_id: Some(1),
                handler_dir: Some(PathBuf::from("/usr/lib/cryptsetup")),
            },
        );
        let dashdash = plan.args.iter().position(|a| a == "--").unwrap();
        let device_pos = plan.args.iter().rposition(|a| a == "-bad").unwrap();
        assert_eq!(dashdash + 1, device_pos);
        let type_pos = plan
            .args
            .iter()
            .position(|a| a == "--token-type=systemd-fido2")
            .unwrap();
        let id_pos = plan.args.iter().position(|a| a == "--token-id=1").unwrap();
        assert!(type_pos < dashdash);
        assert!(id_pos < dashdash);
    }

    #[test]
    fn token_only_plan_is_interactive() {
        let plan = verify_key_plan_token_only(
            "/dev/sda1",
            &TokenAuthorize {
                token_type: Some("systemd-fido2".into()),
                token_id: None,
                handler_dir: None,
            },
        );
        assert!(plan.interactive);
    }
}
