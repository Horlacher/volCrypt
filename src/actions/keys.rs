//! Key-slot planning.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::backend::{cryptsetup, CommandRunner};
use crate::model::KeySlot;

use super::{CommandPlan, PlanStep};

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
}
