//! Key-slot planning.

use std::path::Path;

use crate::backend::CommandRunner;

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

/// Slot and key-derivation settings for creating a key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySlotOptions {
    pub slot: Option<u32>,
    pub pbkdf: KeySlotPbkdf,
}

/// Key derivation passed to `luksAddKey`; `Default` keeps cryptsetup's
/// defaults, optionally with a time cost that applies to the implicit PBKDF.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    match pbkdf {
        KeySlotPbkdf::Default { iter_time_ms } => append_iter_time(args, *iter_time_ms),
        KeySlotPbkdf::Argon2id {
            iter_time_ms,
            memory_kib,
            threads,
        } => append_argon2_args(args, "argon2id", *iter_time_ms, *memory_kib, *threads),
        KeySlotPbkdf::Argon2i {
            iter_time_ms,
            memory_kib,
            threads,
        } => append_argon2_args(args, "argon2i", *iter_time_ms, *memory_kib, *threads),
        KeySlotPbkdf::Pbkdf2 { iterations } => {
            args.extend(["--pbkdf".into(), "pbkdf2".into()]);
            if let Some(iterations) = iterations {
                args.push("--pbkdf-force-iterations".into());
                args.push(iterations.to_string());
            }
        }
    }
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
    if device.starts_with('-') {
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
    if device.starts_with('-') {
        let mut args = vec!["luksAddKey".into(), "--key-file".into(), existing];
        append_key_slot_args(&mut args, options);
        args.push("--".into());
        args.push(device.to_string());
        args.push("-".into());
        CommandPlan::new("cryptsetup", args)
            .with_stdin(new_key.to_vec())
            .with_note("new key supplied on stdin; existing key read from a path")
    } else {
        let mut args = vec![
            "luksAddKey".into(),
            device.to_string(),
            "-".into(),
            "--key-file".into(),
            existing,
        ];
        append_key_slot_args(&mut args, options);
        CommandPlan::new("cryptsetup", args)
            .with_stdin(new_key.to_vec())
            .with_note("new key supplied on stdin; existing key read from a path")
    }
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
    if device.starts_with('-') {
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
    if device.starts_with('-') {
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
    } else {
        let mut args = vec![
            "luksChangeKey".into(),
            device.to_string(),
            "-".into(),
            "--key-file".into(),
            old,
        ];
        if let Some(slot) = slot {
            args.push("--key-slot".into());
            args.push(slot.to_string());
        }
        CommandPlan::new("cryptsetup", args)
            .with_stdin(new_key.to_vec())
            .with_note("new key supplied on stdin; existing key read from a path")
    }
}
