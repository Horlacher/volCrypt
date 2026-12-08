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

pub fn add_key_plan(
    device: &str,
    existing_key: &Path,
    new_key: &Path,
    slot: Option<u32>,
) -> CommandPlan {
    let existing = existing_key.to_string_lossy().into_owned();
    let new = new_key.to_string_lossy().into_owned();
    if device.starts_with('-') {
        let mut args = vec!["luksAddKey".into(), "--key-file".into(), existing];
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
            "luksAddKey".into(),
            device.to_string(),
            new,
            "--key-file".into(),
            existing,
        ];
        if let Some(slot) = slot {
            args.push("--key-slot".into());
            args.push(slot.to_string());
        }
        CommandPlan::new("cryptsetup", args)
    }
}

pub fn add_key_plan_with_new_secret(
    device: &str,
    existing_key: &Path,
    new_key: &[u8],
    slot: Option<u32>,
) -> CommandPlan {
    let existing = existing_key.to_string_lossy().into_owned();
    if device.starts_with('-') {
        let mut args = vec!["luksAddKey".into(), "--key-file".into(), existing];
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
            "luksAddKey".into(),
            device.to_string(),
            "-".into(),
            "--key-file".into(),
            existing,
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

/// Verify-then-add workflow: verify existing key, add, verify new key.
pub fn add_key_steps(
    device: &str,
    existing_key: &Path,
    new_key: &Path,
    slot: Option<u32>,
) -> Vec<PlanStep> {
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_key_plan(device, existing_key),
        },
        PlanStep {
            label: "add new key".into(),
            plan: add_key_plan(device, existing_key, new_key, slot),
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
    slot: Option<u32>,
) -> Vec<PlanStep> {
    vec![
        PlanStep {
            label: "verify existing key".into(),
            plan: verify_key_plan(device, existing_key),
        },
        PlanStep {
            label: "add new key".into(),
            plan: add_key_plan_with_new_secret(device, existing_key, new_key, slot),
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
