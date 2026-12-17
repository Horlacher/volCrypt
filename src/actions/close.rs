//! Closing and mounting volumes.

use anyhow::{bail, Result};

use crate::backend::findmnt_df;
use crate::crypttab;
use crate::gather::Context;
use crate::model::CrypttabEntry;

use super::{CommandPlan, PlanStep};

/// Resolve a close target (mapping name, mapper path, device path, UUID=/LABEL=
/// or crypttab name) to the name of the currently open mapping.
fn resolve_open_mapping(ctx: &Context<'_>, target: &str, open: &[String]) -> Result<String> {
    if let Some(name) = target.strip_prefix("/dev/mapper/") {
        if open.iter().any(|open| open == name) {
            return Ok(name.to_string());
        }
        bail!("'{target}' is not open");
    }
    let is_device_spec = target.contains('/')
        || target.starts_with("UUID=")
        || target.starts_with("LABEL=")
        || target.starts_with("PARTUUID=")
        || target.starts_with("PARTLABEL=");
    if !is_device_spec && open.iter().any(|name| name == target) {
        return Ok(target.to_string());
    }
    let entries = ctx.entries()?;
    let device = if let Some(entry) = crypttab::find_by_name(&entries, target) {
        crypttab::resolve_device_spec(ctx.runner, ctx.fs, &entry.device)
    } else if is_device_spec {
        crypttab::resolve_device_spec(ctx.runner, ctx.fs, target)
    } else {
        bail!("'{target}' is not open");
    };
    let device_key = ctx
        .fs
        .resolve_link(&device)
        .unwrap_or_else(|| device.clone());
    let loop_files = crate::backend::lsblk::loop_backing_files(ctx.runner);
    for name in open {
        let status = crate::backend::cryptsetup::status(ctx.runner, name);
        let mut candidates: Vec<String> = Vec::new();
        if let Some(backing) = &status.device {
            candidates.push(backing.clone());
            if let Some(file) = loop_files.get(backing) {
                candidates.push(file.clone());
            }
        }
        if let Some(file) = &status.loop_backing {
            candidates.push(file.clone());
        }
        let matches = candidates.iter().any(|candidate| {
            candidate == &device
                || ctx.fs.resolve_link(candidate).as_deref() == Some(device_key.as_str())
                || ctx.fs.resolve_link(candidate).as_deref() == Some(device.as_str())
        });
        if matches {
            return Ok(name.clone());
        }
    }
    bail!("'{target}' is not open")
}

/// Plan closing an open mapping; refuses while mounts are active unless forced.
pub fn plan_close(
    ctx: &Context<'_>,
    target: &str,
    force: bool,
    lazy_unmount: bool,
) -> Result<(Vec<PlanStep>, Vec<String>)> {
    let open = crate::backend::dmsetup::open_mappings(ctx.runner);
    let mapping = resolve_open_mapping(ctx, target, &open)?;
    let mounts = {
        let inv = findmnt_df::MountInventory::scan(ctx.runner, ctx.fs);
        let direct = || {
            let mut mounts =
                findmnt_df::mount_targets_for_source(ctx.runner, &format!("/dev/mapper/{mapping}"));
            mounts.sort();
            mounts.dedup();
            mounts
        };
        if let Some(devno) = findmnt_df::mapper_devno(&inv.graph, ctx.fs, &mapping) {
            if inv.mount_scan_ok {
                inv.under(ctx.runner, &[devno], findmnt_df::DfRequest::None)
                    .into_iter()
                    .map(|m| m.target)
                    .collect::<Vec<_>>()
            } else {
                let mounts = direct();
                if mounts.is_empty() {
                    bail!(
                        "'{mapping}' mount state cannot be determined (findmnt failed); refusing to close"
                    );
                }
                mounts
            }
        } else {
            // Graph could not resolve the mapper (lsblk unavailable/missing node).
            // Fall back to a direct source lookup so mounts still block close.
            let mounts = direct();
            if !inv.mount_scan_ok && mounts.is_empty() {
                bail!(
                    "'{mapping}' mount state cannot be determined (findmnt unavailable); refusing to close"
                );
            }
            mounts
        }
    };
    if !mounts.is_empty() && !force && !lazy_unmount {
        bail!(
            "'{mapping}' still has active mounts: {}\nUse --lazy-unmount or --force.",
            mounts.join(", ")
        );
    }
    let mut steps = Vec::new();
    if lazy_unmount && !mounts.is_empty() {
        for mount in &mounts {
            steps.push(PlanStep {
                label: format!("lazy-unmount {mount}"),
                plan: CommandPlan::new("umount", vec!["-l".into(), "--".into(), mount.clone()]),
            });
        }
    }
    let mut args = vec!["luksClose".to_string()];
    if mapping.starts_with('-') {
        args.push("--".into());
    }
    args.push(mapping.clone());
    steps.push(PlanStep {
        label: format!("close {mapping}"),
        plan: CommandPlan::new("cryptsetup", args),
    });
    Ok((steps, mounts))
}

/// Resolve a CLI target (mapping name, device path, UUID=/LABEL=) to a device.
pub fn resolve_target_device(ctx: &Context<'_>, target: &str) -> Result<String> {
    let entries = ctx.entries()?;
    if let Some(entry) = crypttab::find_by_name(&entries, target) {
        return Ok(crypttab::resolve_device_spec(
            ctx.runner,
            ctx.fs,
            &entry.device,
        ));
    }
    if target.contains('/')
        || target.starts_with("UUID=")
        || target.starts_with("LABEL=")
        || target.starts_with("PARTUUID=")
        || target.starts_with("PARTLABEL=")
    {
        return Ok(crypttab::resolve_device_spec(ctx.runner, ctx.fs, target));
    }
    if ctx.fs.is_mapper_present(target) {
        if let Some(device) = crate::backend::cryptsetup::status_container(ctx.runner, target) {
            return Ok(device);
        }
        return Ok(format!("/dev/mapper/{target}"));
    }
    bail!(
        "'{target}' is neither in {} nor a device path",
        ctx.crypttab_path.display()
    )
}

/// Resolve a target for a header operation: the data device plus where the
/// header lives (a detached `header=` file or the data device itself).
///
/// Matches crypttab entries by device identity in priority order:
///  1. exact crypttab name
///  2. raw `entry.device` string
///  3. resolved device (via `crypttab::resolve_device_spec` / `FsProbe::resolve_link`)
///     compared to the resolved target
///  4. mapper alias: `/dev/mapper/<entry.name>` or the active mapping name
///
/// If more than one entry matches the same resolved device, refuse with an
/// "ambiguous crypttab entries" error instead of silently picking the first.
pub fn resolve_header_target(
    ctx: &Context<'_>,
    target: &str,
) -> Result<(String, super::HeaderSource)> {
    let data = resolve_target_device(ctx, target)?;

    // Collect all crypttab entries that could match this target, by device identity.
    let entries = ctx.entries()?;
    let mut matching_entries: Vec<&CrypttabEntry> = Vec::new();

    for entry in &entries {
        let mut matched = false;

        // 1. exact crypttab name
        if entry.name == target {
            matched = true;
        }
        // 2. raw entry.device string
        if !matched && entry.device == target {
            matched = true;
        }
        // 3. resolved device compared to resolved target
        if !matched {
            let resolved_target = crypttab::resolve_device_spec(
                ctx.runner,
                ctx.fs,
                target,
            );
            let resolved_entry_device = crypttab::resolve_device_spec(
                ctx.runner,
                ctx.fs,
                &entry.device,
            );
            if resolved_target == resolved_entry_device {
                matched = true;
            }
        }
        // 4. mapper alias: /dev/mapper/<entry.name> or active mapping name
        if !matched {
            let mapper_alias = format!("/dev/mapper/{}", entry.name);
            if target == mapper_alias
                || target == entry.name
            {
                matched = true;
            }
        }

        if matched {
            matching_entries.push(entry);
        }
    }

    // Ambiguity check: more than one entry matches the same device identity.
    if matching_entries.len() > 1 {
        let device_names: Vec<String> = matching_entries
            .iter()
            .map(|e| e.name.clone())
            .collect();
        bail!(
            "ambiguous crypttab entries for {}: {}. Refusing to pick one silently; \
             specify the entry by name or use a different target.",
            data,
            device_names.join(", ")
        );
    }

    let entry = matching_entries.first();

    let source = match entry {
        Some(entry) => match entry.header_option() {
            Some(raw) if entry.header_path().is_none() => bail!(
                "crypttab entry '{}' has an invalid header= path '{raw}'; it must be absolute with no control characters",
                entry.name
            ),
            Some(_) => super::HeaderSource::from_path(entry.header_path()),
            None => super::HeaderSource::default(),
        },
        None => super::HeaderSource::default(),
    };
    if let Some(header) = &source.detached {
        if !ctx.fs.path_exists(&header.to_string_lossy()) {
            bail!(
                "detached header {} is missing; restore it before running a header operation",
                header.display()
            );
        }
    }
    Ok((data, source))
}

/// Mount an fstab target (uses the existing fstab entry, if any).
pub fn mount_plan(target: &str) -> CommandPlan {
    CommandPlan::new("mount", vec!["--".into(), target.to_string()])
}

/// Mount a device at an explicit target (no fstab entry required).
pub fn mount_device_plan(source: &str, target: &str) -> CommandPlan {
    CommandPlan::new(
        "mount",
        vec!["--".into(), source.to_string(), target.to_string()],
    )
}

/// Unmount a target, optionally lazy (`-l`) or forced (`-f`).
pub fn plan_umount(target: &str, lazy: bool, force: bool) -> CommandPlan {
    let mut args = Vec::new();
    if lazy {
        args.push("-l".into());
    }
    if force {
        args.push("-f".into());
    }
    args.push("--".into());
    args.push(target.to_string());
    CommandPlan::new("umount", args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    #[test]
    fn plan_mount_device_explicit_source_and_target() {
        let plan = mount_device_plan("/dev/vg0/home", "/srv/home");
        assert_eq!(plan.program, "mount");
        assert_eq!(plan.args, vec!["--", "/dev/vg0/home", "/srv/home"]);
    }

    #[test]
    fn plan_umount_modes() {
        assert_eq!(plan_umount("/data", false, false).args, vec!["--", "/data"]);
        assert_eq!(
            plan_umount("/data", true, false).args,
            vec!["-l", "--", "/data"]
        );
        assert_eq!(
            plan_umount("/data", false, true).args,
            vec!["-f", "--", "/data"]
        );
        assert_eq!(plan_umount("/data", false, false).program, "umount");
    }

    #[test]
    fn close_falls_back_to_direct_findmnt_when_graph_missing() {
        let runner = MockRunner::new();
        // lsblk fails => empty graph, mapper cannot be resolved
        runner.on("lsblk", |_, _| CommandOutput::fail(1, "no lsblk"));
        runner.on("dmsetup", |_, _| CommandOutput::ok("cryptroot\n"));
        runner.on("cryptsetup", |args, _| {
            if args.first().map(String::as_str) == Some("status") {
                CommandOutput::ok("  type:    LUKS2\n  device:  /dev/sda2\n")
            } else {
                CommandOutput::ok("")
            }
        });
        // Global scan fails (empty inventory); direct source lookup finds a mount.
        runner.on("findmnt", |args, _| {
            if args.iter().any(|a| a == "/dev/mapper/cryptroot") {
                CommandOutput::ok("/mnt/data\n")
            } else {
                CommandOutput::fail(1, "no findmnt")
            }
        });
        let fs = FakeFs::new().with_mapper("cryptroot");
        let ctx = Context::new(&runner, &fs);
        let err = plan_close(&ctx, "cryptroot", false, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("still has active mounts"), "{msg}");
        assert!(msg.contains("/mnt/data"), "{msg}");
    }
}
