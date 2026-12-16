//! Build the device model from crypttab + disk scan and run the detailed
//! per-volume probe.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::backend::{cryptsetup, dmsetup, findmnt_df, lsblk, lvm, CommandRunner, FsProbe};
use crate::crypttab::{self, resolve_device_spec};
use crate::model::{
    compute_warnings_with_keyfile_status, AvailableMount, CrypttabEntry, Device, DeviceSource,
    FsInfo, HeaderProbe, InspectReport, KeyfileInfo, LsblkInfo, LvInfo, LvmInfo, LvmReport,
    MountPoint, OpenMode, OpenState, Severity, ThinPoolInfo, VgInfo, VolumeFormat, Warning,
};

/// Shared access to the outside world plus the configured crypttab path.
#[derive(Clone)]
pub struct Context<'a> {
    pub runner: &'a dyn CommandRunner,
    pub fs: &'a dyn FsProbe,
    pub crypttab_path: PathBuf,
    pub fstab_path: PathBuf,
    /// Bounded probe parallelism (cryptsetup is rate-limited on some hosts).
    pub workers: usize,
    /// Human-readable (`df -h`) or byte (`df -B1`) usage.
    pub df_human: bool,
}

impl<'a> Context<'a> {
    pub fn new(runner: &'a dyn CommandRunner, fs: &'a dyn FsProbe) -> Self {
        Self {
            runner,
            fs,
            crypttab_path: default_crypttab_path(),
            fstab_path: PathBuf::from("/etc/fstab"),
            workers: 4,
            df_human: true,
        }
    }

    pub fn with_crypttab(mut self, path: impl Into<PathBuf>) -> Self {
        self.crypttab_path = path.into();
        self
    }

    pub fn with_fstab(mut self, path: impl Into<PathBuf>) -> Self {
        self.fstab_path = path.into();
        self
    }

    pub fn with_df_human(mut self, df_human: bool) -> Self {
        self.df_human = df_human;
        self
    }

    pub fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers.max(1);
        self
    }

    pub fn entries(&self) -> Result<Vec<CrypttabEntry>> {
        crypttab::load_entries(&self.crypttab_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && unsafe { libc::geteuid() } != 0
            {
                anyhow::anyhow!(
                    "reading {}: {err} (run as root, or use --crypttab to point at a readable file)",
                    self.crypttab_path.display()
                )
            } else {
                anyhow::anyhow!("reading {}: {err}", self.crypttab_path.display())
            }
        })
    }
}

mod inspect;
mod scan;
mod target;
mod util;

pub use inspect::*;
pub use scan::*;
pub use target::*;
pub use util::absolute;

pub fn default_crypttab_path() -> PathBuf {
    // When running as root, ignore an inherited $CRYPTTAB to avoid redirecting a
    // privileged session at an attacker-chosen file. Use --crypttab instead.
    if unsafe { libc::geteuid() == 0 } {
        return PathBuf::from("/etc/crypttab");
    }
    std::env::var_os("CRYPTTAB")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/crypttab"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::util::parallel_map;
    use super::{
        bind_by_device, bind_by_name, classify_target, resolve_state, resolve_target,
        validate_named_target, DeviceIndex, EntryBinding, TargetFacts, TargetKind,
    };
    use crate::model::{CrypttabEntry, OpenState};

    fn entry(name: &str, device: &str, keyfile: &str) -> CrypttabEntry {
        CrypttabEntry {
            name: name.into(),
            device: device.into(),
            keyfile: keyfile.into(),
            options: vec!["luks".into()],
        }
    }

    #[test]
    fn parallel_map_preserves_order_under_contention() {
        let items: Vec<usize> = (0..128).collect();
        let out = parallel_map(&items, 8, |n| {
            if n % 9 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            n * 10
        });
        let expected: Vec<usize> = items.iter().map(|n| n * 10).collect();
        assert_eq!(out, expected);
    }

    #[test]
    fn classify_target_distinguishes_specs_paths_and_names() {
        for spec in ["UUID=abc", "LABEL=data", "PARTUUID=abc", "PARTLABEL=data"] {
            assert_eq!(
                classify_target(spec, TargetFacts::default()),
                TargetKind::Spec
            );
        }
        assert_eq!(
            classify_target(
                "/dev/sda1",
                TargetFacts {
                    has_slash: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Path
        );
        assert_eq!(
            classify_target(
                "sda1",
                TargetFacts {
                    is_block_device: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Path
        );
        assert_eq!(
            classify_target(
                "cryptroot",
                TargetFacts {
                    in_crypttab: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Name
        );
        assert_eq!(
            classify_target(
                "cryptroot",
                TargetFacts {
                    is_mapper: true,
                    ..TargetFacts::default()
                }
            ),
            TargetKind::Name
        );
        assert_eq!(
            classify_target("ABC-123", TargetFacts::default()),
            TargetKind::UuidPrefix
        );
    }

    #[test]
    fn resolve_target_uses_prefix_path_and_basename() {
        let prefix = resolve_target("ABC", TargetKind::UuidPrefix, Some("/dev/sda1".into()));
        assert!(prefix.is_path);
        assert_eq!(prefix.mapping, "sda1");
        assert_eq!(prefix.device_hint.as_deref(), Some("/dev/sda1"));
        assert_eq!(prefix.uuid_prefix_check, None);

        let spec = resolve_target("UUID=root", TargetKind::Spec, Some("/dev/sda2".into()));
        assert_eq!(spec.mapping, "sda2");
        assert_eq!(spec.device_hint.as_deref(), Some("/dev/sda2"));
        assert_eq!(spec.uuid_prefix_check.as_deref(), Some("root"));

        let passthrough = resolve_target("PARTUUID=abc", TargetKind::Spec, None);
        assert_eq!(passthrough.mapping, "PARTUUID=abc");
        assert_eq!(passthrough.device_hint.as_deref(), Some("PARTUUID=abc"));

        let name = resolve_target("cryptroot", TargetKind::Name, None);
        assert!(!name.is_path);
        assert_eq!(name.mapping, "cryptroot");
        assert!(name.device_hint.is_none());
    }

    #[test]
    fn validate_named_target_reports_configured_crypttab_path() {
        let err = validate_named_target("ghost", false, false, Path::new("/tmp/crypttab"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "mapping 'ghost' is neither in /tmp/crypttab nor currently open"
        );
        assert!(validate_named_target("data", true, false, Path::new("/etc/crypttab")).is_ok());
        assert!(validate_named_target("data", false, true, Path::new("/etc/crypttab")).is_ok());
    }

    #[test]
    fn name_binding_takes_crypttab_device_and_keyfile() {
        let binding = bind_by_name(
            &entry("data", "UUID=abc", "/keys/data.key"),
            "data",
            "/dev/sda1".into(),
        );
        assert_eq!(binding.mapping, "data");
        assert_eq!(binding.device.as_deref(), Some("/dev/sda1"));
        assert_eq!(binding.keyfile.as_deref(), Some("/keys/data.key"));
        assert!(binding.in_crypttab);
    }

    #[test]
    fn device_binding_ignores_basename_collisions_and_mapper_specs() {
        let entries = vec![
            entry("sda1", "/dev/sdb1", "-"),
            entry("data", "/dev/sda1", "/keys/data.key"),
        ];
        let resolve = |spec: &str| spec.to_string();

        assert_eq!(
            bind_by_device(&entries, "sda1", "sda1", resolve).map(|binding| binding.mapping),
            None
        );
        let binding = bind_by_device(&entries, "/dev/sda1", "/dev/sda1", resolve).unwrap();
        assert_eq!(binding.mapping, "data");
        assert_eq!(binding.device.as_deref(), Some("/dev/sda1"));
        assert_eq!(binding.keyfile.as_deref(), Some("/keys/data.key"));

        let mapper_only = vec![entry("m", "/dev/mapper/data", "-")];
        assert!(bind_by_device(
            &mapper_only,
            "/dev/mapper/data",
            "/dev/mapper/data",
            resolve
        )
        .is_none());
    }

    #[test]
    fn device_binding_uses_resolved_identity_and_first_match() {
        let entries = vec![
            entry("first", "UUID=abc", "-"),
            entry("second", "/dev/disk/by-uuid/abc", "key"),
        ];
        let binding = bind_by_device(&entries, "/dev/disk/by-uuid/abc", "/dev/sda1", |spec| {
            if spec == "UUID=abc" {
                "/dev/sda1".into()
            } else {
                spec.to_string()
            }
        })
        .unwrap();
        assert_eq!(binding.mapping, "first");
        assert_eq!(binding.device.as_deref(), Some("/dev/sda1"));
    }

    #[test]
    fn standalone_mapper_hint_resolves_container_and_open_state() {
        let mut index = DeviceIndex::default();
        index
            .mapper_to_dev
            .insert("cryptroot".into(), "/dev/sda2".into());
        let binding = EntryBinding {
            mapping: "sda2".into(),
            device: None,
            keyfile: None,
            in_crypttab: false,
        };
        let state = resolve_state(
            binding,
            Some("/dev/mapper/cryptroot"),
            Some("/dev/mapper/cryptroot"),
            &index,
            |mapping| mapping == "cryptroot",
            |_| true,
        );
        assert_eq!(state.mapping, "cryptroot");
        assert_eq!(state.container.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.device.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.open, OpenState::Opened);
        assert!(!state.in_crypttab);
    }

    #[test]
    fn standalone_device_hint_follows_dev_to_mapper_index() {
        let mut index = DeviceIndex::default();
        index
            .dev_to_mapper
            .insert("/dev/sda2".into(), "custom".into());
        let binding = EntryBinding {
            mapping: "sda2".into(),
            device: None,
            keyfile: None,
            in_crypttab: false,
        };
        let state = resolve_state(
            binding,
            Some("/dev/sda2"),
            Some("/dev/sda2"),
            &index,
            |_| false,
            |_| true,
        );
        assert_eq!(state.mapping, "custom");
        assert_eq!(state.container.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.device.as_deref(), Some("/dev/sda2"));
        assert_eq!(state.open, OpenState::Opened);
    }

    #[test]
    fn offline_and_closed_states_depend_on_device_presence() {
        let binding = EntryBinding {
            mapping: "missing".into(),
            device: Some("/dev/never".into()),
            keyfile: None,
            in_crypttab: true,
        };
        let offline = resolve_state(
            binding.clone(),
            None,
            None,
            &DeviceIndex::default(),
            |_| false,
            |_| false,
        );
        assert_eq!(offline.open, OpenState::Offline);
        assert_eq!(offline.container.as_deref(), Some("/dev/never"));

        let closed = resolve_state(
            binding,
            None,
            None,
            &DeviceIndex::default(),
            |_| false,
            |_| true,
        );
        assert_eq!(closed.open, OpenState::Closed);
    }

    #[test]
    fn open_mapping_gets_container_from_index() {
        let mut index = DeviceIndex::default();
        index
            .mapper_to_dev
            .insert("data".into(), "/dev/sda1".into());
        let binding = EntryBinding {
            mapping: "data".into(),
            device: Some("/dev/sda1".into()),
            keyfile: None,
            in_crypttab: true,
        };
        let state = resolve_state(binding, None, None, &index, |name| name == "data", |_| true);
        assert_eq!(state.open, OpenState::Opened);
        assert_eq!(state.container.as_deref(), Some("/dev/sda1"));
        assert_eq!(state.device.as_deref(), Some("/dev/sda1"));
    }

    #[test]
    fn entries_permission_denied_mentions_root_when_unprivileged() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            // Root ignores file mode; can't exercise PermissionDenied portably.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crypttab");
        std::fs::write(&path, "data UUID=abc none luks\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let runner = crate::backend::SystemRunner;
        let fs = crate::testkit::RealFs;
        let ctx = super::Context::new(&runner, &fs).with_crypttab(path.clone());
        let err = ctx.entries().unwrap_err().to_string();
        assert!(err.contains("Permission denied"), "{err}");
        assert!(err.contains("run as root"), "{err}");
        assert!(err.contains("--crypttab"), "{err}");
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
    }
}
