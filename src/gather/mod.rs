//! Build the device model from crypttab + disk scan and run the detailed
//! per-volume probe.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::backend::{cryptsetup, dmsetup, findmnt_df, lsblk, lvm, CommandRunner, FsProbe};
use crate::crypttab::{self, resolve_device_spec};
use crate::model::{
    AvailableMount, CrypttabEntry, Device, DeviceSource, FsInfo, HeaderProbe, InspectReport,
    KeyfileInfo, LsblkInfo, LvInfo, LvmInfo, LvmReport, MountPoint, OpenMode, OpenState, Severity,
    ThinPoolInfo, VgInfo, VolumeFormat, Warning,
};

/// Shared access to the outside world plus the configured crypttab path.
#[derive(Clone)]
pub struct Context<'a> {
    pub runner: &'a dyn CommandRunner,
    pub fs: &'a dyn FsProbe,
    pub crypttab_path: PathBuf,
    pub fstab_path: PathBuf,
    /// Root for volcrypt-managed backups (headers, tokens, crypttab copies).
    pub backup_dir: PathBuf,
    /// Bounded probe parallelism (cryptsetup is rate-limited on some hosts).
    pub workers: usize,
}

impl<'a> Context<'a> {
    /// Create a context with built-in defaults.
    ///
    /// Entry points that honor user configuration must call
    /// [`Self::with_crypttab`] and [`Self::with_backup_dir`]; this constructor
    /// does not read settings and never creates directories.
    pub fn new(runner: &'a dyn CommandRunner, fs: &'a dyn FsProbe) -> Self {
        Self {
            runner,
            fs,
            crypttab_path: default_crypttab_path(),
            fstab_path: PathBuf::from("/etc/fstab"),
            backup_dir: PathBuf::from(crate::paths::DEFAULT_BACKUP_DIR),
            workers: 4,
        }
    }

    pub fn with_backup_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.backup_dir = dir.into();
        self
    }

    pub fn with_crypttab(mut self, path: impl Into<PathBuf>) -> Self {
        self.crypttab_path = path.into();
        self
    }

    pub fn with_fstab(mut self, path: impl Into<PathBuf>) -> Self {
        self.fstab_path = path.into();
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
mod snapshot;
mod target;
mod util;

pub(crate) use inspect::enrich_tokens_from_json;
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

/// Warnings for one detached header file path: missing (Error), symlink
/// (Warn) or group/other-readable (Warn, it contains key material).
pub fn header_file_warnings(path: &str, fs: &dyn FsProbe) -> Vec<Warning> {
    if !fs.path_exists(path) {
        return vec![Warning {
            code: "missing-header-file".into(),
            severity: Severity::Error,
            message: format!("detached header {path} is missing; header actions are refused"),
        }];
    }
    let Some(meta) = fs.path_metadata(path) else {
        return Vec::new();
    };
    if meta.is_symlink {
        return vec![Warning {
            code: "header-file-symlink".into(),
            severity: Severity::Warn,
            message: format!(
                "detached header {path} is a symlink; it is resolved for probing but displayed as configured"
            ),
        }];
    }
    if meta.mode & 0o077 != 0 {
        return vec![Warning {
            code: "insecure-header-file".into(),
            severity: Severity::Warn,
            message: format!(
                "detached header {path} is readable by group/others (mode {:04o}); it contains key material",
                meta.mode & 0o777
            ),
        }];
    }
    Vec::new()
}

/// Warnings for a crypttab entry's `header=` option, including a malformed
/// path (which is an Error even though nothing can be probed).
pub fn detached_header_warnings(entry: &CrypttabEntry, fs: &dyn FsProbe) -> Vec<Warning> {
    let Some(raw) = entry.header_option() else {
        return Vec::new();
    };
    match entry.header_path() {
        Some(path) => header_file_warnings(path, fs),
        None => vec![Warning {
            code: "missing-header-file".into(),
            severity: Severity::Error,
            message: format!(
                "crypttab header= option '{raw}' is not a usable path (absolute, no control characters)"
            ),
        }],
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::util::parallel_map;
    use super::{
        bind_by_device, bind_by_name, classify_target, detached_header_warnings, resolve_state,
        resolve_target, validate_named_target, DeviceIndex, EntryBinding, TargetFacts, TargetKind,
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
    fn context_new_uses_builtin_defaults() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::new();
        let ctx = super::Context::new(&runner, &fs);
        assert_eq!(ctx.crypttab_path, std::path::PathBuf::from("/etc/crypttab"));
        assert_eq!(
            ctx.backup_dir,
            std::path::PathBuf::from(crate::paths::DEFAULT_BACKUP_DIR)
        );
        assert_eq!(ctx.workers, 4);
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

    fn header_entry(options: &[&str]) -> CrypttabEntry {
        CrypttabEntry {
            name: "data".into(),
            device: "/dev/sda1".into(),
            keyfile: "-".into(),
            options: options.iter().map(|option| (*option).to_string()).collect(),
        }
    }

    #[test]
    fn detached_header_warnings_cover_missing_symlink_and_broad_modes() {
        use crate::backend::PathMetadata;
        use crate::model::Severity;
        use crate::testkit::FakeFs;

        let entry = header_entry(&["luks", "header=/mnt/usb/hdr.img"]);
        let missing = detached_header_warnings(&entry, &FakeFs::new());
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].severity, Severity::Error);
        assert_eq!(missing[0].code, "missing-header-file");

        let mut fs = FakeFs::new().with_regular("/mnt/usb/hdr.img");
        fs.metadata.insert(
            "/mnt/usb/hdr.img".into(),
            PathMetadata {
                is_symlink: true,
                is_dir: false,
                mode: 0o777,
                uid: 0,
                has_posix_acl: false,
            },
        );
        let symlink = detached_header_warnings(&entry, &fs);
        assert_eq!(symlink[0].code, "header-file-symlink");
        assert_eq!(symlink[0].severity, Severity::Warn);

        fs.metadata.insert(
            "/mnt/usb/hdr.img".into(),
            PathMetadata {
                is_symlink: false,
                is_dir: false,
                mode: 0o644,
                uid: 0,
                has_posix_acl: false,
            },
        );
        let broad = detached_header_warnings(&entry, &fs);
        assert_eq!(broad[0].code, "insecure-header-file");
        assert!(broad[0].message.contains("0644"), "{:?}", broad[0]);

        fs.metadata.insert(
            "/mnt/usb/hdr.img".into(),
            PathMetadata {
                is_symlink: false,
                is_dir: false,
                mode: 0o600,
                uid: 0,
                has_posix_acl: false,
            },
        );
        assert!(detached_header_warnings(&entry, &fs).is_empty());

        let invalid = header_entry(&["luks", "header=relative.img"]);
        let invalid_warnings = detached_header_warnings(&invalid, &fs);
        assert_eq!(invalid_warnings[0].severity, Severity::Error);
        assert!(
            invalid_warnings[0].message.contains("not a usable path"),
            "{:?}",
            invalid_warnings[0]
        );

        assert!(detached_header_warnings(&header_entry(&["luks"]), &fs).is_empty());
    }
}
