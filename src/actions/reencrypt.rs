//! LUKS2 reencryption plans.

use super::{CommandPlan, HeaderSource};

/// Resume an interrupted LUKS2 reencryption.
pub fn resume_reencrypt_plan(
    device: &str,
    active_name: Option<&str>,
    header: &HeaderSource,
) -> CommandPlan {
    let mut args = vec!["reencrypt".to_string()];
    if device.starts_with('-') {
        args.push("--resume-only".into());
        if let Some(name) = active_name {
            args.push("--active-name".into());
            args.push(name.into());
        }
        args.push("--".into());
        args.push(device.to_string());
    } else {
        args.push(device.to_string());
        args.push("--resume-only".into());
        if let Some(name) = active_name {
            args.push("--active-name".into());
            args.push(name.into());
        }
    }
    let mut plan = CommandPlan::new("cryptsetup", args).with_note(
        "resumes an interrupted LUKS2 reencryption; do not interrupt and do not restore an old header over it",
    );
    header.apply(&mut plan);
    plan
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
