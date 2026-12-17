//! LUKS2 token command plans and safe export writing.

use std::path::Path;

use anyhow::{bail, Context as _, Result};

use super::{CommandPlan, HeaderSource};

/// `cryptsetup token export` for an on-device header - the JSON payload goes to stdout.
pub fn token_export_plan(device: &str, id: u32) -> CommandPlan {
    token_export_plan_with_header(device, id, &HeaderSource::default())
}

/// `cryptsetup token export` with an explicit header location.
pub fn token_export_plan_with_header(device: &str, id: u32, header: &HeaderSource) -> CommandPlan {
    let mut args = vec!["token".to_string(), "export".to_string()];
    if device.starts_with('-') {
        args.extend(["--token-id".into(), id.to_string(), "--".into()]);
        args.push(device.to_string());
    } else {
        args.push(device.to_string());
        args.extend(["--token-id".into(), id.to_string()]);
    }
    let mut plan = CommandPlan::new("cryptsetup", args)
        .with_note("exports the token payload; the JSON is captured, not printed");
    header.apply(&mut plan);
    plan
}

/// `cryptsetup token import --json-file <path>` for an on-device header.
pub fn token_import_plan(device: &str, json_file: &Path) -> CommandPlan {
    token_import_plan_with_header(device, json_file, &HeaderSource::default())
}

/// `cryptsetup token import` with an explicit header location.
pub fn token_import_plan_with_header(
    device: &str,
    json_file: &Path,
    header: &HeaderSource,
) -> CommandPlan {
    let json_file = json_file.to_string_lossy().into_owned();
    let mut args = vec!["token".to_string(), "import".to_string()];
    if device.starts_with('-') {
        args.extend(["--json-file".into(), json_file, "--".into()]);
        args.push(device.to_string());
    } else {
        args.push(device.to_string());
        args.extend(["--json-file".into(), json_file]);
    }
    let mut plan = CommandPlan::new("cryptsetup", args);
    header.apply(&mut plan);
    plan
}

/// `cryptsetup token remove --token-id <id>` for an on-device header.
pub fn token_remove_plan(device: &str, id: u32) -> CommandPlan {
    token_remove_plan_with_header(device, id, &HeaderSource::default())
}

/// `cryptsetup token remove` with an explicit header location; removes the
/// token, not its keyslot.
pub fn token_remove_plan_with_header(device: &str, id: u32, header: &HeaderSource) -> CommandPlan {
    let mut args = vec!["token".to_string(), "remove".to_string()];
    if device.starts_with('-') {
        args.extend(["--token-id".into(), id.to_string(), "--".into()]);
        args.push(device.to_string());
    } else {
        args.push(device.to_string());
        args.extend(["--token-id".into(), id.to_string()]);
    }
    let mut plan = CommandPlan::new("cryptsetup", args).with_note(format!(
        "removes token {id} only; the keyslot it referenced is not removed"
    ));
    header.apply(&mut plan);
    plan
}

/// Validate an import payload: a regular, non-symlink JSON file.
pub fn validate_token_json_file(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("reading token JSON {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked token JSON {}; provide a regular file",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!("token JSON {} is not a regular file", path.display());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading token JSON {}", path.display()))?;
    serde_json::from_str::<serde_json::Value>(&text)
        .with_context(|| format!("{} is not valid JSON", path.display()))?;
    Ok(())
}

/// Write an exported token payload: never overwrite, never follow a symlink,
/// `0600` in a private directory.
pub fn write_token_export(output: &Path, payload: &str) -> Result<()> {
    if std::fs::symlink_metadata(output).is_ok() {
        bail!(
            "refusing to overwrite existing token export {}; choose a new path",
            output.display()
        );
    }
    super::prepare_header_dir(output)?;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .with_context(|| format!("creating token export {}", output.display()))?;
    if let Err(err) = file
        .write_all(payload.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(output);
        return Err(err).with_context(|| format!("writing token export {}", output.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn plans_put_options_before_the_terminator_for_dashed_devices() {
        assert_eq!(
            token_export_plan("/dev/sda1", 3).args,
            ["token", "export", "/dev/sda1", "--token-id", "3"]
        );
        assert_eq!(
            token_export_plan("-disk.img", 3).args,
            ["token", "export", "--token-id", "3", "--", "-disk.img"]
        );
        assert_eq!(
            token_import_plan("/dev/sda1", Path::new("/tmp/t.json")).args,
            ["token", "import", "/dev/sda1", "--json-file", "/tmp/t.json"]
        );
        assert_eq!(
            token_remove_plan("-disk.img", 1).args,
            ["token", "remove", "--token-id", "1", "--", "-disk.img"]
        );
    }

    #[test]
    fn plans_carry_a_detached_header() {
        let header = HeaderSource::from_path(Some("/mnt/usb/hdr.img"));
        assert_eq!(
            token_export_plan_with_header("/dev/sda1", 3, &header).args,
            [
                "token",
                "export",
                "/dev/sda1",
                "--token-id",
                "3",
                "--header",
                "/mnt/usb/hdr.img"
            ]
        );
        assert_eq!(
            token_import_plan_with_header("/dev/sda1", Path::new("/tmp/t.json"), &header).args,
            [
                "token",
                "import",
                "/dev/sda1",
                "--json-file",
                "/tmp/t.json",
                "--header",
                "/mnt/usb/hdr.img"
            ]
        );
        assert_eq!(
            token_remove_plan_with_header("-disk.img", 1, &header).args,
            [
                "token",
                "remove",
                "--token-id",
                "1",
                "--header",
                "/mnt/usb/hdr.img",
                "--",
                "-disk.img"
            ]
        );
    }

    #[test]
    fn write_token_export_is_0600_and_never_overwrites() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("token.json");
        write_token_export(&path, "{\"a\":1}").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":1}");
        let err = write_token_export(&path, "{}").unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
    }

    #[test]
    fn validate_token_json_file_rejects_non_json() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("bad.json");
        std::fs::write(&path, "not json").unwrap();
        assert!(validate_token_json_file(&path).is_err());
        std::fs::write(&path, "{}").unwrap();
        assert!(validate_token_json_file(&path).is_ok());
    }
}
