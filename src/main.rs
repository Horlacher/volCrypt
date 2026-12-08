use clap::{CommandFactory, FromArgMatches};

use volcrypt::cli::{self, Cli};

const DEFAULT_SECURE_PATH: &str = "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn trusted_root_path_entry(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !dir.is_absolute() {
        return false;
    }
    let Ok(symlink_meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if symlink_meta.file_type().is_symlink() || !symlink_meta.is_dir() {
        return false;
    }
    if symlink_meta.uid() != 0 || symlink_meta.permissions().mode() & 0o022 != 0 {
        return false;
    }

    let trusted_system_dirs = [
        std::path::Path::new("/run/current-system/sw/bin"),
        std::path::Path::new("/usr/sbin"),
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/sbin"),
        std::path::Path::new("/bin"),
        std::path::Path::new("/nix/var/nix/profiles/default/bin"),
    ];
    if trusted_system_dirs.contains(&dir) {
        return true;
    }
    if dir.starts_with("/nix/store") {
        return true;
    }
    if let Ok(canonical) = std::fs::canonicalize(dir) {
        if canonical.starts_with("/nix/store") {
            let Ok(meta) = std::fs::metadata(&canonical) else {
                return false;
            };
            return meta.is_dir() && meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0;
        }
    }
    false
}

fn sanitize_path_for_root() {
    // When running as root, replace inherited PATH with verified trusted tool
    // directories. Reject empty/relative, user-writable, non-root-owned,
    // symlinked, and attacker-chosen absolute directories. Preserve trusted
    // system + Nix store/profile entries when present; fall back to secure path.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(path) = std::env::var_os("PATH") else {
        std::env::set_var("PATH", DEFAULT_SECURE_PATH);
        return;
    };
    let safe: Vec<_> = std::env::split_paths(&path)
        .filter(|p| trusted_root_path_entry(p))
        .collect();
    if let Ok(joined) = std::env::join_paths(&safe) {
        if !joined.is_empty() {
            std::env::set_var("PATH", joined);
            return;
        }
    }
    std::env::set_var("PATH", DEFAULT_SECURE_PATH);
}

fn print_clap_error(err: &clap::Error, stderr: bool) {
    let rendered = volcrypt::render::table::sanitize_text_block(&err.render().to_string());
    if stderr {
        eprint!("{rendered}");
    } else {
        print!("{rendered}");
    }
}

fn try_parse_cli() -> Result<(Cli, bool), clap::Error> {
    let command = Cli::command();
    let matches = command.try_get_matches()?;
    let explicit_crypttab =
        matches.value_source("crypttab") == Some(clap::parser::ValueSource::CommandLine);
    let cli = Cli::from_arg_matches(&matches)?;
    Ok((cli, explicit_crypttab))
}

fn json_requested_in_args(args: impl IntoIterator<Item = std::ffi::OsString>) -> bool {
    args.into_iter()
        .take_while(|arg| arg != std::ffi::OsStr::new("--"))
        .any(|arg| arg == std::ffi::OsStr::new("--json"))
}

fn main() {
    sanitize_path_for_root();
    let json_requested = json_requested_in_args(std::env::args_os().skip(1));
    let (cli, explicit_crypttab) = match try_parse_cli() {
        Ok((cli, explicit_crypttab)) => (cli, explicit_crypttab),
        Err(err) => {
            if !err.use_stderr() {
                print_clap_error(&err, false);
                return;
            }
            let exit_code = err.exit_code();
            if json_requested {
                let rendered = err.render().to_string();
                println!(
                    "{}",
                    serde_json::json!({"error": rendered.trim_end().to_string()})
                );
            } else {
                print_clap_error(&err, true);
            }
            std::process::exit(exit_code);
        }
    };
    let json = cli.json;
    if let Err(err) = cli::run_with_explicit_crypttab(cli, explicit_crypttab) {
        if json {
            println!("{}", serde_json::json!({"error": format!("{err:#}")}));
        } else {
            eprintln!(
                "Error: {}",
                volcrypt::render::table::sanitize_text_block(&format!("{err:#}"))
            );
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_requested_in_args_finds_global_flag_before_double_dash() {
        let args = ["--json", "inspect"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        assert!(json_requested_in_args(args));
        let args = ["inspect", "--json"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        assert!(json_requested_in_args(args));
        let args = ["--", "--json"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        assert!(!json_requested_in_args(args));
    }
}
