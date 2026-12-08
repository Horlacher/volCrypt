use clap::Parser;

use volcrypt::cli::{self, Cli};

fn sanitize_path_for_root() {
    // When running as root, drop empty/relative PATH entries to avoid executing
    // attacker-controlled binaries from the working directory. Absolute entries
    // (including Nix store paths) are preserved.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(path) = std::env::var_os("PATH") else {
        std::env::set_var(
            "PATH",
            "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        return;
    };
    let safe: Vec<_> = std::env::split_paths(&path)
        .filter(|p| p.is_absolute())
        .collect();
    if let Ok(joined) = std::env::join_paths(&safe) {
        if !joined.is_empty() {
            std::env::set_var("PATH", joined);
        } else {
            std::env::set_var(
                "PATH",
                "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            );
        }
    }
}

fn main() {
    sanitize_path_for_root();
    let cli = Cli::parse();
    let json = cli.json;
    if let Err(err) = cli::run(cli) {
        if json {
            println!("{}", serde_json::json!({"error": format!("{err:#}")}));
        } else {
            eprintln!("Error: {err:#}");
        }
        std::process::exit(1);
    }
}
