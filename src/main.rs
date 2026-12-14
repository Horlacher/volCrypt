use clap::{CommandFactory, FromArgMatches};

use volcrypt::cli::{self, Cli};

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
    cli::sanitize_path_for_root();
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
