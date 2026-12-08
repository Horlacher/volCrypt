//! Scriptable, non-interactive command surface.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::actions::{self, CommandPlan, FormatOptions, FormatPbkdf, LuksVersion, SecretFile};
use crate::backend::{cryptsetup, findmnt_df, lsblk, CommandRunner, FsProbe};
use crate::benchmark;
use crate::crypttab::{self, CrypttabDocument};
use crate::gather::{self, default_crypttab_path, Context};
use crate::model::{Device, HeaderProbe, InspectReport, OpenState, Severity, WarningIndicator};
use crate::testkit::RealFs;

#[derive(Debug, Parser)]
#[command(
    name = "volcrypt",
    display_name = "volCrypt",
    version,
    about = "Manage crypttab volumes (TUI by default, scriptable subcommands)"
)]
pub struct Cli {
    /// Alternate crypttab file (also honors $CRYPTTAB).
    #[arg(long, global = true, value_name = "PATH", env = "CRYPTTAB")]
    pub crypttab: Option<PathBuf>,
    /// Emit JSON (no color).
    #[arg(long, global = true)]
    pub json: bool,
    /// Disable color.
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Preview mutating commands instead of executing them.
    #[arg(long, global = true)]
    pub dry_run: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List merged crypttab + disk-scan devices.
    List,
    /// Show one volume (or all when no target is given).
    Status { target: Option<String> },
    /// Detailed panel for one volume.
    Inspect { target: String },
    /// Unlock a crypttab mapping (or a device spec without an entry).
    Open {
        name: String,
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Read the passphrase from stdin instead of prompting.
        #[arg(long)]
        passphrase_stdin: bool,
        /// Override the detected volume type.
        #[arg(long = "type", value_enum)]
        type_: Option<OpenTypeArg>,
    },
    /// Lock an open mapping (by mapping name, device path, or UUID=/LABEL=).
    Close {
        name: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        lazy_unmount: bool,
    },
    /// Verify-then-add a new key slot.
    AddKey {
        device: String,
        #[arg(long)]
        existing_key_file: PathBuf,
        #[arg(long)]
        new_key_file: PathBuf,
        #[arg(long)]
        key_slot: Option<u32>,
    },
    /// Remove a key slot (destructive).
    RemoveKey {
        device: String,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        key_slot: u32,
        #[arg(long)]
        yes: bool,
        /// Allow removing the last usable key slot.
        #[arg(long)]
        force: bool,
    },
    /// Erase all key slots (destructive).
    Wipe {
        device: String,
        /// Type the device path (or the name you passed) to confirm.
        #[arg(long)]
        confirm: String,
    },
    /// Change a passphrase/key.
    ChangeKey {
        device: String,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        new_key_file: PathBuf,
        #[arg(long)]
        key_slot: Option<u32>,
    },
    /// Back up a LUKS header.
    BackupHeader {
        device: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Restore a LUKS header (destructive).
    RestoreHeader {
        device: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long = "i-know-this-device")]
        i_know_this_device: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Inspect or edit crypttab entries.
    Crypttab {
        #[command(subcommand)]
        command: CrypttabCommand,
    },
    /// Show or edit the LUKS2 label/subsystem.
    Label {
        /// Mapping name, device path, or UUID=/LABEL= specifier.
        target: String,
        /// New label (omit to leave it unchanged).
        label: Option<String>,
        /// New subsystem; an empty string clears it.
        #[arg(long)]
        subsystem: Option<String>,
        /// Clear the label (equivalent to an empty label argument).
        #[arg(long)]
        clear: bool,
    },
    /// Format a device as LUKS (destructive).
    Format {
        device: String,
        #[arg(long)]
        luks1: bool,
        #[arg(long)]
        cipher: Option<String>,
        #[arg(long)]
        key_size: Option<u32>,
        /// LUKS2 header label.
        #[arg(long)]
        label: Option<String>,
        /// LUKS2 header subsystem.
        #[arg(long)]
        subsystem: Option<String>,
        /// Run `cryptsetup benchmark` and recommend PBKDF parameters.
        #[arg(long)]
        benchmark: bool,
        #[arg(long, default_value_t = 6.0)]
        target_seconds: f64,
        #[arg(long)]
        memory_kib: Option<u64>,
        /// Argon2 target derivation time in milliseconds.
        #[arg(long = "iter-time", value_name = "MS")]
        iter_time: Option<u64>,
        #[arg(long)]
        threads: Option<u32>,
        #[arg(long)]
        iterations: Option<u64>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Read the volume passphrase from stdin instead of a key file.
        #[arg(long)]
        passphrase_stdin: bool,
        /// Create a random 0600 keyfile at this path and use it.
        #[arg(long)]
        create_keyfile: Option<PathBuf>,
        /// After a successful format, add/replace this crypttab entry name.
        #[arg(long)]
        write_crypttab: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Run `cryptsetup benchmark` and show the recommendation.
    Benchmark,
    /// Generate shell completions.
    Completions {
        #[arg(value_enum)]
        shell: CompletionShell,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Powershell,
}

impl From<CompletionShell> for Shell {
    fn from(shell: CompletionShell) -> Self {
        match shell {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Zsh => Shell::Zsh,
            CompletionShell::Fish => Shell::Fish,
            CompletionShell::Elvish => Shell::Elvish,
            CompletionShell::Powershell => Shell::PowerShell,
        }
    }
}

/// `--type` values for opening a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OpenTypeArg {
    Luks,
    Plain,
    Bitlk,
    Tcrypt,
}

impl From<OpenTypeArg> for crate::crypttab::OpenKind {
    fn from(value: OpenTypeArg) -> Self {
        match value {
            OpenTypeArg::Luks => crate::crypttab::OpenKind::Luks,
            OpenTypeArg::Plain => crate::crypttab::OpenKind::Plain,
            OpenTypeArg::Bitlk => crate::crypttab::OpenKind::Bitlk,
            OpenTypeArg::Tcrypt => crate::crypttab::OpenKind::Tcrypt,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CrypttabCommand {
    /// List parsed entries.
    List,
    /// Add or replace an entry.
    Add {
        name: String,
        device: String,
        #[arg(default_value = "-")]
        keyfile: String,
        #[arg(default_value = "")]
        options: String,
    },
    /// Remove an entry.
    Remove { name: String },
}

const GREEN: &str = "\x1b[0;32m";
const RED: &str = "\x1b[0;31m";
const YELLOW: &str = "\x1b[0;33m";
const GREY: &str = "\x1b[0;90m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";

fn paint(enabled: bool, color: &str, text: &str) -> String {
    if enabled {
        format!("{color}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn use_color(no_color: bool, json: bool) -> bool {
    !no_color && !json && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

pub fn run(cli: Cli) -> Result<()> {
    let runner = crate::backend::SystemRunner;
    let fs = RealFs;
    let crypttab_path = cli.crypttab.clone().unwrap_or_else(default_crypttab_path);
    let ctx = Context::new(&runner, &fs).with_crypttab(crypttab_path);

    match &cli.command {
        None => {
            if !std::io::IsTerminal::is_terminal(&std::io::stdin())
                || !std::io::IsTerminal::is_terminal(&std::io::stdout())
            {
                anyhow::bail!(
                    "TUI requires a terminal; try a subcommand such as `volcrypt list` or `volcrypt inspect <name>`"
                );
            }
            crate::app::run(
                &ctx,
                crate::app::AppOptions {
                    no_color: cli.no_color,
                    explicit_crypttab: cli.crypttab.is_some(),
                },
            )
        }
        Some(command) => run_command(&ctx, command, &cli),
    }
}

fn run_command(ctx: &Context<'_>, command: &Command, cli: &Cli) -> Result<()> {
    let color = use_color(cli.no_color, cli.json);
    match command {
        Command::List => {
            let devices = gather::gather_devices(ctx)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else {
                print_device_table(&devices, &ctx.crypttab_path, color);
            }
        }
        Command::Status { target: None } => {
            let devices = gather::gather_devices(ctx)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else {
                print_device_table(&devices, &ctx.crypttab_path, color);
            }
        }
        Command::Status {
            target: Some(target),
        }
        | Command::Inspect { target } => {
            let report = gather::inspect_target(ctx, target)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_inspect(&report, color);
            }
        }
        Command::Open {
            name,
            key_file,
            passphrase_stdin,
            type_,
        } => {
            let plan = plan_open_or_manual(
                ctx,
                name,
                key_file.as_deref(),
                *passphrase_stdin,
                cli.dry_run,
                type_.map(Into::into),
            )?;
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::Close {
            name,
            force,
            lazy_unmount,
        } => {
            let (steps, _mounts) = actions::plan_close(ctx, name, *force, *lazy_unmount)?;
            execute_steps_or_preview(ctx.runner, &steps, cli.dry_run, cli.json)?;
        }
        Command::AddKey {
            device,
            existing_key_file,
            new_key_file,
            key_slot,
        } => {
            let device = actions::resolve_target_device(ctx, device)?;
            let steps = actions::add_key_steps(&device, existing_key_file, new_key_file, *key_slot);
            execute_steps_or_preview(ctx.runner, &steps, cli.dry_run, cli.json)?;
            if !cli.dry_run && !cli.json {
                println!("key added to {device}");
            }
        }
        Command::RemoveKey {
            device,
            key_file,
            key_slot,
            yes,
            force,
        } => {
            if !*yes && !cli.dry_run {
                bail!("refusing to remove a key without --yes");
            }
            let device = actions::resolve_target_device(ctx, device)?;
            if !force && !cli.dry_run {
                match actions::enabled_slot_count(ctx.runner, &device) {
                    Some(1) => bail!("refusing to remove the last usable key slot; use --force"),
                    None => bail!(
                        "cannot verify the remaining key slots (key-slot check failed); use --force"
                    ),
                    _ => {}
                }
            }
            let plan = actions::remove_key_plan(&device, key_file, *key_slot);
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::Wipe { device, confirm } => {
            let original = device.clone();
            let device = actions::resolve_target_device(ctx, device)?;
            if !cli.dry_run && !actions::confirm_token_matches(confirm, &[&device, &original]) {
                bail!("confirmation '{confirm}' does not match the device path '{device}'");
            }
            let plan = actions::wipe_plan(&device);
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::ChangeKey {
            device,
            key_file,
            new_key_file,
            key_slot,
        } => {
            let device = actions::resolve_target_device(ctx, device)?;
            let plan = actions::change_key_plan(&device, key_file, new_key_file, *key_slot);
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::BackupHeader { device, output } => {
            let original = device.clone();
            let device = actions::resolve_target_device(ctx, device)?;
            let name = if original.contains('/')
                || original.starts_with("UUID=")
                || original.starts_with("LABEL=")
            {
                device.rsplit('/').next().unwrap_or(&device).to_string()
            } else {
                original
            };
            let output = output
                .clone()
                .unwrap_or_else(|| actions::default_header_backup_path(&name));
            let plan = actions::header_backup_plan(&device, &output);
            if !cli.dry_run {
                actions::prepare_header_dir(&output)?;
                actions::precreate_header_backup(&output)?;
            }
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
            if !cli.dry_run {
                actions::restrict_header_backup(&output)?;
            }
        }
        Command::RestoreHeader {
            device,
            input,
            i_know_this_device,
            yes,
        } => {
            if !cli.dry_run && !*i_know_this_device {
                bail!("restoring a header requires --i-know-this-device");
            }
            let device = actions::resolve_target_device(ctx, device)?;
            if !cli.dry_run {
                let typed = if std::io::stdin().is_terminal() {
                    rpassword::prompt_password(format!(
                        "Type the device path to confirm restore into {device}: "
                    ))?
                } else if *yes {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    line
                } else {
                    bail!("refusing to restore without --yes on a non-interactive stdin");
                };
                if typed.trim() != device {
                    bail!("device path read-back did not match");
                }
            }
            let plan = actions::header_restore_plan(&device, input);
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::Crypttab { command } => run_crypttab(ctx, command, cli)?,
        Command::Label {
            target,
            label,
            subsystem,
            clear,
        } => {
            if *clear && label.is_some() {
                bail!("--clear cannot be combined with a label argument");
            }
            let device = actions::resolve_target_device(ctx, target)?;
            let header = match cryptsetup::probe_header(ctx.runner, ctx.fs, &device) {
                HeaderProbe::Valid(header) if header.version == 2 => header,
                _ => bail!(
                    "'{device}' is not a LUKS2 volume; label/subsystem are only supported on LUKS2"
                ),
            };
            let current_label = header.label.clone();
            let current_subsystem = header.subsystem.clone();
            let requested_label = if *clear {
                Some(String::new())
            } else {
                label.clone()
            };
            let requested_subsystem = subsystem.clone();
            if requested_label.is_none() && requested_subsystem.is_none() {
                bail!("nothing to change: pass a label, --subsystem, or --clear");
            }
            for (kind, value) in [
                ("label", requested_label.as_deref()),
                ("subsystem", requested_subsystem.as_deref()),
            ] {
                if let Some(value) = value {
                    actions::validate_label_value(kind, value)
                        .map_err(|err| anyhow::anyhow!(err))?;
                }
            }
            let change = actions::LabelChange::new(
                requested_label.as_deref(),
                requested_subsystem.as_deref(),
            )
            .only_changed(current_label.as_deref(), current_subsystem.as_deref());
            if change.is_empty() {
                bail!("nothing to change: the requested values already match");
            }
            let plan = actions::label_plan(&device, &change)?;
            if !cli.json {
                if let Some(label) = &change.label {
                    println!(
                        "label: {} -> {}",
                        metadata_text(current_label.as_deref()),
                        metadata_text(Some(label))
                    );
                }
                if let Some(subsystem) = &change.subsystem {
                    println!(
                        "subsystem: {} -> {}",
                        metadata_text(current_subsystem.as_deref()),
                        metadata_text(Some(subsystem))
                    );
                }
                if change.label.is_some() {
                    if let Some(old_label) =
                        current_label.as_deref().filter(|label| !label.is_empty())
                    {
                        for reference in actions::label_references(ctx, old_label) {
                            eprintln!("warning: {reference}");
                        }
                    }
                    eprintln!(
                        "warning: /dev/disk/by-label consumers may stop resolving after this change"
                    );
                }
            }
            execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::Format {
            device,
            luks1,
            cipher,
            key_size,
            label,
            subsystem,
            benchmark: run_benchmark,
            target_seconds,
            memory_kib,
            iter_time,
            threads,
            iterations,
            key_file,
            passphrase_stdin,
            create_keyfile,
            write_crypttab,
            yes,
        } => {
            let version = if *luks1 {
                LuksVersion::Luks1
            } else {
                LuksVersion::Luks2
            };
            if *luks1 && (memory_kib.is_some() || iter_time.is_some() || threads.is_some()) {
                bail!("LUKS1 only supports PBKDF2; use --iterations instead");
            }
            if *luks1 && (label.is_some() || subsystem.is_some()) {
                bail!("--label/--subsystem are only supported on LUKS2");
            }
            for (kind, value) in [
                ("label", label.as_deref()),
                ("subsystem", subsystem.as_deref()),
            ] {
                if let Some(value) = value {
                    actions::validate_label_value(kind, value)
                        .map_err(|err| anyhow::anyhow!(err))?;
                }
            }
            let mut options = FormatOptions::defaults(device.clone(), version);
            options.label = label.clone();
            options.subsystem = subsystem.clone();
            if let Some(cipher) = cipher {
                options.cipher = cipher.clone();
            }
            if let Some(key_size) = key_size {
                options.key_size = *key_size;
            }
            if *passphrase_stdin && (key_file.is_some() || create_keyfile.is_some()) {
                bail!("--passphrase-stdin cannot be combined with --key-file or --create-keyfile");
            }
            options.key_file = key_file.clone();
            if let Some(path) = create_keyfile {
                if cli.dry_run {
                    eprintln!("would create a random key file at {}", path.display());
                    options.key_file = Some(path.clone());
                } else {
                    options.key_file = Some(actions::create_random_keyfile(path)?);
                }
            }
            if !*passphrase_stdin && options.key_file.is_none() {
                bail!("format requires a key source: pass --key-file, --create-keyfile, or --passphrase-stdin");
            }
            if *run_benchmark {
                let bench = run_benchmark_raw(ctx.runner)?;
                options.pbkdf = recommend_from_benchmark(
                    &bench,
                    version,
                    *target_seconds,
                    *memory_kib,
                    *iter_time,
                    *threads,
                );
            } else if let Some(iterations) = iterations {
                options.pbkdf = FormatPbkdf::Pbkdf2 {
                    iterations: *iterations,
                };
            } else if memory_kib.is_some() || iter_time.is_some() || threads.is_some() {
                options.pbkdf = FormatPbkdf::Argon2id {
                    memory_kib: memory_kib.unwrap_or(1_048_576),
                    iter_time_ms: iter_time.unwrap_or(2000),
                    threads: threads.unwrap_or(4),
                };
            }
            let plan = if *passphrase_stdin {
                let passphrase = if cli.dry_run {
                    Vec::new()
                } else {
                    read_passphrase(true, "Volume passphrase: ")?
                };
                actions::format_plan_with_passphrase(&options, &passphrase)
            } else {
                actions::format_plan(&options)
            };
            let execute = *yes && !cli.dry_run;
            if !cli.json {
                println!("# format plan");
            }
            if cli.json {
                let output = execute.then(|| plan.run(ctx.runner));
                let plan_json = plan_value(&plan, !execute, output.as_ref());
                let crypttab_json = match (&output, write_crypttab) {
                    (Some(output), Some(name)) if output.success => {
                        Some(write_format_crypttab(ctx, name, &options)?.1)
                    }
                    (None, Some(name)) if !execute => {
                        let entry = crate::model::CrypttabEntry {
                            name: name.to_string(),
                            device: options.device.clone(),
                            keyfile: options
                                .key_file
                                .as_ref()
                                .map(|path| path.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "-".into()),
                            options: vec!["luks".into()],
                        };
                        Some(serde_json::json!({
                            "dry_run": true,
                            "path": ctx.crypttab_path.display().to_string(),
                            "would_backup": ctx.crypttab_path.exists(),
                            "entry": entry,
                        }))
                    }
                    _ => None,
                };
                let value = match crypttab_json {
                    Some(crypttab) => serde_json::json!({
                        "plan": plan_json,
                        "crypttab": crypttab,
                    }),
                    None => plan_json,
                };
                println!("{}", serde_json::to_string_pretty(&value)?);
                if let Some(output) = &output {
                    if !output.success {
                        bail!("command failed with status {:?}", output.code);
                    }
                }
            } else {
                execute_or_preview(ctx.runner, &plan, !execute, false)?;
                if execute {
                    if let Some(name) = write_crypttab {
                        let (backup, _) = write_format_crypttab(ctx, name, &options)?;
                        if let Some(backup) = backup {
                            eprintln!(
                                "backed up {} -> {}",
                                ctx.crypttab_path.display(),
                                backup.display()
                            );
                        }
                        println!("wrote crypttab entry '{name}'");
                    }
                } else {
                    if let Some(name) = write_crypttab {
                        let entry = crate::model::CrypttabEntry {
                            name: name.to_string(),
                            device: options.device.clone(),
                            keyfile: options
                                .key_file
                                .as_ref()
                                .map(|path| path.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "-".into()),
                            options: vec!["luks".into()],
                        };
                        let mut preview_doc = crate::crypttab::CrypttabDocument::default();
                        preview_doc.upsert(entry);
                        println!("# crypttab (dry-run, not written)");
                        print!("{}", preview_doc.serialize());
                        if ctx.crypttab_path.exists() {
                            println!(
                                "# would back up {} before writing",
                                ctx.crypttab_path.display()
                            );
                        }
                    }
                    println!("(not executed; pass --yes to run)");
                }
            }
        }
        Command::Benchmark => {
            let bench = run_benchmark_raw(ctx.runner)?;
            let argon = bench
                .argon2id
                .as_ref()
                .map(|argon| benchmark::recommend_argon2id(argon, 6.0, None, None));
            let pbkdf2 = bench
                .pbkdf2_sha512
                .map(|iters| benchmark::recommend_pbkdf2(iters, 6.0));
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "benchmark": bench,
                        "argon2id": argon,
                        "pbkdf2": pbkdf2,
                    }))?
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&bench)?);
                if let Some(rec) = &argon {
                    println!("# argon2id recommendation: {}", recommendation_text(rec));
                }
                if let Some(rec) = &pbkdf2 {
                    println!("# pbkdf2 recommendation: {}", recommendation_text(rec));
                }
            }
        }
        Command::Completions { shell } => {
            let mut command = Cli::command();
            let name = command.get_name().to_string();
            clap_complete::generate(
                Shell::from(*shell),
                &mut command,
                name,
                &mut std::io::stdout(),
            );
        }
    }
    Ok(())
}

fn recommendation_text(rec: &benchmark::Recommendation) -> String {
    match rec {
        benchmark::Recommendation::Argon2id { explanation, .. }
        | benchmark::Recommendation::Pbkdf2 { explanation, .. } => explanation.clone(),
    }
}

fn run_benchmark_raw(runner: &dyn CommandRunner) -> Result<benchmark::Benchmark> {
    let out = runner.run("cryptsetup", &["benchmark"]);
    if !out.success {
        bail!("cryptsetup benchmark failed: {}", out.stderr.trim());
    }
    Ok(benchmark::parse(&out.stdout))
}

fn recommend_from_benchmark(
    bench: &benchmark::Benchmark,
    version: LuksVersion,
    target_seconds: f64,
    memory_kib: Option<u64>,
    iter_time: Option<u64>,
    threads: Option<u32>,
) -> FormatPbkdf {
    match version {
        LuksVersion::Luks2 => {
            let argon = bench.argon2id.clone().unwrap_or(benchmark::Argon2Speed {
                iterations_per_sec: 3.0,
                memory_kib: 1_048_576,
                threads: 4,
            });
            match benchmark::recommend_argon2id(&argon, target_seconds, memory_kib, threads) {
                benchmark::Recommendation::Argon2id {
                    memory_kib,
                    threads,
                    estimated_secs,
                    ..
                } => FormatPbkdf::Argon2id {
                    memory_kib,
                    iter_time_ms: iter_time.unwrap_or_else(|| estimated_secs.max(1) * 1000),
                    threads,
                },
                _ => unreachable!(),
            }
        }
        LuksVersion::Luks1 => {
            let iters = bench
                .pbkdf2_sha512
                .or(bench.pbkdf2_sha256)
                .unwrap_or(100_000);
            match benchmark::recommend_pbkdf2(iters, target_seconds) {
                benchmark::Recommendation::Pbkdf2 { iterations, .. } => {
                    FormatPbkdf::Pbkdf2 { iterations }
                }
                _ => unreachable!(),
            }
        }
    }
}

fn plan_open_or_manual(
    ctx: &Context<'_>,
    name: &str,
    key_file: Option<&Path>,
    passphrase_stdin: bool,
    dry_run: bool,
    kind_override: Option<crate::crypttab::OpenKind>,
) -> Result<CommandPlan> {
    let entries = ctx.entries()?;
    if let Some(entry) = crypttab::find_by_name(&entries, name) {
        // Validate before prompting: already-open mappings and missing
        // devices should not ask for a passphrase.
        actions::ensure_open_target(ctx, &entry.name, &entry.device)?;
        if key_file.is_none() && !entry.has_keyfile() {
            let passphrase = if dry_run {
                Vec::new()
            } else {
                read_passphrase(passphrase_stdin, &format!("Passphrase for {name}: "))?
            };
            return actions::plan_open_with_secret_typed(
                ctx,
                name,
                None,
                Some(&passphrase),
                kind_override,
            );
        }
        return actions::plan_open_typed(ctx, name, key_file, kind_override);
    }
    actions::ensure_manual_open_target(ctx, name)?;
    let passphrase = if key_file.is_none() {
        Some(if dry_run {
            Vec::new()
        } else {
            read_passphrase(passphrase_stdin, &format!("Passphrase for {name}: "))?
        })
    } else {
        None
    };
    actions::plan_manual_open_typed(ctx, name, key_file, passphrase.as_deref(), kind_override)
}

fn read_passphrase(stdin_only: bool, prompt: &str) -> Result<Vec<u8>> {
    if !stdin_only && std::io::stdin().is_terminal() {
        return Ok(rpassword::prompt_password(prompt)?.into_bytes());
    }
    if stdin_only && std::io::stdin().is_terminal() {
        bail!(
            "--passphrase-stdin expects the passphrase on stdin; pipe it (e.g. printf '%s' '...' | volcrypt ... --passphrase-stdin) or omit --passphrase-stdin for an interactive prompt"
        );
    }
    let mut buffer = Vec::new();
    std::io::stdin().read_to_end(&mut buffer)?;
    while matches!(buffer.last(), Some(b'\n' | b'\r')) {
        buffer.pop();
    }
    if buffer.is_empty() {
        bail!("no passphrase provided");
    }
    Ok(buffer)
}

fn plan_value(
    plan: &CommandPlan,
    dry_run: bool,
    output: Option<&crate::backend::CommandOutput>,
) -> serde_json::Value {
    serde_json::json!({
        "program": plan.program,
        "args": plan.args,
        "command": plan.shell_line(),
        "note": plan.note,
        "dry_run": dry_run,
        "executed": output.is_some(),
        "success": output.map(|output| output.success),
        "stdout": output.map(|output| output.stdout.trim()),
        "stderr": output.map(|output| output.stderr.trim()),
    })
}

fn execute_or_preview(
    runner: &dyn CommandRunner,
    plan: &CommandPlan,
    dry_run: bool,
    json: bool,
) -> Result<()> {
    if let Some(note) = &plan.note {
        if !json {
            for line in note.lines() {
                eprintln!("{line}");
            }
        }
    }
    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&plan_value(plan, true, None))?
            );
        } else {
            println!("{}", plan.shell_line());
        }
        return Ok(());
    }
    let output = plan.run(runner);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&plan_value(plan, false, Some(&output)))?
        );
        if !output.success {
            bail!("command failed with status {:?}", output.code);
        }
        return Ok(());
    }
    println!("{}", plan.shell_line());
    print_output(&output)
}

fn steps_value(
    steps: &[actions::PlanStep],
    dry_run: bool,
    results: Option<&[(String, crate::backend::CommandOutput)]>,
) -> serde_json::Value {
    let steps: Vec<serde_json::Value> = steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let output = results
                .and_then(|results| results.get(index))
                .map(|(_, output)| output);
            serde_json::json!({
                "label": step.label,
                "program": step.plan.program,
                "args": step.plan.args,
                "command": step.plan.shell_line(),
                "dry_run": dry_run,
                "executed": output.is_some(),
                "success": output.map(|output| output.success),
                "stdout": output.map(|output| output.stdout.trim()),
                "stderr": output.map(|output| output.stderr.trim()),
            })
        })
        .collect();
    serde_json::json!({ "steps": steps })
}

fn execute_steps_or_preview(
    runner: &dyn CommandRunner,
    steps: &[actions::PlanStep],
    dry_run: bool,
    json: bool,
) -> Result<()> {
    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&steps_value(steps, true, None))?
            );
        } else {
            for step in steps {
                println!("# {}", step.label);
                println!("{}", step.plan.shell_line());
            }
        }
        return Ok(());
    }
    let mut results: Vec<(String, crate::backend::CommandOutput)> = Vec::new();
    for step in steps {
        if !json {
            println!("{}", step.plan.shell_line());
        }
        let output = step.plan.run(runner);
        let ok = output.success;
        if !json {
            if !output.stdout.trim().is_empty() {
                print!("{}", output.stdout);
            }
            if !output.stderr.trim().is_empty() {
                eprint!("{}", output.stderr);
            }
        }
        let stderr = output.stderr.trim().to_string();
        let code = output.code;
        let failed_label = step.label.clone();
        results.push((step.label.clone(), output));
        if !ok {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&steps_value(steps, false, Some(&results)))?
                );
            }
            let completed: Vec<String> = results
                .iter()
                .filter(|(label, output)| output.success && label != &failed_label)
                .map(|(label, _)| label.clone())
                .collect();
            let mut msg = if stderr.is_empty() {
                format!("step '{failed_label}' failed (status {code:?})")
            } else {
                format!("step '{failed_label}' failed (status {code:?}): {stderr}")
            };
            if !completed.is_empty() {
                msg.push_str(&format!(
                    "\ncompleted steps before failure: {}",
                    completed.join(", ")
                ));
                msg.push_str(
                    "\nwarning: earlier steps may have changed the device; inspect before retrying",
                );
            }
            bail!("{msg}");
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&steps_value(steps, false, Some(&results)))?
        );
    }
    Ok(())
}

fn print_output(output: &crate::backend::CommandOutput) -> Result<()> {
    if !output.stdout.trim().is_empty() {
        print!("{}", output.stdout);
    }
    if !output.stderr.trim().is_empty() {
        eprint!("{}", output.stderr);
    }
    if !output.success {
        bail!("command failed with status {:?}", output.code);
    }
    Ok(())
}

fn print_device_table(devices: &[Device], crypttab: &Path, color: bool) {
    println!(
        "=== All Encrypted Volumes (merged from disks and {}) ===",
        crypttab.display()
    );
    println!();
    print!("{}", render_device_table(devices, color, terminal_width()));
    println!();
    println!("Legend:");
    println!("  State: OPENED / CLOSED / OFFLINE");
    println!("  Ctab:  YES (green) / NO (grey); filter `/yes` matches in-crypttab rows");
    println!("  Warn:  OK / WARN / ERROR; findings are listed in Inspect");
    println!("  Size:  container size; `-` when the backing device is absent");
    println!("  UUID:  expands with width, shortened with `…` when tight; full value in inspect / --json");
    println!("  Format: LUKS1/LUKS2/BITLK/TCRYPT/PLAIN; shown in Inspect and --json");
}

/// Render the shared main table. Width is in terminal cells; output has no ANSI
/// when `color` is false. `COLUMNS` or terminal width controls UUID shrinking.
pub fn render_device_table(devices: &[Device], color: bool, total_width: usize) -> String {
    use crate::render::table::{
        format_size, pad_left, pad_right, responsive_layout, truncate_end, truncate_middle,
        uuid_display_with_peers, MAIN_COLUMNS,
    };

    let layout = responsive_layout(total_width);
    let widths = layout.all_widths();
    let name_width = widths[0];
    let ctab_width = widths[1];
    let state_width = widths[2];
    let warn_width = widths[3];
    let size_width = widths[4];
    let device_width = widths[5];
    let uuid_width = layout.uuid_width;

    let mut visible_columns: Vec<&str> = MAIN_COLUMNS.to_vec();
    if uuid_width.is_none() {
        visible_columns.pop();
    }
    let header_cells: Vec<String> = visible_columns
        .iter()
        .zip(widths.iter())
        .map(|(label, width)| pad_right(&truncate_end(label, *width), *width))
        .collect();
    let header = header_cells.join(" ");
    let rule = "=".repeat(header.chars().count());
    let mut lines = vec![header, rule];

    let mut sorted = devices.to_vec();
    sorted.sort_by(|left, right| {
        left.display_name()
            .cmp(right.display_name())
            .then_with(|| left.key.cmp(&right.key))
    });
    let uuid_peers: Vec<&str> = sorted
        .iter()
        .filter_map(|device| device.uid.as_deref())
        .filter(|uuid| !uuid.is_empty())
        .collect();

    for device in &sorted {
        let display_name = device.display_name();
        let name_raw = truncate_end(display_name, name_width);
        let name_cell = pad_right(&name_raw, name_width);
        let name_cell = if display_name == "-" {
            paint(color, GREY, &name_cell)
        } else {
            name_cell
        };

        let in_crypttab = if device.in_crypttab() { "YES" } else { "NO" };
        let ctab_raw = pad_right(in_crypttab, ctab_width);
        let ctab_cell = if device.in_crypttab() {
            paint(color, GREEN, &ctab_raw)
        } else {
            paint(color, GREY, &ctab_raw)
        };

        let state = device.open.label();
        let state_raw = pad_right(state, state_width);
        let state_cell = match device.open {
            OpenState::Opened => paint(color, GREEN, &state_raw),
            OpenState::Offline => paint(color, RED, &state_raw),
            OpenState::Closed => state_raw,
        };

        let warning = device.warning_indicator();
        let warn_raw = pad_right(warning.label(), warn_width);
        let warn_cell = match warning {
            WarningIndicator::NotAssessed => warn_raw,
            WarningIndicator::Assessed(Severity::Ok) => paint(color, GREEN, &warn_raw),
            WarningIndicator::Assessed(Severity::Warn) => paint(color, YELLOW, &warn_raw),
            WarningIndicator::Assessed(Severity::Error) => paint(color, RED, &warn_raw),
        };

        let size = device
            .backing
            .as_ref()
            .and_then(|backing| backing.size.as_deref())
            .filter(|size| !size.is_empty())
            .unwrap_or("-");
        let size_cell = pad_left(&truncate_end(&format_size(size), size_width), size_width);

        let device_raw =
            truncate_middle(device.device_path.as_deref().unwrap_or("-"), device_width);
        let device_cell = pad_right(&device_raw, device_width);
        let device_cell = if device.device_path.is_none() {
            paint(color, GREY, &device_cell)
        } else {
            device_cell
        };

        let mut cells = vec![
            name_cell,
            ctab_cell,
            state_cell,
            warn_cell,
            size_cell,
            device_cell,
        ];
        if let Some(uuid_width) = uuid_width {
            cells.push(pad_right(
                &uuid_display_with_peers(device.uid.as_deref(), uuid_width, &uuid_peers),
                uuid_width,
            ));
        }
        lines.push(cells.join(" "));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn terminal_width() -> usize {
    if let Some(columns) = std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|columns| *columns > 0)
    {
        return columns;
    }
    crossterm::terminal::size()
        .map(|(width, _)| width as usize)
        .ok()
        .filter(|width| *width > 0)
        .unwrap_or(100)
}

fn metadata_text(value: Option<&str>) -> &str {
    match value {
        Some(value) if !value.is_empty() => value,
        _ => "(none)",
    }
}

fn field(color: bool, label: &str, value: &str) -> String {
    format!(
        "    {}{:<20}{} : {}",
        if color { GREY } else { "" },
        label,
        if color { RESET } else { "" },
        value
    )
}

fn section(color: bool, title: &str) -> String {
    format!(
        "\n  {}{}{}",
        if color { BOLD } else { "" },
        title,
        if color { RESET } else { "" }
    )
}

// NOTE: Inspect rendering is intentionally duplicated between the CLI text
// output and the TUI renderer. Both consume InspectReport but target different
// output media (plain/ANSI lines vs ratatui widgets). Keep fields in sync.
fn print_inspect(report: &InspectReport, color: bool) {
    let device = &report.device;
    println!();
    println!(
        "{}{} {}: {}{}",
        if color { BOLD } else { "" },
        if color { "\x1b[0;36m" } else { "" },
        if device.mapper.is_some() {
            "Mapping"
        } else {
            "Device"
        },
        device.name,
        if color { RESET } else { "" }
    );
    println!("{}", "-".repeat(60));
    println!(
        "{}",
        field(
            color,
            "Device",
            device.device_path.as_deref().unwrap_or("(none)")
        )
    );
    let state = match device.open {
        OpenState::Opened => paint(color, GREEN, "OPENED"),
        OpenState::Closed => paint(color, GREY, "CLOSED"),
        OpenState::Offline => paint(color, RED, "OFFLINE"),
    };
    println!("{}", field(color, "State", &state));
    if let Some(mapper) = &device.mapper {
        println!(
            "{}",
            field(
                color,
                "Mapper",
                &paint(color, GREEN, &format!("/dev/mapper/{mapper}"))
            )
        );
    }
    let in_crypttab = if device.in_crypttab() {
        paint(color, GREEN, "YES")
    } else {
        paint(color, GREY, "NO")
    };
    println!("{}", field(color, "In crypttab", &in_crypttab));
    if let Some(entry) = &device.crypttab {
        println!("{}", field(color, "Options", &entry.options.join(",")));
    }
    if let Some(keyfile) = &report.keyfile {
        let text = if keyfile.exists {
            if keyfile.insecure {
                paint(
                    color,
                    YELLOW,
                    &format!(
                        "{} - group/other bits set; should be 0600 or 0400",
                        keyfile.perms.as_deref().unwrap_or("?")
                    ),
                )
            } else {
                paint(color, GREEN, &keyfile.path)
            }
        } else {
            paint(color, RED, &format!("{} (missing)", keyfile.path))
        };
        println!("{}", field(color, "Keyfile", &text));
    }

    if let Some(backing) = &device.backing {
        println!("{}", section(color, "Backing device"));
        if let Some(model) = &backing.model {
            println!("{}", field(color, "Model", model));
        }
        if let Some(size) = &backing.size {
            println!("{}", field(color, "Size", size));
        }
        if let Some(sec) = backing.logical_sector {
            println!("{}", field(color, "Logical sector", &format!("{sec} B")));
        }
        if let Some(sec) = backing.physical_sector {
            println!("{}", field(color, "Physical sector", &format!("{sec} B")));
        }
        if backing.read_only {
            println!(
                "{}",
                field(color, "Read-only", &paint(color, YELLOW, "yes"))
            );
        }
        if let Some(partname) = &backing.partname {
            println!("{}", field(color, "Partition name", partname));
        }
        if let Some(parent) = &backing.pkname {
            println!("{}", field(color, "Parent device", parent));
        }
        if let Some(serial) = &backing.serial {
            println!("{}", field(color, "Serial", serial));
        }
        if let Some(wwn) = &backing.wwn {
            println!("{}", field(color, "WWN", wwn));
        }
    }

    println!("{}", section(color, "Volume header"));
    match &device.header {
        crate::model::HeaderProbe::Valid(header) => {
            println!("{}", field(color, "Header", &paint(color, GREEN, "VALID")));
            println!("{}", field(color, "Version", &header.version.to_string()));
            if let Some(cipher) = &header.cipher {
                println!("{}", field(color, "Cipher", cipher));
            }
            if let Some(key_size) = &header.key_size {
                println!("{}", field(color, "Key size", key_size));
            }
            if !header.uuid.is_empty() {
                println!("{}", field(color, "Volume UUID", &header.uuid));
            }
            if let Some(pbkdf) = &header.pbkdf {
                println!("{}", field(color, "PBKDF", pbkdf));
            }
            let slots = header.enabled_slots();
            let ids: Vec<String> = slots.iter().map(|slot| slot.id.to_string()).collect();
            println!(
                "{}",
                field(
                    color,
                    "Key slots in use",
                    &format!(
                        "{}{}",
                        slots.len(),
                        if ids.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", ids.join(","))
                        }
                    )
                )
            );
            if header.version == 2 {
                println!(
                    "{}",
                    field(color, "Label", header.label.as_deref().unwrap_or("(none)"))
                );
                println!(
                    "{}",
                    field(
                        color,
                        "Subsystem",
                        header.subsystem.as_deref().unwrap_or("(none)")
                    )
                );
            }
        }
        crate::model::HeaderProbe::Bitlk(header) => {
            println!("{}", field(color, "Header", &paint(color, GREEN, "BITLK")));
            if let Some(version) = &header.version {
                println!("{}", field(color, "Version", version));
            }
            if let Some(guid) = &header.guid {
                println!("{}", field(color, "GUID", guid));
            }
            if let Some(description) = &header.description {
                println!("{}", field(color, "Description", description));
            }
            if let Some(cipher) = &header.cipher {
                println!("{}", field(color, "Cipher", cipher));
            }
            if let Some(key_size) = &header.key_size {
                println!("{}", field(color, "Key size", key_size));
            }
            if let Some(created) = &header.created {
                println!("{}", field(color, "Created", created));
            }
            for slot in &header.keyslots {
                println!(
                    "{}",
                    field(
                        color,
                        &format!("Key slot {}", slot.id),
                        slot.protection.as_deref().unwrap_or("(unknown protection)")
                    )
                );
            }
        }
        crate::model::HeaderProbe::Tcrypt(header) => {
            let declared = header.cipher.is_none()
                && header.key_size.is_none()
                && !header.veracrypt
                && !header.hidden
                && !header.system;
            if declared {
                println!(
                    "{}",
                    field(
                        color,
                        "Header",
                        &paint(
                            color,
                            YELLOW,
                            "TCRYPT (declared; passphrase required to dump)"
                        )
                    )
                );
            } else {
                println!("{}", field(color, "Header", &paint(color, GREEN, "TCRYPT")));
                if let Some(cipher) = &header.cipher {
                    println!("{}", field(color, "Cipher", cipher));
                }
                if let Some(key_size) = &header.key_size {
                    println!("{}", field(color, "Key size", key_size));
                }
            }
            if header.veracrypt {
                println!("{}", field(color, "VeraCrypt", "yes"));
            }
            if header.hidden {
                println!("{}", field(color, "Hidden header", "yes"));
            }
            if header.system {
                println!("{}", field(color, "System volume", "yes"));
            }
        }
        crate::model::HeaderProbe::Plain => {
            println!(
                "{}",
                field(
                    color,
                    "Header",
                    &paint(color, GREEN, "PLAIN (no on-disk header)")
                )
            );
            if let Some(entry) = &device.crypttab {
                for option in &entry.options {
                    if let Some(cipher) = option.strip_prefix("cipher=") {
                        println!("{}", field(color, "Cipher", cipher));
                    }
                    if let Some(size) = option.strip_prefix("size=") {
                        println!("{}", field(color, "Key size", size));
                    }
                }
            }
        }
        crate::model::HeaderProbe::Invalid => {
            println!("{}", field(color, "Header", &paint(color, RED, "INVALID")));
        }
        crate::model::HeaderProbe::Na => {
            println!("{}", field(color, "Header", &paint(color, YELLOW, "N/A")));
        }
    }

    println!("{}", section(color, "Findings"));
    if device.warnings.is_empty() {
        match device.warning_indicator() {
            WarningIndicator::NotAssessed => {
                println!("{}", field(color, "N/A", "not assessed"));
            }
            WarningIndicator::Assessed(_) => {
                println!(
                    "{}",
                    field(color, "OK", &paint(color, GREEN, "no findings"))
                );
            }
        }
    } else {
        for warning in &device.warnings {
            let severity_color = match warning.severity {
                Severity::Ok => GREEN,
                Severity::Warn => YELLOW,
                Severity::Error => RED,
            };
            let message = format!("[{}] {}", warning.code, warning.message);
            println!(
                "{}",
                field(
                    color,
                    warning.severity.label(),
                    &paint(color, severity_color, &message),
                )
            );
        }
    }

    if let Some(open_mode) = &report.open_mode {
        println!("{}", section(color, "Open mode"));
        if let Some(cipher) = &open_mode.cipher {
            println!("{}", field(color, "Cipher", cipher));
        }
        if let Some(key_size) = &open_mode.key_size {
            println!("{}", field(color, "Key size", key_size));
        }
        if let Some(type_) = &open_mode.r#type {
            println!("{}", field(color, "Type", type_));
        }
        println!(
            "{}",
            field(
                color,
                "Mode",
                if open_mode.read_only {
                    "read-only"
                } else {
                    "read/write"
                }
            )
        );
    }

    println!("{}", section(color, "Filesystem"));
    match &device.fs {
        Some(fs) => {
            println!("{}", field(color, "Type", &fs.fstype));
            if let Some(uuid) = &fs.uuid {
                println!("{}", field(color, "FS UUID", uuid));
            }
            if let Some(label) = &fs.label {
                println!("{}", field(color, "FS Label", label));
            }
        }
        None => println!("{}", field(color, "Type", "N/A")),
    }

    if !device.mounts.is_empty() {
        println!("{}", section(color, "Mounts"));
        for mount in &device.mounts {
            let df = mount
                .df
                .as_ref()
                .map(|df| {
                    format!(
                        " - {} used ({}) of {}, {} free",
                        df.used, df.percent, df.size, df.avail
                    )
                })
                .unwrap_or_default();
            println!(
                "{}",
                field(
                    color,
                    &mount.target,
                    &format!(
                        "({}) {}{}",
                        mount.fstype.as_deref().unwrap_or("?"),
                        mount
                            .label
                            .as_deref()
                            .map(|l| format!(" [{l}]"))
                            .unwrap_or_default(),
                        df
                    )
                )
            );
        }
    }

    if !report.fstab.is_empty() {
        println!("{}", section(color, "fstab"));
        for entry in &report.fstab {
            println!(
                "{}",
                field(
                    color,
                    &entry.target,
                    &format!("{} {} {}", entry.spec, entry.fstype, entry.options)
                )
            );
        }
    }
}

fn run_crypttab(ctx: &Context<'_>, command: &CrypttabCommand, cli: &Cli) -> Result<()> {
    let mut doc = if ctx.crypttab_path.exists() {
        CrypttabDocument::read(&ctx.crypttab_path)?
    } else {
        CrypttabDocument::default()
    };
    match command {
        CrypttabCommand::List => {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&doc.entries())?);
            } else {
                for entry in doc.entries() {
                    let options = if entry.options.is_empty() {
                        String::new()
                    } else {
                        format!("\t{}", entry.options.join(","))
                    };
                    println!(
                        "{}\t{}\t{}{}",
                        entry.name, entry.device, entry.keyfile, options
                    );
                }
            }
        }
        CrypttabCommand::Add {
            name,
            device,
            keyfile,
            options,
        } => {
            doc.upsert(crate::model::CrypttabEntry {
                name: name.clone(),
                device: device.clone(),
                keyfile: keyfile.clone(),
                options: crypttab::parse_options(options),
            });
            save_crypttab(ctx, &doc, cli)?;
        }
        CrypttabCommand::Remove { name } => {
            if !doc.remove(name) {
                bail!("no entry named '{name}'");
            }
            save_crypttab(ctx, &doc, cli)?;
        }
    }
    Ok(())
}

fn write_format_crypttab(
    ctx: &Context<'_>,
    name: &str,
    options: &FormatOptions,
) -> Result<(Option<PathBuf>, serde_json::Value)> {
    let mut doc = if ctx.crypttab_path.exists() {
        CrypttabDocument::read(&ctx.crypttab_path)?
    } else {
        CrypttabDocument::default()
    };
    doc.upsert(crate::model::CrypttabEntry {
        name: name.to_string(),
        device: options.device.clone(),
        keyfile: options
            .key_file
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| "-".into()),
        options: vec!["luks".into()],
    });
    let backup = doc.save_with_backup(&ctx.crypttab_path)?;
    let value = serde_json::json!({
        "crypttab_entry": name,
        "crypttab_path": ctx.crypttab_path,
        "backup": backup,
    });
    Ok((backup, value))
}

fn save_crypttab(ctx: &Context<'_>, doc: &CrypttabDocument, cli: &Cli) -> Result<()> {
    if cli.dry_run {
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&doc.entries())?);
        } else {
            print!("{}", doc.serialize());
        }
        return Ok(());
    }
    let backup = doc.save_with_backup(&ctx.crypttab_path)?;
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "crypttab_path": ctx.crypttab_path,
                "backup": backup,
                "entries": doc.entries(),
            }))?
        );
    } else {
        if let Some(backup) = backup {
            eprintln!(
                "backed up {} -> {}",
                ctx.crypttab_path.display(),
                backup.display()
            );
        }
        println!("updated {}", ctx.crypttab_path.display());
    }
    Ok(())
}

/// Small helper shared with the TUI: open-state color name.
pub fn state_color(state: OpenState) -> &'static str {
    match state {
        OpenState::Opened => "green",
        OpenState::Closed => "grey",
        OpenState::Offline => "red",
    }
}

/// Partitions for the format wizard (exposed for the TUI).
pub fn format_partitions(runner: &dyn CommandRunner, fs: &dyn FsProbe) -> Vec<String> {
    lsblk::list_partitions(runner, fs)
}

/// Open mounts for a mapping (exposed for the TUI lock dialog).
pub fn mapping_mounts(runner: &dyn CommandRunner, mapping: &str) -> Vec<String> {
    findmnt_df::mount_targets(runner, &format!("/dev/mapper/{mapping}"))
}

/// Read the LUKS UUID of a device (exposed for the TUI).
pub fn device_uuid(runner: &dyn CommandRunner, device: &str) -> Option<String> {
    cryptsetup::luks_uuid(runner, device)
}

/// Create a temporary secret file (exposed for the TUI passphrase dialogs).
pub fn secret_file(secret: &[u8]) -> Result<SecretFile> {
    SecretFile::create(secret).context("materializing a passphrase for cryptsetup")
}
