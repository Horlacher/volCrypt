//! Scriptable, non-interactive command surface.

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{bail, Context as _, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::actions::{self, SecretFile};
use crate::backend::{cryptsetup, findmnt_df, lsblk, CommandRunner, FsProbe};
use crate::gather::{self, default_crypttab_path, Context};
use crate::model::OpenState;
use crate::testkit::RealFs;

mod benchmark;
mod convert;
mod convert_key;
mod crypttab;
mod execute;
mod format;
mod label;
mod open;
mod render;
mod token;

pub use render::{print_inspect, render_device_table};

#[derive(Debug, Parser)]
#[command(
    name = "volcrypt",
    display_name = "volCrypt",
    version,
    about = "Manage crypttab volumes (TUI by default, scriptable subcommands)"
)]
pub struct Cli {
    /// Alternate crypttab file (also honors $CRYPTTAB when not running as root).
    #[arg(long, global = true, value_name = "PATH")]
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
    /// Verify a LUKS header backup against the live device.
    VerifyHeader {
        device: String,
        /// Backup file to verify (default: /var/backups/disk-headers/<name>.bak).
        #[arg(long)]
        input: Option<PathBuf>,
        /// Fail on stale as well as invalid/unreadable/missing.
        #[arg(long)]
        strict: bool,
    },
    /// Repair LUKS2 metadata (destructive; backs up header first).
    RepairHeader {
        device: String,
        /// Header backup path (default: /var/backups/disk-headers/<name>.pre-repair.bak, made unique).
        #[arg(long)]
        header_backup: Option<PathBuf>,
        /// Required to execute (destructive).
        #[arg(long)]
        yes: bool,
    },
    /// Convert a LUKS1 header to LUKS2 in place (destructive).
    Convert {
        device: String,
        /// Key file used to verify the volume still unlocks after conversion.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Read the verification passphrase from stdin.
        #[arg(long)]
        passphrase_stdin: bool,
        /// Header backup path (default: /var/backups/disk-headers/<name>.pre-convert.bak, made unique).
        #[arg(long)]
        header_backup: Option<PathBuf>,
        /// Skip the post-conversion key test.
        #[arg(long)]
        no_verify: bool,
        /// Required to execute (destructive).
        #[arg(long)]
        yes: bool,
    },
    /// Re-derive one keyslot's PBKDF parameters (destructive; backs up header first).
    ConvertKey {
        device: String,
        #[arg(long)]
        key_slot: u32,
        #[arg(long)]
        key_file: PathBuf,
        /// Run `cryptsetup benchmark` and recommend Argon2id parameters.
        #[arg(long)]
        benchmark: bool,
        /// Target key-derivation time in seconds for benchmark recommendations.
        #[arg(long)]
        target_seconds: Option<f64>,
        #[arg(long)]
        memory_kib: Option<u64>,
        /// Argon2 target derivation time in milliseconds.
        #[arg(long = "iter-time", value_name = "MS")]
        iter_time: Option<u64>,
        #[arg(long)]
        threads: Option<u32>,
        #[arg(long)]
        iterations: Option<u64>,
        /// Header backup path (default: /var/backups/disk-headers/<name>.pre-pbkdf.bak, made unique).
        #[arg(long)]
        header_backup: Option<PathBuf>,
        /// Allow re-tuning an already-modern slot and converting the last enabled slot.
        #[arg(long)]
        force: bool,
        /// Required to execute (destructive).
        #[arg(long)]
        yes: bool,
    },
    /// Resume an interrupted LUKS2 reencryption.
    Reencrypt {
        /// Device, mapping name, or UUID=/LABEL=.
        device: String,
        /// Resume an interrupted reencryption.
        #[arg(long)]
        resume: bool,
        /// Active mapping name for an online reencryption.
        #[arg(long)]
        active_name: Option<String>,
        /// Execute the resume (requires confirmation).
        #[arg(long)]
        yes: bool,
    },
    /// Inspect or edit crypttab entries.
    Crypttab {
        #[command(subcommand)]
        command: CrypttabCommand,
    },
    /// List, export, import or remove LUKS2 tokens.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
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
        /// Write the LUKS header to this file instead of the data device
        /// (detached header). The file must not exist yet.
        #[arg(long)]
        header: Option<PathBuf>,
        /// Run `cryptsetup benchmark` and recommend PBKDF parameters.
        #[arg(long)]
        benchmark: bool,
        /// Target key-derivation time in seconds for benchmark recommendations.
        #[arg(long)]
        target_seconds: Option<f64>,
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
        /// Create a new file container of this size (e.g. 1G, 512MiB). Binary
        /// units: K/M/G/T/P or KiB/MiB/GiB/TiB/PiB (KB/MB/GB are rejected as
        /// ambiguous). File must not exist yet (minimum 32MiB).
        #[arg(long)]
        size: Option<String>,
        /// Allow formatting a mounted/active/root device, including a mounted child partition of a disk target (dangerous).
        #[arg(long)]
        force: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Run `cryptsetup benchmark` and show the recommendation.
    Benchmark {
        /// Target key-derivation time in seconds for recommendations.
        #[arg(long)]
        target_seconds: Option<f64>,
    },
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

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// List tokens with their type and linked keyslots.
    List { device: String },
    /// Export a token's JSON payload.
    Export {
        device: String,
        #[arg(long)]
        token_id: u32,
        /// Write the payload to this file (0600, never overwritten).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Print the payload to the terminal instead of writing a file.
        #[arg(long)]
        stdout: bool,
    },
    /// Import a token JSON payload.
    Import {
        device: String,
        #[arg(long)]
        json_file: PathBuf,
    },
    /// Remove a token (destructive; backs up and exports first).
    Remove {
        device: String,
        #[arg(long)]
        token_id: u32,
        /// Header backup path (default: /var/backups/disk-headers/<name>.pre-token.bak, made unique).
        #[arg(long)]
        header_backup: Option<PathBuf>,
        /// Skip the typed confirmation.
        #[arg(long)]
        yes: bool,
        /// Allow removing the only token when it is also the only keyslot.
        #[arg(long)]
        force: bool,
    },
}

fn use_color(no_color: bool, json: bool) -> bool {
    !no_color && !json && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn current_user_is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() == 0 }
}

fn crypttab_env_is_used(cli_crypttab: bool, is_root: bool, env_crypttab: bool) -> bool {
    cli_crypttab || (!is_root && env_crypttab)
}

const DEFAULT_SECURE_PATH: &str = "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn trusted_root_path_entry(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let trusted_system_dirs = [
        std::path::Path::new("/run/current-system/sw/bin"),
        std::path::Path::new("/usr/sbin"),
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/sbin"),
        std::path::Path::new("/bin"),
        std::path::Path::new("/nix/var/nix/profiles/default/bin"),
    ];

    if !dir.is_absolute() {
        return false;
    }
    let Ok(symlink_meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    let is_symlink = symlink_meta.file_type().is_symlink();
    if is_symlink {
        // Allow only explicit system-profile symlinks that resolve to a
        // root-owned, non-group/world-writable directory (typically a Nix
        // store target). Do not trust arbitrary symlinks.
        if !trusted_system_dirs.contains(&dir) {
            return false;
        }
        // Symlink permissions are not meaningful on Linux; require root ownership.
        if symlink_meta.uid() != 0 {
            return false;
        }
    } else if !symlink_meta.is_dir()
        || symlink_meta.uid() != 0
        || symlink_meta.permissions().mode() & 0o022 != 0
    {
        return false;
    }

    if trusted_system_dirs.contains(&dir) {
        if is_symlink {
            let Ok(canonical) = std::fs::canonicalize(dir) else {
                return false;
            };
            let Ok(meta) = std::fs::metadata(&canonical) else {
                return false;
            };
            return meta.is_dir() && meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0;
        }
        return true;
    }

    // Allow root-owned system profile generations (not arbitrary /nix/store
    // entries and not per-user profiles owned by unprivileged users).
    let trusted_profile_prefix = std::path::Path::new("/nix/var/nix/profiles");
    if dir.starts_with(trusted_profile_prefix) {
        if is_symlink {
            return false;
        }
        if let Ok(canonical) = std::fs::canonicalize(dir) {
            let Ok(meta) = std::fs::metadata(&canonical) else {
                return false;
            };
            return canonical.starts_with("/nix/store")
                && meta.is_dir()
                && meta.uid() == 0
                && meta.permissions().mode() & 0o022 == 0;
        }
        return false;
    }

    false
}

/// When running as root, replace inherited PATH with verified trusted tool
/// directories. Reject empty/relative, user-writable, non-root-owned,
/// symlinked, and non-allowlisted absolute directories. Only explicit system
/// directories and root-owned Nix profile generations are accepted; arbitrary
/// `/nix/store` entries are not. The fallback path is filtered the same way.
pub fn sanitize_path_for_root() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(path) = std::env::var_os("PATH") else {
        set_filtered_default_path();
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
    set_filtered_default_path();
}

fn set_filtered_default_path() {
    let safe: Vec<_> = std::env::split_paths(std::ffi::OsStr::new(DEFAULT_SECURE_PATH))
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

pub fn run(cli: Cli) -> Result<()> {
    let explicit_crypttab = crypttab_env_is_used(
        cli.crypttab.is_some(),
        current_user_is_root(),
        std::env::var_os("CRYPTTAB").is_some(),
    );
    run_with_explicit_crypttab(cli, explicit_crypttab)
}

pub fn run_with_explicit_crypttab(cli: Cli, explicit_crypttab: bool) -> Result<()> {
    sanitize_path_for_root();
    let runner = crate::backend::SystemRunner;
    let fs = RealFs;
    let crypttab_path = cli.crypttab.clone().unwrap_or_else(default_crypttab_path);
    let workers = crate::app::shared_worker_count().unwrap_or(4);
    let ctx = Context::new(&runner, &fs)
        .with_crypttab(crypttab_path)
        .with_workers(workers);

    match &cli.command {
        None => {
            if !std::io::IsTerminal::is_terminal(&std::io::stdin())
                || !std::io::IsTerminal::is_terminal(&std::io::stdout())
            {
                anyhow::bail!(
                    "TUI requires a terminal; try a subcommand such as `volcrypt list` or `volcrypt inspect <name>`"
                );
            }
            require_root_for_mutation("TUI", false)?;
            crate::app::run(
                &ctx,
                crate::app::AppOptions {
                    no_color: cli.no_color,
                    explicit_crypttab,
                },
            )
        }
        Some(command) => run_command(&ctx, command, &cli),
    }
}

fn warn_duplicate_crypttab_names(ctx: &Context<'_>, json: bool) {
    if json {
        return;
    }
    if let Ok(entries) = ctx.entries() {
        let dupes = crate::crypttab::duplicate_names(&entries);
        if !dupes.is_empty() {
            eprintln!(
                "warning: duplicate crypttab names (first entry wins): {}",
                crate::render::table::sanitize_controls(&dupes.join(", "))
            );
        }
    }
}

fn require_root_for_mutation(name: &str, dry_run: bool) -> Result<()> {
    if dry_run {
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("{name} requires root privileges");
    }
    Ok(())
}

fn run_command(ctx: &Context<'_>, command: &Command, cli: &Cli) -> Result<()> {
    let color = use_color(cli.no_color, cli.json);
    match command {
        Command::List => {
            warn_duplicate_crypttab_names(ctx, cli.json);
            let devices = gather::gather_devices(ctx)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else {
                render::print_device_table(&devices, &ctx.crypttab_path, color);
            }
        }
        Command::Status { target: None } => {
            warn_duplicate_crypttab_names(ctx, cli.json);
            let devices = gather::gather_devices(ctx)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else {
                render::print_device_table(&devices, &ctx.crypttab_path, color);
            }
        }
        Command::Status {
            target: Some(target),
        }
        | Command::Inspect { target } => {
            warn_duplicate_crypttab_names(ctx, cli.json);
            let report = gather::inspect_target(ctx, target)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                render::print_inspect(&report, color);
            }
        }
        Command::Open {
            name,
            key_file,
            passphrase_stdin,
            type_,
        } => {
            require_root_for_mutation("open", cli.dry_run)?;
            let plan = open::plan_open_or_manual(
                ctx,
                name,
                key_file.as_deref(),
                *passphrase_stdin,
                cli.dry_run,
                type_.map(Into::into),
            )?;
            execute::execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::Close {
            name,
            force,
            lazy_unmount,
        } => {
            require_root_for_mutation("close", cli.dry_run)?;
            if let Ok((data, header)) = actions::resolve_header_target(ctx, name) {
                actions::ensure_no_reencryption(ctx, &header.probe_target(&data), name)?;
            }
            let (steps, _mounts) = actions::plan_close(ctx, name, *force, *lazy_unmount)?;
            execute::execute_steps_or_preview(ctx.runner, &steps, cli.dry_run, cli.json)?;
        }
        Command::AddKey {
            device,
            existing_key_file,
            new_key_file,
            key_slot,
        } => {
            require_root_for_mutation("add-key", cli.dry_run)?;
            if existing_key_file.as_os_str() == "-" || new_key_file.as_os_str() == "-" {
                bail!("'-' is not a supported key file path here; pass a real key file path");
            }
            let original = device.clone();
            let (device, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&device), &original)?;
            let options = actions::KeySlotOptions {
                slot: *key_slot,
                ..Default::default()
            };
            let mut steps =
                actions::add_key_steps(&device, existing_key_file, new_key_file, &options);
            for step in &mut steps {
                header.apply(&mut step.plan);
            }
            execute::execute_steps_or_preview(ctx.runner, &steps, cli.dry_run, cli.json)?;
            if !cli.dry_run && !cli.json {
                println!(
                    "key added to {}",
                    crate::render::table::sanitize_controls(&device)
                );
            }
        }
        Command::RemoveKey {
            device,
            key_file,
            key_slot,
            yes,
            force,
        } => {
            if key_file.as_os_str() == "-" {
                bail!("'-' is not a supported key file path here; pass a real key file path");
            }
            if !*yes && !cli.dry_run {
                bail!("refusing to remove a key without --yes");
            }
            require_root_for_mutation("remove-key", cli.dry_run)?;
            let original = device.clone();
            let (device, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&device), &original)?;
            if !force && !cli.dry_run {
                match actions::enabled_slot_count(ctx.runner, &device) {
                    Some(1) => bail!("refusing to remove the last usable key slot; use --force"),
                    None => bail!(
                        "cannot verify the remaining key slots (key-slot check failed); use --force"
                    ),
                    _ => {}
                }
            }
            let mut plan = actions::remove_key_plan(&device, key_file, *key_slot);
            header.apply(&mut plan);
            execute::execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::Wipe { device, confirm } => {
            require_root_for_mutation("wipe", cli.dry_run)?;
            let original = device.clone();
            let (resolved, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&resolved), &original)?;
            if !cli.dry_run {
                if original != resolved && confirm.trim() == original {
                    bail!(
                        "confirmation must match the resolved device path '{}', not the original spec '{}'",
                        crate::render::table::sanitize_controls(&resolved),
                        crate::render::table::sanitize_controls(&original)
                    );
                }
                if !actions::confirm_token_matches(confirm, &[&resolved]) {
                    bail!(
                        "confirmation '{}' does not match the resolved device path '{}'",
                        crate::render::table::sanitize_controls(confirm),
                        crate::render::table::sanitize_controls(&resolved)
                    );
                }
                if !cli.json {
                    eprintln!(
                        "resolved target: {} -> {}",
                        crate::render::table::sanitize_controls(&original),
                        crate::render::table::sanitize_controls(&resolved)
                    );
                }
            }
            let mut plan = actions::wipe_plan(&resolved);
            header.apply(&mut plan);
            execute::execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::ChangeKey {
            device,
            key_file,
            new_key_file,
            key_slot,
        } => {
            require_root_for_mutation("change-key", cli.dry_run)?;
            if key_file.as_os_str() == "-" || new_key_file.as_os_str() == "-" {
                bail!("'-' is not a supported key file path here; pass a real key file path");
            }
            let original = device.clone();
            let (device, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&device), &original)?;
            let mut plan = actions::change_key_plan(&device, key_file, new_key_file, *key_slot);
            header.apply(&mut plan);
            execute::execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::BackupHeader { device, output } => {
            require_root_for_mutation("backup-header", cli.dry_run)?;
            let original = device.clone();
            let (device, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&device), &original)?;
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
            let mut plan = actions::header_backup_plan(&device, &output);
            header.apply(&mut plan);
            if cli.dry_run {
                execute::execute_or_preview(ctx.runner, &plan, true, cli.json)?;
            } else {
                actions::prepare_header_dir(&output)?;
                let output_result =
                    actions::run_header_backup_with_header(ctx.runner, &device, &output, &header)?;
                if cli.json {
                    let value = execute::plan_value(&plan, false, Some(&output_result));
                    println!("{}", serde_json::to_string_pretty(&value)?);
                    if !output_result.success {
                        bail!("command failed with status {:?}", output_result.code);
                    }
                } else {
                    println!(
                        "{}",
                        crate::render::table::sanitize_controls(&plan.shell_line())
                    );
                    execute::print_output(&output_result)?;
                }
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
            require_root_for_mutation("restore-header", cli.dry_run)?;
            let original = device.clone();
            let (device, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&device), &original)?;
            let header_target = header
                .detached
                .as_deref()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|| device.clone());
            if !cli.dry_run {
                let preflight =
                    actions::preflight_header_restore(ctx.runner, &header_target, input)?;
                if let Some(warning) = &preflight.warning {
                    if !cli.json {
                        eprintln!(
                            "warning: {}",
                            crate::render::table::sanitize_controls(warning)
                        );
                    }
                }
                let typed = if std::io::stdin().is_terminal() {
                    rpassword::prompt_password(format!(
                        "Type the device path to confirm restore into {}{}: ",
                        crate::render::table::sanitize_controls(&device),
                        header
                            .detached
                            .as_deref()
                            .map(|path| format!(
                                " (header {})",
                                crate::render::table::sanitize_controls(
                                    &path.display().to_string()
                                )
                            ))
                            .unwrap_or_default()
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
            let mut plan = actions::header_restore_plan(&device, input);
            header.apply(&mut plan);
            execute::execute_or_preview(ctx.runner, &plan, cli.dry_run, cli.json)?;
        }
        Command::VerifyHeader {
            device,
            input,
            strict,
        } => {
            let original = device.clone();
            let (resolved, header) = actions::resolve_header_target(ctx, device)?;
            let name = if original.contains('/')
                || original.starts_with("UUID=")
                || original.starts_with("LABEL=")
            {
                resolved.rsplit('/').next().unwrap_or(&resolved).to_string()
            } else {
                original
            };
            let input_path = input
                .clone()
                .unwrap_or_else(|| actions::default_header_backup_path(&name));
            let header_target = header
                .detached
                .as_deref()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|| resolved.clone());
            let check = actions::verify_header_backup(ctx.runner, &header_target, &input_path);
            if let Some(warning) = &check.permission_warning {
                if !cli.json {
                    eprintln!(
                        "warning: {}",
                        crate::render::table::sanitize_controls(warning)
                    );
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&check)?);
            } else {
                render::print_header_backup_check(&check, &resolved);
            }
            let failed = match check.verdict {
                crate::model::HeaderBackupVerdict::Match => false,
                crate::model::HeaderBackupVerdict::Stale => *strict,
                crate::model::HeaderBackupVerdict::Invalid
                | crate::model::HeaderBackupVerdict::Unreadable
                | crate::model::HeaderBackupVerdict::Missing => true,
            };
            if failed {
                bail!("header backup verification failed ({:?})", check.verdict);
            }
        }
        Command::RepairHeader {
            device,
            header_backup,
            yes,
        } => {
            require_root_for_mutation("repair-header", cli.dry_run)?;
            let original = device.clone();
            let (resolved, header) = actions::resolve_header_target(ctx, device)?;
            actions::ensure_no_reencryption(ctx, &header.probe_target(&resolved), &original)?;
            let name = if original.contains('/')
                || original.starts_with("UUID=")
                || original.starts_with("LABEL=")
            {
                resolved.rsplit('/').next().unwrap_or(&resolved).to_string()
            } else {
                original
            };
            let backup_base =
                actions::default_header_backup_path(&name).with_extension("pre-repair.bak");
            let backup = header_backup
                .clone()
                .unwrap_or_else(|| actions::available_header_backup_path(&backup_base));
            let mut plan = actions::repair_plan(&resolved);
            header.apply(&mut plan);
            if cli.dry_run {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "device": resolved,
                            "header_backup": backup,
                            "repair": execute::plan_value(&plan, true, None),
                        }))?
                    );
                } else {
                    println!(
                        "backup : {}",
                        crate::render::table::sanitize_controls(&backup.display().to_string())
                    );
                    println!(
                        "{}",
                        crate::render::table::sanitize_controls(&plan.shell_line())
                    );
                }
                return Ok(());
            }
            if !*yes {
                bail!("repair-header is destructive; pass --yes to execute");
            }
            let outcome =
                actions::run_header_repair(ctx.runner, ctx.fs, &resolved, &header, &backup)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "device": resolved,
                        "header_backup": outcome.backup,
                        "before": outcome.before,
                        "after": outcome.after,
                        "problems": outcome.problems,
                    }))?
                );
            } else {
                println!(
                    "backup : {}",
                    crate::render::table::sanitize_controls(&outcome.backup.display().to_string())
                );
                println!("repair : ok");
                if let Some(after) = &outcome.after {
                    println!("after  : LUKS{}, UUID {}", after.version, after.uuid);
                }
            }
        }
        Command::Convert {
            device,
            key_file,
            passphrase_stdin,
            header_backup,
            no_verify,
            yes,
        } => {
            convert::run_convert(
                ctx,
                cli,
                device,
                key_file,
                *passphrase_stdin,
                header_backup,
                *no_verify,
                *yes,
            )?;
        }
        Command::ConvertKey {
            device,
            key_slot,
            key_file,
            benchmark: run_benchmark,
            target_seconds,
            memory_kib,
            iter_time,
            threads,
            iterations,
            header_backup,
            force,
            yes,
        } => {
            convert_key::run_convert_key(
                ctx,
                cli,
                device,
                *key_slot,
                key_file,
                *run_benchmark,
                *target_seconds,
                *memory_kib,
                *iter_time,
                *threads,
                *iterations,
                header_backup,
                *force,
                *yes,
            )?;
        }
        Command::Reencrypt {
            device,
            resume,
            active_name,
            yes,
        } => {
            if !*resume {
                bail!(
                    "only --resume is supported right now; full reencryption is not implemented yet"
                );
            }
            let original = device.clone();
            let (resolved, header) = actions::resolve_header_target(ctx, device)?;
            let plan = actions::resume_reencrypt_plan(&resolved, active_name.as_deref(), &header);
            if cli.dry_run {
                execute::execute_or_preview(ctx.runner, &plan, true, cli.json)?;
                return Ok(());
            }
            if !*yes {
                bail!("reencrypt --resume requires --yes after confirmation");
            }
            require_root_for_mutation("reencrypt --resume", cli.dry_run)?;
            if !cli.json {
                eprintln!(
                    "target : {}",
                    crate::render::table::sanitize_controls(&resolved)
                );
                if original != resolved {
                    eprintln!(
                        "source : {}",
                        crate::render::table::sanitize_controls(&original)
                    );
                }
                eprintln!(
                    "plan   : {}",
                    crate::render::table::sanitize_controls(&plan.shell_line())
                );
                eprintln!(
                    "warning: reencryption will continue on the volume; do not interrupt it and do not restore an old header over it"
                );
            }
            let device_typed = if std::io::stdin().is_terminal() {
                rpassword::prompt_password(format!(
                    "Type the device path to confirm resume on {}: ",
                    crate::render::table::sanitize_controls(&resolved)
                ))?
            } else {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line
            };
            if device_typed.trim() != resolved {
                bail!("device path read-back did not match");
            }
            let token_typed = if std::io::stdin().is_terminal() {
                rpassword::prompt_password("Type RESUME to continue: ")?
            } else {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line
            };
            if token_typed.trim() != "RESUME" {
                bail!("confirmation token did not match (expected RESUME)");
            }
            execute::execute_or_preview(ctx.runner, &plan, false, cli.json)?;
        }
        Command::Crypttab { command } => crypttab::run_crypttab(ctx, command, cli)?,
        Command::Token { command } => token::run_token(ctx, command, cli)?,
        Command::Label {
            target,
            label,
            subsystem,
            clear,
        } => {
            require_root_for_mutation("label", cli.dry_run)?;
            label::run_label(ctx, target, label, subsystem, clear, cli)?
        }
        Command::Format {
            device,
            luks1,
            cipher,
            key_size,
            label,
            subsystem,
            header,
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
            size,
            force,
            yes,
        } => {
            format::run_format(
                ctx,
                cli,
                device,
                luks1,
                cipher,
                key_size,
                label,
                subsystem,
                header,
                run_benchmark,
                target_seconds,
                memory_kib,
                iter_time,
                threads,
                iterations,
                key_file,
                passphrase_stdin,
                create_keyfile,
                write_crypttab,
                size,
                force,
                yes,
            )?;
        }
        Command::Benchmark { target_seconds } => {
            benchmark::run_benchmark(ctx.runner, cli.json, *target_seconds)?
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

/// Small helper shared with the TUI: open-state color name.
pub fn state_color(state: OpenState) -> &'static str {
    match state {
        OpenState::Opened => "green",
        OpenState::Closed => "grey",
        OpenState::Offline => "red",
    }
}

/// Block devices for the format wizard (disks + partitions, exposed for the TUI).
pub fn format_targets(
    runner: &dyn CommandRunner,
    fs: &dyn FsProbe,
) -> Vec<crate::backend::lsblk::BlockTarget> {
    lsblk::list_format_targets(runner, fs)
}

/// Open mounts for a mapping (exposed for the TUI lock dialog).
pub fn mapping_mounts(
    runner: &dyn CommandRunner,
    fs: &dyn crate::backend::FsProbe,
    mapping: &str,
) -> Vec<String> {
    let inv = findmnt_df::MountInventory::scan(runner, fs);
    let direct = || {
        let mut mounts =
            findmnt_df::mount_targets_for_source(runner, &format!("/dev/mapper/{mapping}"));
        mounts.sort();
        mounts.dedup();
        mounts
    };
    if let Some(devno) = findmnt_df::mapper_devno(&inv.graph, fs, mapping) {
        if inv.mount_scan_ok {
            inv.under(runner, &[devno], findmnt_df::DfRequest::None)
                .into_iter()
                .map(|m| m.target)
                .collect()
        } else {
            let mounts = direct();
            if mounts.is_empty() {
                return vec!["<mount state unknown: findmnt failed>".to_string()];
            }
            mounts
        }
    } else {
        // Graph could not resolve the mapper (lsblk unavailable/missing node).
        // Fall back to a direct source lookup so mounts still block lock/close.
        let mounts = direct();
        if !inv.mount_scan_ok && mounts.is_empty() {
            return vec!["<mount state unknown: findmnt unavailable>".to_string()];
        }
        mounts
    }
}

/// Read the LUKS UUID of a device (exposed for the TUI).
pub fn device_uuid(runner: &dyn CommandRunner, device: &str) -> Option<String> {
    cryptsetup::luks_uuid(runner, device)
}

/// Create a temporary secret file (exposed for the TUI passphrase dialogs).
pub fn secret_file(secret: &[u8]) -> Result<SecretFile> {
    SecretFile::create(secret).context("materializing a passphrase for cryptsetup")
}

#[cfg(test)]
mod path_sanitization_tests {
    use super::*;

    #[test]
    fn rejects_arbitrary_nix_store_path() {
        // Even a plausible-looking store path is not trusted unless it is a
        // root-owned system profile generation.
        assert!(!trusted_root_path_entry(std::path::Path::new(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash/bin"
        )));
    }

    #[test]
    fn rejects_non_allowlisted_absolute_dir() {
        assert!(!trusted_root_path_entry(std::path::Path::new("/tmp")));
    }

    #[test]
    fn accepts_existing_system_bin_if_trusted() {
        // /usr/bin is in the allowlist; accept it when it exists with
        // root-owned, non-group/world-writable permissions on this host.
        let path = std::path::Path::new("/usr/bin");
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.is_dir()
                && !meta.file_type().is_symlink()
                && meta.uid() == 0
                && meta.permissions().mode() & 0o022 == 0
            {
                assert!(trusted_root_path_entry(path));
            }
        }
        // Host does not meet the expected shape; skip assertion.
    }

    #[test]
    fn default_secure_path_entries_are_filterable() {
        // The fallback must be passed through the same trust filter.
        let filtered: Vec<_> = std::env::split_paths(std::ffi::OsStr::new(DEFAULT_SECURE_PATH))
            .filter(|p| trusted_root_path_entry(p))
            .collect();
        // We don't assert it's non-empty (depends on host), but we assert the
        // filter runs and only returns absolute dirs.
        assert!(filtered.iter().all(|p| p.is_absolute()));
    }
}
