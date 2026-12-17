//! Open planning helpers.

use std::io::{IsTerminal, Read};
use std::path::Path;

use anyhow::{bail, Result};

use crate::actions::{self, CommandPlan};
use crate::crypttab;
use crate::gather::Context;

pub(super) fn plan_open_or_manual(
    ctx: &Context<'_>,
    name: &str,
    key_file: Option<&Path>,
    passphrase_stdin: bool,
    dry_run: bool,
    kind_override: Option<crate::crypttab::OpenKind>,
) -> Result<CommandPlan> {
    if key_file.is_some_and(|path| path.as_os_str() == "-") {
        bail!("--key-file - is not supported; use --passphrase-stdin");
    }
    let entries = ctx.entries()?;
    if let Some(entry) = crypttab::find_by_name(&entries, name) {
        // Validate before prompting: already-open mappings and missing
        // devices should not ask for a passphrase.
        actions::ensure_open_target(ctx, &entry.name, &entry.device)?;
        if let Ok((data, header)) = actions::resolve_header_target(ctx, name) {
            actions::ensure_no_reencryption(ctx, &header.probe_target(&data), name)?;
        }
        let token_opts = crate::crypttab::parse_token_options(&entry.options);
        let may_token_unlock = token_opts.has_any()
            && key_file.is_none()
            && !passphrase_stdin
            && kind_override.is_none();
        if key_file.is_none() && (!entry.has_keyfile() || passphrase_stdin) && !may_token_unlock {
            let mut passphrase = if dry_run {
                Vec::new()
            } else {
                read_passphrase(passphrase_stdin, &format!("Passphrase for {name}: "))?
            };
            let plan = actions::plan_open_with_secret_typed(
                ctx,
                name,
                None,
                Some(&passphrase),
                kind_override,
            );
            use zeroize::Zeroize;
            passphrase.zeroize();
            return plan;
        }
        return actions::plan_open_typed(ctx, name, key_file, kind_override);
    }
    actions::ensure_manual_open_target(ctx, name)?;
    if let Ok((data, header)) = actions::resolve_header_target(ctx, name) {
        actions::ensure_no_reencryption(ctx, &header.probe_target(&data), name)?;
    }
    let passphrase = if key_file.is_none() {
        Some(if dry_run {
            Vec::new()
        } else {
            read_passphrase(passphrase_stdin, &format!("Passphrase for {name}: "))?
        })
    } else {
        None
    };
    let plan =
        actions::plan_manual_open_typed(ctx, name, key_file, passphrase.as_deref(), kind_override);
    if let Some(mut secret) = passphrase {
        use zeroize::Zeroize;
        secret.zeroize();
    }
    plan
}

pub(super) fn read_passphrase(stdin_only: bool, prompt: &str) -> Result<Vec<u8>> {
    if !stdin_only && std::io::stdin().is_terminal() {
        let pass = rpassword::prompt_password(prompt)?.into_bytes();
        if pass.is_empty() {
            bail!("no passphrase provided");
        }
        return Ok(pass);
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
