# CLI

The CLI exposes the same action layer as the TUI, plus `--json` and
`--dry-run`. Run `volcrypt --help` or `man volcrypt` for the full command list.

## Examples

```console
# unlock by crypttab name (keyfile/options come from crypttab)
sudo volcrypt open cryptroot

# preview without running
sudo volcrypt --dry-run close cryptroot

# inspect a mapping, device path or UUID (unique UUID prefixes work too)
sudo volcrypt inspect UUID=1234-abcd
sudo volcrypt inspect 1234-abcd

# key maintenance
sudo volcrypt add-key /dev/sda1 --existing-key-file old.key --new-key-file new.key
sudo volcrypt remove-key /dev/sda1 --key-file old.key --key-slot 1 --yes

# header backup (default /var/backups/disk-headers/<name>.bak, root-only)
sudo volcrypt backup-header cryptroot

# crypttab editing (backup written next to the file)
sudo volcrypt crypttab add data UUID=abcd none luks,discard
sudo volcrypt crypttab remove data

# LUKS2 label/subsystem (label is shown in the Label column)
sudo volcrypt label /dev/sda1 backup --subsystem cryptsetup
sudo volcrypt --dry-run label backup --clear

# benchmark-driven format plan (does not run without --yes)
sudo volcrypt format /dev/sda1 --benchmark

# create a new file container (0600 sparse file, minimum 32MiB) and format it
sudo volcrypt format /srv/vault.img --size 1G --create-keyfile /etc/volume-keys/vault.key --yes
```

`format --size` only applies while creating a new file: an existing device
or file is refused rather than resized or truncated, and the file is
created (mode `0600`, sparse) only when the format actually runs, never on
`--dry-run`. Size units are binary: `K`/`M`/`G`/`T`/`P` and
`KiB`/`MiB`/`GiB`/`TiB`/`PiB` (so `1G` = 1 GiB); ambiguous decimal-style
`KB`/`MB`/`GB`/`TB`/`PB` are rejected. Without `--size`, an existing file is
formatted in place at its current size. Reformatting a file that already
contains a LUKS header or is attached to a loop device reports a guard reason
and needs `--force`.

`--crypttab <path>` (or `$CRYPTTAB`) points every command at an alternate file
for chroots and tests.

## Man page

`man/man1/volcrypt.1` covers the main command and `volcrypt-*(1)` pages cover
subcommands. Run `man volcrypt` when installed, or render the page from a
checkout. Regenerate with `cargo run --example gen-man`; the Nix package
installs all manual pages.

## JSON and exit codes

- `--json` prints machine-readable JSON to stdout for supported subcommands.
- The JSON shape is currently a project contract but is not versioned yet;
  treat breaking changes as release-note/CHANGELOG items. Errors with `--json`
  are emitted as a JSON object: `{"error":"..."}`.
- Exit code `0` means success; non-zero means the command failed (including
  confirmation/validation failures).
- For `format --size`/`--create-keyfile` execution failures, the plan JSON
  (including `create_file.created` / `create_keyfile.created`) is still
  printed to stdout before the error object, so scripts can see what was
  created and left in place.
