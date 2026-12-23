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
sudo volcrypt convert-key /dev/sda1 --key-slot 0 --key-file old.key --benchmark --yes

# header backup (default <backup_dir>/headers/<name>.bak, root-only;
# backup_dir defaults to /var/backups/volcrypt)
sudo volcrypt backup-header cryptroot

# verify the backup against the live header (--strict fails on stale)
sudo volcrypt verify-header cryptroot
sudo volcrypt verify-header cryptroot --input /root/cryptroot.bak --json

# repair unreadable LUKS2 metadata (backs up and verifies first; needs --yes)
sudo volcrypt --dry-run repair-header /dev/sda2
sudo volcrypt repair-header /dev/sda2 --yes

# LUKS1 -> LUKS2 header upgrade (backup + convert + verify; needs --yes)
sudo volcrypt convert cryptroot --key-file /etc/volume-keys/cryptroot.key --yes
sudo volcrypt --dry-run convert cryptroot --no-verify

# crypttab editing (timestamped backup written under backup_dir)
# a non-root user with a custom crypttab should set backup_dir to a writable private directory
sudo volcrypt crypttab add data UUID=abcd none luks,discard
sudo volcrypt crypttab remove data

# resume an interrupted LUKS2 reencryption (requires read-back + RESUME token)
sudo volcrypt reencrypt --resume /dev/sda2 --dry-run
sudo volcrypt reencrypt --resume /dev/sda2 --yes

# plan a LUKS2 reencryption (LUKS2-only, closed volume; dry-run only for now)
sudo volcrypt reencrypt /dev/sda2 --cipher aes-xts-plain64 --key-size 512 --dry-run

# LUKS2 label/subsystem (label is shown in the Label column)
sudo volcrypt label /dev/sda1 backup --subsystem cryptsetup
sudo volcrypt --dry-run label backup --clear

# LUKS2 tokens: list (with linked keyslots), export/import JSON, remove
sudo volcrypt token list /dev/sda1
sudo volcrypt token export /dev/sda1 --token-id 0 --output /root/token-0.json
sudo volcrypt token import /dev/sda1 --json-file /root/token-0.json
sudo volcrypt token remove /dev/sda1 --token-id 0

# benchmark-driven format plan (does not run without --yes)
sudo volcrypt format /dev/sda1 --benchmark

# create a new file container (0600 sparse file, minimum 32MiB) and format it
sudo volcrypt format /srv/vault.img --size 1G --create-keyfile /etc/volume-keys/vault.key --yes

# format with a detached header (header file must not exist yet)
sudo volcrypt format /dev/sda2 --header /mnt/usb/vault.hdr --create-keyfile /etc/volume-keys/vault.key --yes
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

`format --header <file>` writes the LUKS header to a separate file instead of
the data device. The header file must not already exist (volCrypt refuses to
overwrite it); its parent directory must be private (or is created as `0700`),
and `cryptsetup` creates the header file with mode `0600`. The data device is
still the target that is formatted and guarded. When `--write-crypttab` is
used, the saved entry includes `header=<file>`.

`--crypttab <path>` (or `$CRYPTTAB`) points every command at an alternate file
for chroots and tests.

`verify-header <device>` compares the default (or `--input`) header backup
against the live header without writing anything, and reports `match`,
`stale`, `invalid`, `unreadable` or `missing`. `stale` exits 0 unless
`--strict` is passed; `--json` emits the stable check object.

`repair-header` handles unreadable LUKS2 metadata: it takes a fresh unique
header backup (never overwriting an existing file), verifies it, runs
`cryptsetup repair`, and re-reads the result. LUKS1 and in-use devices are
refused, `--yes` is required to execute, and `--dry-run`/`--json` print the
backup path and repair plan without writing.

`convert` upgrades a closed LUKS1 header to LUKS2 in place. It always takes a
fresh unique header backup, verifies it, converts, and then checks the UUID,
key slots and payload offset and tests the supplied key. `--yes` is required to
execute; `--dry-run` prints the backup, convert and verify commands. Update
initramfs and test boot before rebooting: boot loaders and initramfs images do
not all support LUKS2, and the backup is the only rollback (LUKS2 does not
downgrade cleanly).

If a LUKS2 reencryption was interrupted (`online-reencrypt` requirement),
volCrypt refuses header-mutating commands and tells you to resume instead of
restoring an old header. `reencrypt --resume` is the explicit resume path:
`--dry-run` prints the exact `cryptsetup reencrypt --resume-only` command, and
execution requires `--yes` plus the device path read-back and a `RESUME` token.
While it runs, cryptsetup's progress lines are streamed to stderr instead of
being buffered until exit. Do not restore an old header over an interrupted
reencryption.

Starting a reencryption is planned but not executed yet:
`reencrypt <device> --cipher C --key-size B --sector-size S --dry-run` validates
the target (LUKS2, closed, not already reencrypting, parameters actually
different), then prints the unique header-backup path, the backup command and
the exact `cryptsetup reencrypt` command. Execution stays disabled until the
argv and key handling are verified on a real host.

`token remove` takes a verified header backup and exports the token to a unique
`0600` JSON file before removing it, and asks for the typed confirmation
`REMOVE TOKEN <id>` (or `--yes`). It removes the token only, never its keyslot.
After a successful removal it warns when the token was linked to keyslots, so
you can remove a now-unusable keyslot with `volcrypt remove-key` (the TUI can
remove a token and its exclusive keyslot together). Without `--force` it refuses
only when the token is the only thing keeping every enabled slot unlockable; a
useless token with no enabled keyslot links can be removed.

## Targets and names

Most commands take a volume target. Identity forms - crypttab mapping name,
open mapper name, device or container path, `UUID=` / `LABEL=` / `PARTUUID=` /
`PARTLABEL=`, and a unique UUID prefix - are accepted wherever a target is
accepted.

A unique display name is a convenience alias only for commands that resolve
through the shared target resolver. `open` and the `crypttab` subcommands take
identity forms only: for a volume that is not in crypttab, pass its device path
or a specifier, not its display name. A hex-only display name is treated as a
UUID prefix (see [Volume naming](naming.md)).

[Volume naming](naming.md) is the source of truth for how names are derived,
which forms take precedence, and which names are safe in scripts.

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
- For `format --size`/`--create-keyfile` execution failures, the single JSON
  object still includes the plan and `create_file.created` / `create_keyfile.created`,
  plus an `error` field, so scripts can see what was created and left in place.
