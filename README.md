<a href="https://codeberg.org/horlacher/volCrypt/"><img alt="Get it on Codeberg" src="https://get-it-on.codeberg.org/get-it-on-white-on-black.png" height="60"></a>

# volCrypt

> [!WARNING]
> **Beta software.** volCrypt is still under active development: CLI flags,
> JSON output and behavior may change between releases (see
> [CHANGELOG.md](CHANGELOG.md)). It performs
> destructive disk operations (format, wipe, key removal, header restore), so
> keep verified header/data backups and try it on non-critical volumes first.

volCrypt is a keyboard-driven TUI and a scriptable CLI for managing encrypted
Linux volumes, built on the same `cryptsetup`/`dmsetup`/`lsblk` tools your
system already uses.

It's built around `/etc/crypttab`: give a volume a name, and `volcrypt open
cryptroot` picks up its device, keyfile and options the way `mount /data` reads
`/etc/fstab`. Volumes without an entry work too, by path, `UUID=`, `LABEL=` or
mapper name.

![volCrypt TUI](docs/media/preview.webp)

## Features

- **TUI** (no arguments): merged crypttab + disk-scan table with filter/sort,
  inspect panel, unlock/lock, mount/unmount, key-slot management, passphrase
  change, header backup/restore/verify/repair, LUKS1→LUKS2 convert, PBKDF
  re-derive, token import/export/remove, LUKS2 label/subsystem editing,
  crypttab editor, format wizard, add file containers (`a`, session-only
  `TMP` or into crypttab), built-in file browser, settings.
- **Scriptable CLI**: `list`, `status`, `inspect`, `open`, `close`, `add-key`,
  `remove-key`, `change-key`, `backup-header`, `restore-header`,
  `verify-header`, `repair-header`, `convert`, `convert-key`, `token`,
  `reencrypt`, `crypttab`, `label`, `format`, `benchmark`, `wipe`,
  `completions`; `--json`, `--dry-run`, `--crypttab`.
- **Multiple cryptsetup formats**: LUKS1/LUKS2 are fully supported, and
  BitLocker (`bitlk`), TrueCrypt/VeraCrypt (`tcrypt`) and plain volumes can be
  detected and opened when crypttab (or `--type`) says what they are. Header
  details are readable for BitLocker; TrueCrypt/VeraCrypt header details
  require a passphrase.
- **Find volumes any way**: name, path, `UUID=`, `LABEL=`, UUID prefix,
  `/dev/disk/by-*`, custom mappers; crypttab, standalone or offline.
- **Inspect in depth**: device stack from physical disk to filesystem,
  filesystem usage (Btrfs chunk accounting with `btrfs-progs`, `df` estimate
  fallback), LUKS2 tokens, hardware key sources (FIDO2/TPM2/PKCS#11/keyscript),
  crypttab keyfile kinds (SOPS/agenix/systemd credential/random/block
  device/keyscript/initrd), available fstab mounts, and findings with
  info/warn/error severities.
- **File containers**: regular files work like block devices (list, inspect,
  open, keys, format). Create new ones with `format --size` or in the wizard;
  existing ones can be used directly by path.
- **Detached headers**: crypttab `header=` is honored: inspect probes and shows
  the header file separately, header actions (keys, label, backup, restore,
  repair, convert, PBKDF, tokens) target it with `--header` while open/close
  stay on the data device, and `format --header` can create one.
- **Crypttab keyfile generation (TUI)**: `create keyfile = yes` generates a
  random `0600` keyfile in the configured key directory (default
  `/etc/volume-keys`), authorizes a verified LUKS key slot with an existing key,
  and links the keyfile in the crypttab entry when saved. `-` / `none` / omitted
  means no keyfile; existing keyfiles can also be linked.
- **Hardware-backed unlock and enrollment**: CLI `open` attaches
  token-configured crypttab entries (`tpm2-*`, `fido2-*`, `pkcs11-*`,
  `token-timeout=`) through `systemd-cryptsetup` when no explicit key source is
  given; the TUI's Create key enrolls FIDO2 or TPM2 tokens with
  `systemd-cryptenroll` (LUKS2, non-detached header), verifying the existing key
  first, keeping PINs out of argv/logs/JSON, confirming the new token, and
  optionally adding the matching crypttab options. Token unlock stays CLI-only;
  the TUI still unlocks with a passphrase or keyfile.
- **Guarded actions**: `--dry-run`; key changes verify before and after; typed
  confirmation (or `--yes`) for destructive actions; `--force` for the last key
  slot; keyfile permission checks; atomic, backed-up crypttab edits.
- **LUKS2 header, key and token management**: verify a backup against the
  live header (`match`/`stale`/`invalid`/`unreadable`/`missing`, `--strict`,
  `--json`), repair unreadable metadata from a verified unique backup, convert
  LUKS1 → LUKS2, re-derive a keyslot's PBKDF, and list/export/import/remove
  tokens (also shown in inspect, with crypttab/header mismatches warned); each
  mutation takes a verified header backup first and proves the result
  afterwards, and token removal never touches the token's keyslot.
- **Benchmark-driven PBKDF**: `cryptsetup benchmark` recommends Argon2id /
  PBKDF2 parameters for a target key-derivation time (CLI `benchmark`,
  `format --benchmark`, TUI format wizard); shared `target_unlock_secs`;
  per-command `--target-seconds`; Argon2id memory/time/parallel or PBKDF2
  iteration overrides. `convert-key` re-derives an existing LUKS2 keyslot with
  the same options, after a verified header backup and with key verification
  before and after.

## Design

- **Names instead of paths.** A crypttab entry gives a volume its name, device,
  keyfile and options, so scripts stop repeating paths. See
  [Volume naming](docs/naming.md) for how names are derived and disambiguated.
- **Crypttab is an entry point, not a requirement.** A volume doesn't need an
  entry to be managed, and crypttab is a convention, not a standard; see
  [crypttab compatibility](docs/crypttab.md).
- **One action layer, two frontends.** The TUI and CLI share the same
  operations; the CLI adds `--json` and `--dry-run` on top.
- **Lifecycle in one place.** Unlock/lock, mounts, key slots, header and token
  management, LUKS2 labels, crypttab editing and formatting live in the same
  tool instead of separate scripts.

## Quick start

Install a release package for your system (see
[Installation](docs/installation.md) for packages, NixOS, shell completions and
package-level settings), then:

```console
$ sudo volcrypt                            # TUI
$ sudo volcrypt list                       # table (add --json for scripts)
$ sudo volcrypt open cryptroot             # unlock by name
$ sudo volcrypt inspect UUID=1234-abcd     # device, header, key slots
$ sudo volcrypt --dry-run close cryptroot  # preview without running
$ sudo volcrypt crypttab add data UUID=abcd none luks,discard
```

More commands, JSON output and exit codes: [CLI](docs/cli.md).

## TUI

Volumes and Crypttab are peer tabs; Volumes shows the merged crypttab +
disk-scan list, with inspect, keys, dialogs and the format wizard on top. See
[TUI keys](docs/tui.md) for the main screen, keys screen and dialog shortcuts,
and [Screenshots](docs/screenshots.md) for what each screen looks like.

## Supported formats

LUKS1/LUKS2, BitLocker, TrueCrypt/VeraCrypt and plain volumes are supported.
See [Supported formats](docs/formats.md) for detection, unlock and which
actions are LUKS-only.

## Prior art

The crypttab-as-entry-point idea comes from
[luks-utils](https://codeberg.org/horlacher/luks-utils); volCrypt reimplements
it in Rust and adds a TUI covering the whole lifecycle above, not just
unlocking. `cryptsetup` provides the low-level commands but no volume manager
or TUI.

## Safety and confirmations

- Destructive operations (for example format, wipe, key removal, header
  restore/repair/convert and token removal) require a typed confirmation token
  in the TUI or an explicit `--yes` on the CLI.
- Non-destructive TUI actions need no typed token: the command preview runs on
  Enter (unlocking and key testing run right after form submission). Typed
  tokens remain for destructive actions. The CLI needs no confirmation token
  to unlock; it authenticates with a key or passphrase. Slow TUI actions show
  an animated ASCII disk.
- Passphrases never appear in process arguments: CLI commands feed `cryptsetup`
  secrets on stdin (`--key-file=-`), so they are not visible in `ps` or
  `/proc/<pid>/cmdline`. Interactive prompts are no-echo; `--passphrase-stdin`
  reads a pipe (`--key-file -` is rejected).
- TUI dialogs pass secrets to `cryptsetup` through temporary `0600` files in a
  `0700` directory (removed on drop); primary TUI passphrase input buffers are
  zeroized after use (see [Trust model and non-goals](docs/security.md) for the
  remaining in-memory copies and core-dump/swap limitations).
- Restoring a header also requires a device-path read-back (and
  `--i-know-this-device` on the CLI).
- Ordinary locking closes the volume right away and refreshes the table
  afterward. Locking refuses while mounts are active; use `--lazy-unmount` or
  `--force` on the CLI (the TUI asks you to choose `lazy` or `force`).
- Backups live under `/var/backups/volcrypt/` by default (backup directories
  `0700`, backup files `0600`): header images in `headers/`, token exports in
  `tokens/`, and crypttab copies in `crypttab/`. An existing `backup_dir` root
  is not chmodded. Set `backup_dir` in `settings.json` to move the root.
  Crypttab edits write a timestamped copy under `backup_dir`; a non-root user
  editing a custom crypttab should point `backup_dir` at a writable private
  directory.
- Resizing and SMART disk health are deliberately out of scope. An interrupted
  LUKS2 reencryption blocks header-changing actions until
  `reencrypt --resume`; starting a reencryption is still dry-run only.

The command-level guarantees above are covered by the tests listed in
[Testing and verification](docs/testing.md), including an ignored end-to-end
suite against real `cryptsetup` (`./scripts/test-system.sh`); behavior on real
hardware is not part of the automated suite.

## Trust model

Root is trusted as the administrator, not as an attacker: a compromised root
environment is out of scope. volCrypt guards ambiguous UUID prefixes, missing
confirmations, unsafe keyfile/header-backup modes and mounts in use. See
[Trust model and non-goals](docs/security.md) for the full list.

## Development

Building, checks and the repository layout are covered in
[Development](docs/development.md).

## License

GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later) -
[@horlacher](https://codeberg.org/horlacher)
