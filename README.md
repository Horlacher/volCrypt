<a href="https://codeberg.org/horlacher/volCrypt/"><img alt="Get it on Codeberg" src="https://get-it-on.codeberg.org/get-it-on-white-on-black.png" height="60"></a>

# volCrypt

> [!WARNING]
> **Beta software.** volCrypt is still under active development: CLI flags,
> JSON output and behavior may change between releases (see
> [CHANGELOG.md](CHANGELOG.md)). It performs
> destructive disk operations (format, wipe, key removal, header restore), so
> keep verified header/data backups and try it on non-critical volumes first.

Management for encrypted Linux volumes: a keyboard-driven TUI and a scriptable
CLI on top of the same `cryptsetup`/`dmsetup`/`lsblk` tools the system already
trusts.

An `/etc/crypttab` entry is optional, but it makes volCrypt much easier to use:
`volcrypt open cryptroot` carries the device, keyfile and options for you, the
way `mount /data` reads `/etc/fstab`.

![volCrypt TUI](docs/media/preview.webp)

## Features

### Core (TUI and CLI)

- **Multiple cryptsetup formats**: LUKS1/LUKS2 are fully supported, and
  BitLocker (`bitlk`), TrueCrypt/VeraCrypt (`tcrypt`) and plain volumes can be
  detected and opened when crypttab (or `--type`) says what they are. Header
  dump details are shown for BitLocker; TrueCrypt/VeraCrypt details need a
  passphrase.
- **Find volumes any way**: name, path, `UUID=`, `LABEL=`, UUID prefix,
  `/dev/disk/by-*`, custom mappers; crypttab + standalone + offline.
- **File containers**: regular files work like block devices (list, inspect,
  open, keys, format). Create new ones with `format --size` or in the wizard;
  existing ones can be used directly by path.
- **Detached headers**: crypttab `header=` is honored - inspect probes and
  shows the header file separately, header actions (keys, label, backup,
  restore, repair, convert, PBKDF, tokens) target it with `--header` while
  open/close stay on the data device, and `format --header` can create one.
- **Crypttab keyfile generation**: `create keyfile = yes` adds random `0600`
  keyfile in the configured key directory (default `/etc/volume-keys`) + verified
  LUKS key slot authorized by an existing key, links it; save crypttab.
  `-` / `none` / omitted = no keyfile; existing keyfiles can be linked.
- **Guarded destructive actions**: `--dry-run`; verify→add→verify; explicit
  confirmation for remove/wipe/restore; `--force` for the last key slot;
  keyfile permission checks; atomic, backed-up crypttab edits.
- **LUKS2 header, key and token management**: verify a backup against the
  live header (`match`/`stale`/`invalid`/`unreadable`/`missing`, `--strict`,
  `--json`), repair metadata from a verified unique backup, convert LUKS1 →
  LUKS2, re-derive a keyslot's PBKDF, and list/export/import/remove tokens
  (also shown in inspect, with crypttab/header mismatches warned); each
  mutation takes a verified header backup first and proves the result
  afterwards, and token removal never touches the token's keyslot.
- **Benchmark-driven PBKDF**: `cryptsetup benchmark` recommends Argon2id /
  PBKDF2 parameters for a target key-derivation time (CLI `benchmark`,
  `format --benchmark`, TUI format wizard); shared `target_unlock_secs`;
  per-command `--target-seconds`; memory/time/parallel or iteration overrides.
  `convert-key` re-derives an existing LUKS2 keyslot with the same options,
  after a verified header backup and with key verification before and after.

### TUI

- **Interactive volume manager** (no arguments): merged crypttab + disk-scan
  table with filter/sort, inspect panel (device stack tree, filesystem usage,
  tokens, hardware sources, findings), unlock/lock, mount/unmount, key-slot
  management, passphrase change, header backup/restore/verify/repair,
  LUKS1→LUKS2 convert, PBKDF re-derive, token import/export/remove, LUKS2
  label/subsystem editing, crypttab editor, format wizard, add file
  containers (`a`, session-only `TMP` or into crypttab), built-in file
  browser, settings.
- **Hardware key enrollment**: Create key enrolls a FIDO2 token or TPM2 chip
  with `systemd-cryptenroll` (LUKS2, non-detached header), verifying the
  existing key first, keeping PINs off argv, confirming the new token, and
  optionally adding the matching crypttab options.

### CLI

- **Scriptable CLI**: `list`, `status`, `inspect`, `open`, `close`, `add-key`,
  `remove-key`, `change-key`, `backup-header`, `restore-header`,
  `verify-header`, `repair-header`, `convert`, `convert-key`, `token`,
  `reencrypt`, `crypttab`, `label`, `format`, `benchmark`, `wipe`,
  `completions`; `--json`, `--dry-run`, `--crypttab`.
- **Systemd token unlock**: `open` attaches token-configured crypttab entries
  (`tpm2-*`, `fido2-*`, `pkcs11-*`, `token-timeout=`) through
  `systemd-cryptsetup` when no explicit key source is given; unlock stays
  CLI-only (the TUI still unlocks with a passphrase or keyfile).

## Design

- **Names instead of paths.** A crypttab entry gives a volume its name, device,
  keyfile and options, so `volcrypt open cryptroot` reads like `mount /data`
  and scripts stop repeating paths. Volumes without an entry are still
  addressable by path, `UUID=`, `LABEL=` or mapper name.
- **Crypttab is an entry point, not a requirement.** A volume doesn't need an
  entry to be managed, and crypttab is a convention, not a standard; see
  [crypttab compatibility](docs/crypttab.md).
- **One action layer, two frontends.** The TUI and the CLI build the same
  operations; the CLI adds `--json` and `--dry-run` on top.
- **Lifecycle in one place.** Unlock/lock, key slots, header backup/restore,
  LUKS2 labels, crypttab editing and formatting live in the same tool instead
  of separate scripts.

## Quick start

Install a release package for your system; [Installation](docs/installation.md)
covers release packages, NixOS, shell completions and
package-level settings. Then:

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

See [TUI keys](docs/tui.md) for the main screen, keys screen and dialog
shortcuts, and [Screenshots](docs/screenshots.md) for what each screen looks
like.

## Supported formats

LUKS1/LUKS2, BitLocker, TrueCrypt/VeraCrypt and plain volumes are supported.
See [Supported formats](docs/formats.md) for detection, unlock and which
actions are LUKS-only.

## Prior art

The crypttab-as-entry-point idea comes from
[luks-utils](https://codeberg.org/horlacher/luks-utils); volCrypt reimplements
it in Rust and adds an interactive TUI. `cryptsetup` provides the low-level
commands but no volume manager or TUI. The TUI here is meant to cover the whole
lifecycle above, not just unlocking.

## Safety and confirmations

- Destructive operations (`remove-key`, `wipe`, `restore-header`, `format`)
  require a typed confirmation token or an explicit `--yes`.
- Non-destructive TUI actions need no typed token: the command preview runs on
  Enter (unlocking and key testing run right after form submission). Typed
  tokens remain for destructive actions. The CLI needs no confirmation token
  to unlock; it authenticates with a key or passphrase. Slow TUI actions show
  an animated ASCII disk.
- Passphrases never appear in process arguments: CLI unlocks and formats feed
  `cryptsetup` the secret on stdin (`--key-file=-`), so it is not visible in
  `ps` or `/proc/<pid>/cmdline`. Interactive prompts are no-echo;
  `--passphrase-stdin` reads a pipe (`--key-file -` is rejected).
- TUI dialogs pass secrets to `cryptsetup` through temporary `0600` files in a
  `0700` directory (removed on drop); primary TUI passphrase input buffers are
  zeroized after use (see [trust model](docs/security.md) for the remaining
  in-memory copies and core-dump/swap limitations).
- Restoring a header additionally requires `--i-know-this-device` and a
  device-path read-back.
- Ordinary locking closes the volume right away and refreshes the table
  afterward. Locking refuses while mounts are active; use `--lazy-unmount` or
  `--force` (in the TUI, explicitly choose `lazy` or `force`).
- Header backups default to `/var/backups/disk-headers/` (directory `0700`,
  files `0600`).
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
confirmation, unsafe keyfile/header-backup modes and mounts in use. See
[Trust model and non-goals](docs/security.md) for the full list.

## Development

Building, checks and the repository layout are covered in
[Development](docs/development.md).

## License

GNU Affero General Public License v3.0 - [@horlacher](https://codeberg.org/horlacher)
