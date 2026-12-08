# volCrypt

Crypttab-aware management for encrypted Linux volumes: a keyboard-driven TUI
and a scriptable CLI on top of the same `cryptsetup`/`dmsetup`/`lsblk` tools the
system already trusts.

`/etc/crypttab` is the source of truth. `volcrypt` reads it the way `mount`
reads `/etc/fstab`: resolve a volume by name, unlock it, inspect it, rotate its
keys, or edit the table — without retyping device paths every time.

![volcrypt TUI](docs/media/preview.webp)

## Features

- **TUI** (no arguments): merged crypttab + disk-scan table, inspect panel,
  unlock/lock, key-slot management, passphrase change, header backup/restore,
  LUKS2 label/subsystem editing, crypttab editor, format wizard with
  benchmark-based PBKDF recommendation, settings.
- **Multiple cryptsetup formats**: LUKS1/LUKS2 are fully supported, and
  BitLocker (`bitlk`), TrueCrypt/VeraCrypt (`tcrypt`) and plain volumes can be
  detected and opened when crypttab (or `--type`) says what they are. Header
  dump details are shown for BitLocker; TrueCrypt/VeraCrypt details need a
  passphrase.
- **Scriptable CLI**: `list`, `status`, `inspect`, `open`, `close`, `add-key`,
  `remove-key`, `change-key`, `backup-header`, `restore-header`, `crypttab`,
  `label`, `format`, `benchmark`, `completions`; `--json`, `--dry-run`,
  `--crypttab`.
- **Safety first**: mutating commands are previewed with `--dry-run`; key add is
  verify → add → verify; remove/wipe/restore require explicit confirmation;
  crypttab edits are backed up before saving.
- **Crypttab keyfiles**: key file `-` means no key file. The crypttab entry form
  can optionally generate a random keyfile in `/etc/volume-keys`, add a verified
  extra LUKS key slot authorized by an existing key, and link that keyfile; the
  crypttab change still needs saving.
- **Testable without root**: every external command and device check goes
  through a backend trait, so the suite runs with mocked binaries and fake
  devices.

## Quick start

```console
$ cargo build --release
$ sudo ./target/release/volcrypt            # TUI
$ sudo ./target/release/volcrypt list       # table
$ sudo ./target/release/volcrypt --json list
$ sudo ./target/release/volcrypt inspect cryptroot
```

With Nix:

```console
$ nix build
$ sudo ./result/bin/volcrypt
```

The package provides `volcrypt`; `cryptsetup` is wrapped into its `PATH` as a
runtime dependency.

## CLI examples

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

# LUKS2 label/subsystem (shown in the Name column when there is no mapping)
sudo volcrypt label /dev/sda1 backup --subsystem cryptsetup
sudo volcrypt --dry-run label backup --clear

# benchmark-driven format plan (does not run without --yes)
sudo volcrypt format /dev/sda1 --benchmark
```

`--crypttab <path>` (or `$CRYPTTAB`) points every command at an alternate file
for chroots and tests.

## TUI keys

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k` | move |
| `Enter` | actions menu |
| `i` | inspect |
| `o` or `u` / `l` | unlock / lock |
| `O` or `U` | unlock with options |
| `K` | key slots |
| `p` | change passphrase |
| `b` | header backup |
| `L` | edit LUKS2 label/subsystem |
| `c` | crypttab editor |
| `f` | format wizard |
| `/` | filter |
| `S` / `R` | cycle sort column / reverse |
| `r` | re-probe |
| `,` | settings |
| `F2` / `Ctrl-O` | file browser in path fields |
| `h` / `F1` / `?` | all commands |
| `q` | quit |

Path fields in dialogs (key files, header backup/restore, crypttab path) open a
built-in file browser with `F2` (or `Ctrl-O`) — no external file manager needed.

## Supported formats

| Format | Detection | Unlock | LUKS-only actions |
| --- | --- | --- | --- |
| LUKS1/LUKS2 | `luksDump` | `luksOpen` | keys, header backup/restore, wipe, passphrase change, format |
| BitLocker (`bitlk`) | `bitlkDump` (metadata needs no key) | `open --type bitlk` | unavailable |
| TrueCrypt/VeraCrypt (`tcrypt`) | crypttab option or open status; the header needs a key | `open --type tcrypt` (+ hidden/system/VeraCrypt flags) | unavailable |
| plain | crypttab `plain`/`swap`/`tmp=` or `--type plain`; no on-disk header | `open --type plain` | unavailable |

Key-slot management, header backup/restore, wiping and passphrase changes remain
LUKS-only. The format wizard creates LUKS volumes only, because cryptsetup
cannot create BitLocker or TrueCrypt/VeraCrypt volumes.

The bundled bash `luks*` scripts stay LUKS-only: they are the stable automation
API. The Rust TUI/CLI can additionally activate the formats above.

## Safety model

- Destructive operations (`remove-key`, `wipe`, `restore-header`, `format`)
  require a typed confirmation token or an explicit `--yes`.
- Restoring a header additionally requires `--i-know-this-device` and a
  device-path read-back.
- Locking refuses while mounts are active; use `--lazy-unmount` or `--force`.
- Header backups default to `/var/backups/disk-headers/` (directory `0700`, files `0600`).
- Re-encryption, resizing and SMART disk health are deliberately out of scope.

## Threat model

- **Trusted:** the running host, root/administrator, kernel, block devices,
  `/etc/crypttab` and `/etc/fstab`, and system tools in trusted absolute `PATH`
  locations (`cryptsetup`, `lsblk`, `blkid`, `findmnt`, ...).
- **When running as root:** inherited `$CRYPTTAB` is ignored (use `--crypttab`)
  and empty/relative `PATH` entries are dropped before command execution.
- **Refuses/guards:** ambiguous UUID prefixes, destructive operations without
  explicit confirmation, header backup into non-private directories, keyfiles in
  non-private directories, and mounts still in use during lock.
- **Does not protect against:** a compromised root environment, malicious system
  binaries, hostile kernel/storage, physical attacks, or secrets already exposed
  in process memory/core dumps/swap before zeroization.

## JSON and exit codes

- `--json` prints machine-readable JSON to stdout for supported subcommands.
- The JSON shape is currently a project contract but is not versioned yet;
  treat breaking changes as release-note/CHANGELOG items. Errors with `--json`
  are emitted as a JSON object: `{"error":"..."}`.
- Exit code `0` means success; non-zero means the command failed (including
  confirmation/validation failures).

## Development

```console
$ cargo fmt --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --all-targets
```

The Rust suite covers the 11 merged-list integration scenarios (including
the offline-`UUID=` and custom-mapper regressions), LUKS1/LUKS2 dump parsing,
crypttab resolution, mocked action argv, JSON contracts and ratatui buffer
rendering.

Layout:

```
src/            Rust TUI + CLI (backend/, render/, gather.rs, crypttab.rs, actions.rs)
tests/          Rust unit/integration tests and fixtures
flake.nix       package + dev shell
```

## License

GPL-3.0-or-later.
