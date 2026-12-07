# volcrypt

Crypttab-aware management for encrypted Linux volumes: a keyboard-driven TUI
and a scriptable CLI on top of the same `cryptsetup`/`dmsetup`/`lsblk` tools the
system already trusts.

`/etc/crypttab` is the source of truth. `volcrypt` reads it the way `mount`
reads `/etc/fstab`: resolve a volume by name, unlock it, inspect it, rotate its
keys, or edit the table — without retyping device paths every time.

## Features

- **TUI** (no arguments): merged crypttab + disk-scan table, inspect panel,
  unlock/lock, key-slot management, passphrase change, header backup/restore,
  crypttab editor, format wizard with benchmark-based PBKDF recommendation,
  settings.
- **Scriptable CLI**: `list`, `status`, `inspect`, `open`, `close`, `add-key`,
  `remove-key`, `change-key`, `backup-header`, `restore-header`, `crypttab`,
  `format`, `benchmark`, `completions`; `--json`, `--dry-run`, `--crypttab`.
- **Safety first**: mutating commands are previewed with `--dry-run`; key add is
  verify → add → verify; remove/wipe/restore require explicit confirmation;
  crypttab edits are backed up before saving.
- **Crypttab keyfiles**: key file `-` means no key file. The crypttab entry form
  can optionally generate a random keyfile in `/etc/volume-keys`, add a verified
  extra LUKS key slot authorized by an existing key, and link that keyfile; the
  crypttab change still needs saving.
- **Scripts stay**: the original `luksList`, `luksInspect`, `luksOpen`,
  `luksClose` shell scripts remain shipped and unchanged as the stable
  automation API.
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

The package contains `volcrypt`, the four `luks*` scripts and `cryptsetup`.

## CLI examples

```console
# unlock by crypttab name (keyfile/options come from crypttab)
sudo volcrypt open cryptroot

# preview without running
sudo volcrypt --dry-run close cryptroot

# inspect a mapping, device path or UUID= specifier
sudo volcrypt inspect UUID=1234-abcd

# key maintenance
sudo volcrypt add-key /dev/sda1 --existing-key-file old.key --new-key-file new.key
sudo volcrypt remove-key /dev/sda1 --key-file old.key --key-slot 1 --yes

# header backup (default /var/backups/disk-headers/<name>.bak, root-only)
sudo volcrypt backup-header cryptroot

# crypttab editing (backup written next to the file)
sudo volcrypt crypttab add data UUID=abcd none luks,discard
sudo volcrypt crypttab remove data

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
| `c` | crypttab editor |
| `f` | format wizard |
| `/` | filter |
| `S` / `R` | cycle sort column / reverse |
| `r` | re-probe |
| `,` | settings |
| `h` / `F1` / `?` | all commands |
| `q` | quit |

Path fields in dialogs (key files, header backup/restore, crypttab path) open a
built-in file browser with `F2` (or `Ctrl-O`) — no external file manager needed.

## Safety model

- Destructive operations (`remove-key`, `wipe`, `restore-header`, `format`)
  require a typed confirmation token or an explicit `--yes`.
- Restoring a header additionally requires `--i-know-this-device` and a
  device-path read-back.
- Locking refuses while mounts are active; use `--lazy-unmount` or `--force`.
- Header backups default to `/var/backups/disk-headers/` (directory `0700`, files `0600`).
- Re-encryption, resizing and SMART disk health are deliberately out of scope.

## Development

```console
$ cargo fmt --check
$ cargo clippy -- -D warnings
$ cargo test
$ bash scripts/tests/test_lukslist_integration.sh   # original bash suite
```

The Rust suite mirrors the 11 bash `luksList` integration scenarios (including
the offline-`UUID=` and custom-mapper regressions), LUKS1/LUKS2 dump parsing,
crypttab resolution, mocked action argv, JSON contracts and ratatui buffer
rendering.

Layout:

```
src/            Rust TUI + CLI (backend/, render/, gather.rs, crypttab.rs, actions.rs)
scripts/        the four bash scripts + libluks.sh + original tests/man pages
tests/          Rust unit/integration tests and fixtures
flake.nix       package: volcrypt + scripts + cryptsetup
```

## License

GPL-3.0-or-later (same as the original luks-utils scripts).
