# volCrypt

> [!WARNING]
> **Beta software.** volcrypt is still under active development: CLI flags,
> JSON output and behavior may change between releases. It performs
> destructive disk operations (format, wipe, key removal, header restore), so
> keep verified header/data backups and try it on non-critical volumes first.

Crypttab-aware management for encrypted Linux volumes: a keyboard-driven TUI
and a scriptable CLI on top of the same `cryptsetup`/`dmsetup`/`lsblk` tools the
system already trusts.

`/etc/crypttab` is the table `volcrypt` manages. It reads the file the way
`mount` reads `/etc/fstab`: pick a volume by name, then unlock, inspect, rotate
keys or edit the table without retyping device paths. Like `fstab`, `crypttab`
is a convention, not a standard. See
[crypttab compatibility](docs/crypttab.md) for the exact rules `volcrypt`
follows.

## Design

- **crypttab is the table.** A name from `/etc/crypttab` carries its device,
  keyfile and options, so `volcrypt open cryptroot` reads like `mount /data`.
  Devices without an entry are still addressable by path, `UUID=`, `LABEL=`
  or mapper name.
- **One action layer, two frontends.** The TUI and the CLI build the same
  operations; the CLI adds `--json` and `--dry-run` on top.
- **Lifecycle in one place.** Unlock/lock, key slots, header backup/restore,
  LUKS2 labels, crypttab editing and formatting live in the same tool instead
  of separate scripts.

![volcrypt TUI](docs/media/preview.webp)

## Features

- **TUI** (no arguments): merged crypttab + disk-scan table, inspect panel,
  unlock/lock, key-slot management, passphrase change, header backup/restore,
  LUKS2 label/subsystem editing, crypttab editor, format wizard, filter/sort,
  built-in file browser, settings.
- **Multiple cryptsetup formats**: LUKS1/LUKS2 are fully supported, and
  BitLocker (`bitlk`), TrueCrypt/VeraCrypt (`tcrypt`) and plain volumes can be
  detected and opened when crypttab (or `--type`) says what they are. Header
  dump details are shown for BitLocker; TrueCrypt/VeraCrypt details need a
  passphrase.
- **Scriptable CLI**: `list`, `status`, `inspect`, `open`, `close`, `add-key`,
  `remove-key`, `change-key`, `backup-header`, `restore-header`, `crypttab`,
  `label`, `format`, `benchmark`, `wipe`, `completions`; `--json`, `--dry-run`,
  `--crypttab`.
- **Find volumes any way**: name, path, `UUID=`, `LABEL=`, UUID prefix, `/dev/disk/by-*`, custom mappers; crypttab + standalone + offline.
- **Crypttab keyfile generation**: `create keyfile = yes` adds random `0600`
  keyfile in `/etc/volume-keys` + verified LUKS key slot authorized by an
  existing key, links it; save crypttab. `-` / `none` / omitted = no keyfile;
  existing keyfiles can be linked.
- **Safety first**: `--dry-run`; verify→add→verify; remove/wipe/restore
  confirmation; `--force` last slot; keyfile checks; atomic backed-up crypttab.
- **Benchmark-driven PBKDF**: `cryptsetup benchmark` recommends Argon2id /
  PBKDF2 parameters for a target key-derivation time (CLI `benchmark`,
  `format --benchmark`, TUI format wizard); shared `target_unlock_secs`;
  per-command `--target-seconds`; memory/time/parallel or iteration overrides.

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

### Nix-defined configuration

Build with package-level defaults through `mkVolcrypt`. Instead of
`volcrypt.lib.mkVolcrypt pkgs { }`, use:

```nix
volcrypt.lib.mkVolcrypt pkgs {
  settings = {
    crypttab_path = "/etc/crypttab";   # string; default /etc/crypttab
    color = true;                       # bool; default true
    target_unlock_secs = 2.0;          # positive number; default 2
    worker_count = 4;                  # positive integer; default 4
    df_units = "human";                # "human" or "bytes"; default "human"
  };
}
```

`volcrypt` here is the flake input. Any subset of `settings` may be given.
Built-ins are overridden by these Nix values; per-user persisted
`settings.json` values, explicit `--crypttab` / `--no-color`, and non-root
`$CRYPTTAB` can still take precedence at runtime. `target_unlock_secs` is the
fallback target for `format --benchmark` and `benchmark`, and `worker_count`
applies to TUI and CLI scans; per-command `--target-seconds` takes precedence.
Omit `mkVolcrypt`'s argument or use `packages.<system>.default` when no
Nix-defined values are needed.

## Manual page

Render `man/man1/volcrypt.1` from a checkout, or run `man volcrypt` when
installed. Generated `volcrypt-*(1)` pages cover subcommands. Regenerate with
`cargo run --example gen-man`. The Nix package installs all manual pages.

## Shell completions

The Nix package installs them automatically. For manual shell setup and
packaging, see [Advanced installation](docs/installation.md).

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

# LUKS2 label/subsystem (label is shown in the Label column)
sudo volcrypt label /dev/sda1 backup --subsystem cryptsetup
sudo volcrypt --dry-run label backup --clear

# benchmark-driven format plan (does not run without --yes)
sudo volcrypt format /dev/sda1 --benchmark
```

`--crypttab <path>` (or `$CRYPTTAB`) points every command at an alternate file
for chroots and tests.

## JSON and exit codes

- `--json` prints machine-readable JSON to stdout for supported subcommands.
- The JSON shape is currently a project contract but is not versioned yet;
  treat breaking changes as release-note/CHANGELOG items. Errors with `--json`
  are emitted as a JSON object: `{"error":"..."}`.
- Exit code `0` means success; non-zero means the command failed (including
  confirmation/validation failures).

## TUI keys

| Key              | Action                      |
| ---------------- | --------------------------- |
| `↑`/`↓`, `j`/`k` | move                        |
| `Enter`          | actions menu                |
| `i`              | inspect                     |
| `o` or `u` / `l` | unlock / lock               |
| `O` or `U`       | unlock with options         |
| `K`              | key slots                   |
| `p`              | change passphrase           |
| `b`              | header backup               |
| `L` / `F2`       | edit LUKS2 label            |
| `c`              | crypttab editor             |
| `f`              | format wizard               |
| `/`              | filter                      |
| `S` / `R`        | cycle sort column / reverse |
| `r` / `F5`       | re-probe                    |
| `,`              | settings                    |
| `F2` / `Ctrl-O`  | file browser in path fields |
| `h` / `F1` / `?` | all commands                |
| `q`              | quit                        |

**Keys screen** (`K`):

| Key           | Action                      |
| ------------- | --------------------------- |
| `e` / `Enter` | edit keyslot                |
| `r` / `Del`   | remove key (destructive)    |
| `a`           | add key slot                |
| `t`           | test key slot               |
| `b`           | backup header               |
| `w`           | wipe all keys (destructive) |

Path fields in dialogs (key files, header backup/restore, crypttab path) open a
built-in file browser with `F2` (or `Ctrl-O`) — no external file manager needed.

## Supported formats

| Format                         | Detection                                                           | Unlock                                                 | LUKS-only actions                                            |
| ------------------------------ | ------------------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------ |
| LUKS1/LUKS2                    | `luksDump`                                                          | `luksOpen`                                             | keys, header backup/restore, wipe, passphrase change, format |
| BitLocker (`bitlk`)            | `bitlkDump` (metadata needs no key)                                 | `open --type bitlk`                                    | unavailable                                                  |
| TrueCrypt/VeraCrypt (`tcrypt`) | crypttab option or open status; the header needs a key              | `open --type tcrypt` (+ hidden/system/VeraCrypt flags) | unavailable                                                  |
| plain                          | crypttab `plain`/`swap`/`tmp=` or `--type plain`; no on-disk header | `open --type plain`                                    | unavailable                                                  |

Key-slot management, header backup/restore, wiping and passphrase changes remain
LUKS-only. The format wizard creates LUKS volumes only, because cryptsetup
cannot create BitLocker or TrueCrypt/VeraCrypt volumes.

## crypttab compatibility

`/etc/crypttab` has no formal standard. `cryptsetup` does not read it, and
systemd, Debian's `cryptdisks` scripts and initramfs generators all parse it a
little differently. volcrypt reads the parts they share: whitespace-separated
fields, comma- or whitespace-separated options, `-`/`none` for a passphrase, and
the usual LUKS/plain/swap/tmp/BitLocker/TrueCrypt mode keywords. It warns about
boot-only options it cannot honor and never runs `keyscript=` hooks. See
[crypttab compatibility](docs/crypttab.md) for details.

## Prior art

The crypttab-as-entry-point idea comes from
[luks-utils](https://codeberg.org/horlacher/luks-utils); volcrypt reimplements
it in Rust and adds an interactive TUI. `cryptsetup` provides the low-level
commands but no volume manager or TUI. The TUI here is meant to cover the whole
lifecycle above, not just unlocking.

## Safety and confirmations

- Destructive operations (`remove-key`, `wipe`, `restore-header`, `format`)
  require a typed confirmation token or an explicit `--yes`.
- Unlocking needs no confirmation token: the TUI starts unlock immediately
  after passphrase/keyfile submission; the CLI requires key/passphrase
  authentication only. Slow TUI actions show an animated ASCII disk.
- Passphrases never appear in process arguments: CLI unlocks and formats feed
  `cryptsetup` the secret on stdin (`--key-file=-`), so it is not visible in
  `ps` or `/proc/<pid>/cmdline`. Interactive prompts are no-echo;
  `--passphrase-stdin` reads a pipe (`--key-file -` is rejected).
- TUI dialogs pass secrets to `cryptsetup` through temporary `0600` files in a
  `0700` directory (removed on drop); input buffers are zeroized.
- Restoring a header additionally requires `--i-know-this-device` and a
  device-path read-back.
- Ordinary locking requires Enter rather than a typed token and refreshes the
  table afterward; Esc cancels. Locking refuses while mounts are active; use
  `--lazy-unmount` or `--force` (in the TUI, explicitly choose `lazy` or
  `force`).
- Header backups default to `/var/backups/disk-headers/` (directory `0700`, files `0600`).
- Re-encryption, resizing and SMART disk health are deliberately out of scope.

## Trust model and non-goals

- **Trusted:** the running host, root/administrator, kernel, block devices,
  `/etc/crypttab` and `/etc/fstab`, and system tools in trusted absolute `PATH`
  locations (`cryptsetup`, `lsblk`, `blkid`, `findmnt`, ...).
- **Root is trusted as the administrator, not as an attacker:** if root is
  already compromised, the tool cannot protect key material (see below).
- **When running as root:** inherited `$CRYPTTAB` is ignored (use `--crypttab`)
  and `PATH` is replaced with verified trusted tool directories before command
  execution.
- **Refuses/guards:** ambiguous UUID prefixes, destructive operations without
  explicit confirmation, header backup into non-private directories, insecure
  keyfile modes (group/other bits; reported), missing keyfiles, invalid headers, and
  mounts still in use during lock.
- **Does not protect against:** a compromised root environment, malicious system
  binaries, hostile kernel/storage, physical attacks, or secrets already exposed
  in process memory/core dumps/swap before zeroization.

## Development

```console
$ cargo fmt --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --all-targets
```

**Testable without root.** External commands use `CommandRunner`, device checks
`FsProbe`, tests inject `MockRunner` + `FakeFs`; no root/real devices. Verified
with `cryptsetup`, `lsblk`, `dmsetup` absent from `PATH`. Mocks inject output,
not PATH-mocked binaries; temporary-file tests use a scratch filesystem.

The Rust suite covers the 11 merged-list integration scenarios (including
the offline-`UUID=` and custom-mapper regressions), LUKS1/LUKS2 dump parsing,
crypttab resolution, mocked action argv, JSON contracts and ratatui buffer
rendering.

Layout:

```
src/            Rust TUI + CLI (app/, backend/, cli/, render/, gather/, crypttab.rs, actions/)
tests/          Rust unit/integration tests and fixtures
flake.nix       package + dev shell
```

## License

GNU Affero General Public License v3.0 - [@horlacher](https://codeberg.org/horlacher)
