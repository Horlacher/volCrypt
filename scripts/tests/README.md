# luks-utils tests

Vendored TAP-style tests (pure bash — no `bats`/`shellcheck` **required** to run
them) plus a small bats suite. All of them mock the privileged external commands
(`id`, `dmsetup`, `lsblk`, `cryptsetup`, `readlink`) and stub the
`is_block_device()`/`path_exists()` helpers so the suite runs **without root and
without real block devices**. `bats`/`shellcheck` are used opportunistically when
present (see below).

## Run

```sh
bash tests/run.sh                    # runs every tests/test_*.sh + tests/test_*.bats,
                                     #   prints a summary; exits non-zero on failure
bash tests/test_lukslist_integration.sh   # single TAP file
bats tests/                          # run only the bats tests
shellcheck -x -P SCRIPTDIR --severity=warning \
    luksList.sh luksOpen.sh luksClose.sh luksInspect.sh tests/lib.sh tests/run.sh tests/test_*.sh
```

`run.sh` exits non-zero if any test fails. If `bats` isn't installed, the
`*.bats` files are skipped with a notice (the TAP tests still run).

## What's covered

| file                           | covers                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test_syntax.sh`               | `bash -n` byte-compile of all four scripts; sourcing `luksList` is side-effect-free.                                                                                                                                                                                                                                                                                                     |
| `test_privilege.sh`            | each command refuses to run as non-root (exit 1 + message).                                                                                                                                                                                                                                                                                                                              |
| `test_lukslist_units.sh`       | pure helpers: `pad`, `print_header`, `print_row` (color on/off), `is_mapping_open`, `inspect_luks` (VALID/INVALID/N/A). Sources `luksList`.                                                                                                                                                                                                                                              |
| `test_lukslist_integration.sh` | `main()` end-to-end: offline `UUID=` entries (Device Path `N/A` + UUID surfaced in UID), `UUID=` matching/dedup, online `readlink` resolution, disk-scan standalone devices, VALID/INVALID rendering, open/closed/offline status, `NO_COLOR`, and the real subprocess entry path.                                                                                                        |
| `test_luksopen_units.sh`       | non-root refusal; `open_device` (keyfile / `none`/`-` suppression, `--key-file` construction, options propagation); `main <name>` dispatch vs. word-boundary no-substring-match; `main <missing>` error + no `cryptsetup` call; `show_all_devices` open-marker rendering; empty-crypttab and all-opened early exits; the interactive `select` picker (stdin-driven). Sources `luksOpen`. |
| `test_luksclose_units.sh`      | non-root refusal; `close_device` (`luksClose <mapping>` recorded on a mocked `cryptsetup`); `main <open>` closes the right mapping vs. `main <not-open>` error + no call; `show_all_devices` listing + header; no-open early exit (before picker); the interactive `select` picker closing the chosen mapping. Sources `luksClose`.                                                      |
| `test_shellcheck.sh`           | **shellcheck gate**: `shellcheck -x -P SCRIPTDIR --severity=warning` over the four scripts + `tests/lib.sh` + `tests/run.sh` + `tests/test_*.sh`. Enforces a real error/warning bar; info/style notes endemic to the TAP idiom are intentionally tolerated. See `.shellcheckrc`.                                                                                                         |
| `test_luksstatus_extra.bats`   | **bats** coverage of gaps the TAP suite didn't reach: `luks_inspect` LUKS2 & LUKS1 header detail fields (Cipher / Key size / PBKDF / Key slots); OFFLINE rendering (absent device → State OFFLINE, header/backing-device/filesystem sections skipped); the no-arg "all mappings in $CRYPT_FILE" main path as a real subprocess (title + per-mapping rows + Legend).                      |

## Tooling: shellcheck + bats

`shellcheck` and `bats` are now part of the loop:

- **`.shellcheckrc`** (repo root) pins `shell=bash` and disables the follower
  notes `SC1090`/`SC1091`. The test files `source` the scripts through path
  variables (`"$ROOT_DIR/luksInspect.sh"`, `$(dirname "$0")/lib.sh`) that ShellCheck
  can't resolve statically; `test_shellcheck.sh` runs with `-x -P SCRIPTDIR` so
  those sources _are_ followed and their consumed globals aren't flagged as
  unused. The only source ShellCheck still can't follow (a runtime-interpolated
  script name in `tests/test_syntax.sh`) is silenced by an inline directive.
  Real findings (e.g. `luksOpen`'s `local x=$(...)` masking, `luksInspect`'s
  write-only `uuid_to_dev`) were fixed in-source.
- **`bats`** runs `tests/test_*.bats` via `run.sh` when present. It's used for the
  luksInspect gaps where per-test isolation and `run`-based subprocess assertions
  read best (`test_luksstatus_extra.bats`). `.bats` files are not ShellCheck-linted
  (`.bats`' `@test` syntax predates ShellCheck 0.11's parser).

`luksList` was given a small testability shim that mirrors the convention
already used by `luksInspect`: a `CRYPT_FILE="${CRYPTTAB:-/etc/crypttab}"`
override and an `if [ "${BASH_SOURCE[0]}" = "$0" ]` guard around `main()`,
plus `is_block_device()`/`path_exists()` wrappers so tests can fake device
presence without root. Execution behaviour is unchanged. `luksOpen` and
`luksClose` received the same guard-around-`main()` shim (and `luksOpen` gained
the `CRYPT_FILE` override) so they too can be sourced and exercised by the
suite.

- Real LUKS header probing (`cryptsetup luksDump`) and live dm-crypt state still
  require root + real devices; those paths are exercised here through mocked
  `cryptsetup`/`dmsetup` rather than real hardware.
