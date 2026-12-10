# Testing and verification

The Rust suite is the only test suite. CI runs it on every push and pull
request with `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
and `cargo test --all-targets` (`.forgejo/workflows/ci.yml`).

## No root, no real devices

System access sits behind two traits: external commands go through
`CommandRunner`, device and filesystem checks through `FsProbe`. Tests inject
`MockRunner` + `FakeFs` (`src/testkit.rs`); temporary-file tests use a scratch
directory. `scripts/test-without-system-tools.sh` re-runs the suite with
`cryptsetup`, `lsblk` and `dmsetup` removed from `PATH`, so a test that starts
depending on an installed system tool fails in CI.

The exception is `tests/cryptsetup_defaults.rs`: its fixture tests always run,
while the tests marked `#[ignore]` format disposable images with a real
`cryptsetup`. The weekly `.forgejo/workflows/drift.yml` workflow runs them
against the installed cryptsetup and reports upstream default changes for
review.

## Claim-to-test map

| Area | Test file |
| --- | --- |
| CLI confirmations, `--dry-run`, restore guard, label checks | `tests/cli_safety.rs` |
| argv construction, secrets on stdin, last-slot guard, mount refusal, header-backup modes | `tests/actions_integration.rs` |
| TUI key flows and secret-file handling | `tests/tui_key_flows.rs` |
| TUI rendering and dialogs | `tests/render_tui.rs` |
| terminal-control escaping | `tests/render_sanitization.rs` |
| JSON contract | `tests/json_contract.rs` |
| crypttab parsing and compatibility | `tests/crypttab_compat.rs` |
| merged crypttab + scan list, resolution | `tests/gather_integration.rs` |
| LUKS1/LUKS2/BitLocker/TrueCrypt dump parsing | `tests/parse_unit.rs` |
| header warnings and health | `tests/warnings.rs` |
| CLI table layout | `tests/cli_table.rs` |
| inspect integration | `tests/inspect_integration.rs` |
| fixed regressions | `tests/open_bugs_regressions.rs` |
| upstream cryptsetup drift | `tests/cryptsetup_defaults.rs`, `.forgejo/workflows/drift.yml` |

## What is not covered

- Real block devices, kernels, mounted filesystems, or suspend/resume.
- Real LUKS headers and a real `cryptsetup`, outside the ignored drift tests.
- A real terminal: TUI tests render into a ratatui test backend and assert
  buffer contents and planned commands, not interactive hardware behavior.
- Non-Linux platforms.
- Fuzzing or adversarial inputs beyond the regression list.

In short, the suite verifies argv, refusals, file modes, parsing and rendering
against mocked system tools. It does not prove on-hardware safety; the
destructive-operation guards are a second line of defense, not a substitute
for backups.
