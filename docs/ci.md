# CI

Codeberg runs these workflows with **Forgejo Actions** from `.forgejo/workflows/`.

Jobs target the hosted `codeberg-medium` runner. A self-hosted runner can be
used instead by changing `runs-on` to a label registered with Codeberg; the
Codeberg-hosted runners require a public project under a free/libre license.
Enable Actions in **Settings → Units**, then enable hosted runners or attach a
self-hosted runner.

## Test workflow

`.forgejo/workflows/ci.yml` runs on pushes and pull requests:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
`cargo test --all-targets`, then re-runs the suite through
`scripts/test-without-system-tools.sh` with `cryptsetup`, `lsblk` and `dmsetup`
removed from `PATH`. There is no shell/bats suite; the Rust suite is the only
test suite. Cargo registry, Git, and `target` caches are restored from
`Cargo.lock`. Rust `stable`, `rustfmt`, and `clippy` are installed by the
workflow.

## Weekly drift and system tests

`.forgejo/workflows/drift.yml` runs weekly (and on demand) against the
installed `cryptsetup`:

- `tests/cryptsetup_defaults.rs` (with `--include-ignored`) flags upstream
  default or output-format changes that volcrypt's format/benchmark code relies
  on.
- `tests/system_cryptsetup.rs` exercises the real binary end to end: format,
  key slots, passphrase change, header backup/restore, label edits, wipe, and
  open/close when root and device-mapper are available.

A failure is a review trigger, not an automatic policy change. Run the system
tests locally with `./scripts/test-system.sh`.

## On-demand build artifact

`.forgejo/workflows/build.yml` is triggered manually (`workflow_dispatch`).

- In Codeberg: **Actions → Build → Run workflow**.
- Inputs: `target` (default `x86_64-unknown-linux-gnu`) and `profile`
  (`release` or `dev`).
- Output: a `volcrypt-<commit>-<target>` artifact containing the `volcrypt`
  binary.
- Step outputs and environment changes use `$FORGEJO_OUTPUT` and `$FORGEJO_ENV`.
- A full `release` build enables LTO. On hosted `codeberg-medium`, verify that
  it fits the runner's time and memory limits; use a self-hosted runner or a
  lighter profile if it does not.
