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

## Releases

`.forgejo/workflows/release.yml` runs when a `v*` tag is pushed, for example:

```sh
git tag v0.1.0
git push origin v0.1.0
```

It builds the binary with `cargo build --release --locked`, packages
`volcrypt-<version>-<target>.tar.gz` (binary, README, LICENSE, CHANGELOG and man
pages) with a `.sha256` checksum, and creates the Forgejo release for the tag
with `forgejo-release`. Release notes come from the matching `## [<version>]`
section of `CHANGELOG.md`, falling back to a short pointer if there is none.
The workflow uses the job's automatic Forgejo token; no secret needs to be
configured. Draft or pre-release flags can be added to the `forgejo-release`
step if needed.

`codeberg-medium` is capped at 10 minutes per job. A cold LTO build is the
tight part; the cargo cache only avoids re-downloading crates. If the first run
does not fit, use a self-hosted runner or a less expensive release profile
rather than splitting the job (the build itself is what must fit).

## On-demand build artifact

`.forgejo/workflows/build.yml` is triggered manually (`workflow_dispatch`) and
does not create a release; it only uploads a workflow artifact.

- In Codeberg: **Actions → Build → Run workflow**.
- Inputs: `target` (default `x86_64-unknown-linux-gnu`) and `profile`
  (`release` or `dev`).
- Output: a `volcrypt-<commit>-<target>` artifact containing the `volcrypt`
  binary.
- Step outputs and environment changes use `$FORGEJO_OUTPUT` and `$FORGEJO_ENV`.
- A full `release` build enables LTO. On hosted `codeberg-medium`, verify that
  it fits the runner's time and memory limits; use a self-hosted runner or a
  lighter profile if it does not.
