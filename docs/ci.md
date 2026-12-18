# CI

Codeberg runs these workflows with **Forgejo Actions** from `.forgejo/workflows/`.

Jobs target the hosted `codeberg-medium` runner. A self-hosted runner can be
used instead by changing `runs-on` to a label registered with Codeberg; the
Codeberg-hosted runners require a public project under a free/libre license.
Enable Actions in **Settings → Units**, then enable hosted runners or attach a
self-hosted runner.

## Test workflow

`.forgejo/workflows/ci.yml` runs on branch pushes and pull requests (tag
pushes are excluded: the tagged commit was already tested, and the release
workflow does not repeat the suite):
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

## Releases and packages

`.forgejo/workflows/release.yml` runs when a `v*` tag is pushed, and on demand
through `workflow_dispatch`:

```sh
git tag vX.Y.Z
git push origin vX.Y.Z
```

The `release` job builds the binary once with `cargo build --profile dist
--locked` and reuses it for every artifact:

- `volcrypt-<version>-<target>.tar.gz` (binary, README, LICENSE, CHANGELOG and
  man pages) with a `.sha256` checksum.
- `volcrypt_<version>_<arch>.deb` from `scripts/package-deb.sh` (`dpkg-deb`).
- `volcrypt-<version>-1-<arch>.pkg.tar.zst` from `scripts/package-arch.sh`
  (`bsdtar` + `zstd`). The script writes `.PKGINFO` and `.MTREE` itself because
  the runner is Debian-based and has no `makepkg`.
- `volcrypt-<version>-1.<arch>.rpm` from `scripts/package-rpm.sh`
  (`rpmbuild`).
- The `nix` job builds `packages.<system>.default` and exports its runtime
  closure as an unsigned binary cache tarball,
  `volcrypt-<version>-nix-cache.tar.gz`. It is disabled on tag pushes to
  conserve hosted-runner resources and still runs on `workflow_dispatch`.
  The Nix package skips its check phase; the cargo checks are the test gate.

On a tag, the release job uploads everything in `dist/` to the Forgejo
release with `forgejo-release` (the `nix` job is skipped on tag pushes).
Manual runs upload the same files as workflow artifacts without creating a
release, including `volcrypt-nix` when the `nix` job produced one. Release
notes come from the matching `## [<version>]` section of `CHANGELOG.md`,
falling back to a short pointer if there is none.

The version is printed by `scripts/version.sh`: the exact tag without its
leading `v`, or `<Cargo version>+<short sha>` for a manual run. The workflow
uses the job's automatic Forgejo token; no secret needs to be configured. Draft
or pre-release flags can be added to the `forgejo-release` step if needed.

### Runner limits

`codeberg-medium` gives 4 CPUs, 8 GB RAM and 10 minutes per job. On the
4-core development machine, a cold LTO build took 2m19s and a cold
`nix build .#default` took 6m45s, 3m28s of it in the check phase. The test
suite itself runs in about 5s; the time goes into linking 15 test targets with
fat LTO. With the check phase disabled, the Nix build is the remaining ~3m17s.
The release job (build plus deb/arch packaging) therefore fits. The Nix job is
the tight one: it also has to install Nix first, and the hosted 4 CPUs can be
slower than the development machine's. Its build step is capped at 8 minutes
with step-level `continue-on-error` (Forgejo ignores the job-level form); a
timeout leaves the release artifacts in place but uploads no `volcrypt-nix`
artifact. The job is currently disabled on tag pushes, so this only applies
to manual runs. Use a self-hosted runner or wait for the binary cache work if
the Nix artifact is needed. The Nix package still builds normally outside CI.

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
