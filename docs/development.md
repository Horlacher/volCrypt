# Development

## Build and run

```console
$ cargo build --release
$ sudo ./target/release/volcrypt            # TUI
$ sudo ./target/release/volcrypt list       # table
$ sudo ./target/release/volcrypt --json list
$ sudo ./target/release/volcrypt inspect cryptroot
```

`release` uses thin LTO and parallel codegen, so it rebuilds quickly. For
release artifacts that should get the last bit of optimization, use the `dist`
profile instead (`cargo build --profile dist`, binary in `target/dist/`). To skip
the screenshot generator binary, build only the main binary with
`cargo build --release --bin volcrypt`.

With Nix:

```console
$ nix build
$ sudo ./result/bin/volcrypt
```

The package provides `volcrypt`; `cryptsetup` is wrapped into its `PATH` as a
runtime dependency.

## Checks

```console
$ cargo fmt --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --all-targets
```

These are the test gate: the Nix package builds with its check phase disabled,
because re-running the suite in the release+LTO build links every test target
with fat LTO.

The same commands run in CI on every push and pull request
(`.forgejo/workflows/ci.yml`). The suite also runs with `cryptsetup`, `lsblk`
and `dmsetup` removed from `PATH`
(`scripts/test-without-system-tools.sh`), because tests inject system access
through `CommandRunner`/`FsProbe` (`MockRunner` + `FakeFs`, see
`src/testkit.rs`) instead of invoking real tools. The tests that call a real
`cryptsetup` are `#[ignore]`d: the drift tests in
`tests/cryptsetup_defaults.rs` and the end-to-end system tests in
`tests/system_cryptsetup.rs`. Run the system tests with
`./scripts/test-system.sh`; the drift workflow runs both suites weekly.

See [Testing and verification](testing.md) for the claim-to-test map and the
limits of the suite.

## Layout

```
src/            Rust TUI + CLI (app/, backend/, cli/, render/, gather/, crypttab.rs, actions/)
tests/          Rust unit/integration tests and fixtures
scripts/        test and packaging helpers
flake.nix       package + dev shell
```
