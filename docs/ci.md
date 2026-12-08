# CI

## Test workflow

`.forgejo/workflows/ci.yml` runs on pushes and pull requests: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets`. There is no shell/bats suite; the Rust suite is the only test suite.

## On-demand build artifact

`.forgejo/workflows/build.yml` is triggered manually (`workflow_dispatch`).

- In Forgejo: **Actions → Build → Run workflow**.
- Inputs: `target` (default `x86_64-unknown-linux-gnu`) and `profile` (`release` or `dev`).
- Output: a `volcrypt-<commit>-<target>` artifact containing the `volcrypt` binary.
