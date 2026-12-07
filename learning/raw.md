# Raw learnings

- `AGENTS.md` references `INDEX.md`, `rules/`, and `learning/sleep.md`, but those files are absent in this checkout; startup dispatcher unavailable.
- The working tree already contained changes in `Cargo.toml`, `Cargo.lock`, and `src/app.rs`; keep and build on them rather than reverting.
- Repo toolchain lacks `cargo fmt` / `cargo clippy`; Nix `rustfmt`, `clippy`, `cargo`, and `rustc` packages can provide them.
- Whole-repo `cargo fmt --check` has pre-existing drift; check only changed files with `rustfmt --check`.
- Clippy (newer version via Nix) reports pre-existing `collapsible_if` in `src/actions.rs`; verify changed code with `-A clippy::collapsible-if` while keeping `-D warnings`.
- Crypttab keyfile `-` means no keyfile; optional generated keyfile flow uses `/etc/luks-keys`, random 64-byte keyfile, verify→add→verify `luksAddKey`, and still requires saving crypttab.
