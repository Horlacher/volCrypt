# Changelog

All notable changes to volCrypt are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Status

Early beta (`0.1.0`): CLI flags, JSON output and behavior may change between
releases. CI runs formatting, clippy and the test suite on every push; see
[docs/testing.md](docs/testing.md) for what is covered and what is not.

### Added

- End-to-end system test suite (`tests/system_cryptsetup.rs`, run with
  `scripts/test-system.sh`) that drives the real binary against real
  `cryptsetup`: format, key slots, passphrase change, header backup/restore,
  label edits, wipe, and open/close when root and device-mapper are available.

### Fixed

- `backup-header` now works with real `cryptsetup`: the temporary backup file is
  no longer pre-created because cryptsetup refuses to overwrite an existing
  file. The backup is still written inside a private directory and restricted
  to `0600` before being moved into place.
