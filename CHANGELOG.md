# Changelog

All notable changes to volCrypt are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Failed crypttab keyfile creation now removes the generated keyfile when key
  slot creation fails, so retrying with correct credentials does not hit an
  existing-keyfile error.

### Status

Early beta (`0.1.0`): CLI flags, JSON output and behavior may change between
releases. CI runs formatting, clippy and the test suite on every push; see
[docs/testing.md](docs/testing.md) for what is covered and what is not.
