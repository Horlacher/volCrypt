#!/usr/bin/env bash
# Print the package version: the exact tag without its leading "v", or
# <Cargo version>+<short sha> when HEAD is not tagged.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

if tag=$(git describe --tags --exact-match 2>/dev/null); then
    echo "${tag#v}"
else
    base=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
    echo "${base}+$(git rev-parse --short HEAD)"
fi
