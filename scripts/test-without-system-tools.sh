#!/usr/bin/env bash
# Run the test suite with cryptsetup, lsblk and dmsetup removed from PATH.
#
# The suite injects system access through CommandRunner/FsProbe, so it must
# not depend on those binaries being installed. CI runs this script; run it
# locally before adding a test that shells out to a system tool.
set -euo pipefail

sanitized=$(mktemp -d)
trap 'rm -rf "$sanitized"' EXIT

# Recreate PATH as symlinks to every executable except the crypt tools.
IFS=':' read -ra dirs <<< "${PATH:-}"
for dir in "${dirs[@]}"; do
    [ -d "$dir" ] || continue
    for entry in "$dir"/*; do
        [ -f "$entry" ] && [ -x "$entry" ] || continue
        name=${entry##*/}
        case "$name" in
            cryptsetup|lsblk|dmsetup) continue ;;
        esac
        [ -e "$sanitized/$name" ] || ln -s "$entry" "$sanitized/$name"
    done
done

for tool in cryptsetup lsblk dmsetup; do
    if PATH="$sanitized" command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool is still reachable on the sanitized PATH" >&2
        exit 1
    fi
done

PATH="$sanitized" cargo test --all-targets "$@"
