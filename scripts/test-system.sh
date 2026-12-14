#!/usr/bin/env bash
# Run the ignored system tests that drive the real volcrypt binary against a
# real cryptsetup on disposable LUKS images.
#
# These tests stay out of the default suite: they need cryptsetup and take
# about a minute. The open/close test additionally needs root and a usable
# device-mapper and skips itself otherwise.
#
# Extra arguments go to the test harness (e.g. a test name filter):
#   ./scripts/test-system.sh header_backup
set -euo pipefail

# cryptsetup translates its output; the checks and tests parse English markers.
export LC_ALL=C

if ! command -v cryptsetup >/dev/null 2>&1; then
    echo "error: cryptsetup is not installed" >&2
    exit 1
fi
# Capture first: under `pipefail`, `grep -q` exiting on a match would make
# cryptsetup's SIGPIPE fail the pipeline.
help=$(cryptsetup --help 2>/dev/null) || true
case "$help" in
    *"Default compiled-in"*) ;;
    *)
        echo "error: cryptsetup does not report compiled-in defaults; is it a mock?" >&2
        exit 1
        ;;
esac

cargo test --test system_cryptsetup -- --ignored --nocapture --test-threads=1 "$@"
