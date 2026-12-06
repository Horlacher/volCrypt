#!/usr/bin/env bash
# tests/test_privilege.sh - every command must refuse to run as non-root.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

# These scripts hard-exit 1 when uid != 0, so running them as the current
# (non-root) user must fail with a privilege message on stderr.
for s in luksList.sh luksInspect.sh luksOpen.sh luksClose.sh; do
    err=$(bash "$ROOT_DIR/$s" 2>&1 1>/dev/null); rc=$?
    assert_exit_eq "non-root $s exits non-zero" 1 "$rc"
    assert_contains "non-root $s reports privilege requirement" "$err" "root"
done

finish
