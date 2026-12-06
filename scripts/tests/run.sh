#!/usr/bin/env bash
# tests/run.sh - run every tests/test_*.sh (bash/TAP) and tests/test_*.bats
# (bats), printing a TAP-ish summary. Exits non-zero if anything fails.
# Invoke with: bash tests/run.sh   (or `bats tests/` to run only bats tests)
set +e
LIB_DIR="$(cd "$(dirname "$0")" && pwd)"
total=0; passed=0; failed=0

# --- TAP-style bash tests ----------------------------------------------------
for t in "$LIB_DIR"/test_*.sh; do
    [ -f "$t" ] || continue
    total=$((total+1))
    echo "=== $(basename "$t") ==="
    bash "$t"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        passed=$((passed+1))
        echo ">>> PASS $(basename "$t")"
    else
        failed=$((failed+1))
        echo ">>> FAIL $(basename "$t") (exit $rc)"
    fi
done

# --- bats tests --------------------------------------------------------------
# bats is optional: if it isn't installed we skip the .bats files with a notice
# rather than failing the whole suite (the bash TAP tests still run).
if command -v bats >/dev/null 2>&1; then
    for t in "$LIB_DIR"/test_*.bats; do
        [ -f "$t" ] || continue
        total=$((total+1))
        echo "=== $(basename "$t") ==="
        bats "$t"
        rc=$?
        if [ "$rc" -eq 0 ]; then
            passed=$((passed+1))
            echo ">>> PASS $(basename "$t")"
        else
            failed=$((failed+1))
            echo ">>> FAIL $(basename "$t") (exit $rc)"
        fi
    done
else
    echo "=== (bats not found on PATH; skipping tests/test_*.bats) ==="
fi

echo ""
echo "=== SUMMARY: $passed/$total files passed, $failed failed ==="
[ "$failed" -eq 0 ]
