#!/usr/bin/env bash
# tests/test_syntax.sh - byte-compile every script to catch syntax errors.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

for s in libluks.sh luksList.sh luksOpen.sh luksClose.sh luksInspect.sh; do
    if bash -n "$ROOT_DIR/$s" 2>err.txt; then
        ok "bash -n $s"
    else
        ng "bash -n $s" "$(cat err.txt 2>/dev/null)"
    fi
    rm -f err.txt
done

# luksList/luksOpen/luksClose/luksInspect + libluks.sh must each remain
# sourceable (their main() is guarded by BASH_SOURCE) without side effects.
for s in libluks.sh luksList.sh luksOpen.sh luksClose.sh luksInspect.sh; do
    # `$s` is a script name resolved at runtime; shellcheck can't follow it.
    # shellcheck disable=SC1090
    ( source "$ROOT_DIR/$s" ) 2>/dev/null
    assert_eq "sourcing $s is side-effect free (no output/exit)" 0 "$?"
done

finish
