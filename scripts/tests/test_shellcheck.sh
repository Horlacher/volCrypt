#!/usr/bin/env bash
# tests/test_shellcheck.sh - gate: shellcheck every shell file in the repo.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
#
# What we lint and why:
#   * the four production scripts (luksList, luksOpen, luksClose, luksInspect) -
#     the actual deliverables; real findings here matter most.
#   * tests/lib.sh and tests/run.sh - the shared test harness.
#   * tests/test_*.sh - the TAP test files themselves (good hygiene).
#
# Severity: --severity=warning. Errors and warnings must be clean; we tolerate
# info/style notes that are endemic to the TAP idiom (e.g. the `A && ok || ng`
# form in lib.sh, multiple `>> file` redirects) rather than littering the suite
# with inline disables.
#
# `-x -P SCRIPTDIR` lets shellcheck follow the test files' dynamic `source
# "$ROOT_DIR/<script>"` and `source ".../lib.sh"` lines, so variables the
# scripts consume (C_*, open_names, LUKS*_ , …) are seen as used and don't
# trigger false SC2034 "unused" warnings. The one source shellcheck still can't
# follow (a runtime-interpolated script name in a loop, in test_syntax.sh) is
# silenced project-wide via .shellcheckrc (disable=SC1090,SC1091).
shopt -s nullglob
cd "$ROOT_DIR" || { ng "shellcheck: cd to ROOT_DIR" "cannot cd to $ROOT_DIR"; finish; }
files=(
    libluks.sh luksList.sh luksOpen.sh luksClose.sh luksInspect.sh
    tests/run.sh tests/lib.sh tests/test_*.sh
)
for f in "${files[@]}"; do
    [ -f "$f" ] || continue
    if shellcheck -x -P SCRIPTDIR --severity=warning -- "$f" 2>&1; then
        ok "shellcheck clean: $f"
    else
        ng "shellcheck clean: $f" "see output above"
    fi
done
finish
