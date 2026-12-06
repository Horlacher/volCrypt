#!/usr/bin/env bash
# tests/test_luksclose_units.sh - unit + integration tests for luksClose.
#
# luksClose is sourceable (main guarded by BASH_SOURCE). The privileged
# externals are mocked via lib.sh: id -> root, cryptsetup -> records calls,
# dmsetup -> echoes $DMSETUP_OPEN. luksClose never reads crypttab, so only the
# dmsetup/cryptsetup mocks are exercised here.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

FIX=$(mktemp -d)
CALLS="$FIX/cryptsetup.calls"
DM="$FIX/dmsetup.open"
export CRYPTSETUP_CALLS="$CALLS" DMSETUP_OPEN="$DM"
: > "$CALLS"; : > "$DM"
source "$ROOT_DIR/luksClose.sh" || { ng "source luksClose" "source failed"; finish; }
set +eu
ok "source luksClose (guarded main)"

prepare_mock_dir "$FIX"
export PATH="$FIX/bin:$ORIG_PATH"

begin() { : >"$CALLS"; : >"$DM"; }
calls() { cat "$CALLS"; }

# --- privilege: non-root is refused (real non-root id) -------------------
err=$(PATH="$ORIG_PATH" bash "$ROOT_DIR/luksClose.sh" 2>&1 1>/dev/null); nrc=$?
assert_exit_eq "non-root luksClose exits 1" 1 "$nrc"
assert_contains "non-root luksClose reports root requirement" "$err" "root"

# --- close_device: records luksClose and announces it ---------------------
begin
printf 'luks-root\n' > "$DM"
out=$(close_device luks-root 2>&1); rc=$?
assert_eq "close_device exits 0" 0 "$rc"
assert_contains "close_device announces mapper" "$out" "Closing LUKS device: luks-root"
assert_contains "close_device records luksClose subcommand" "$(calls)" "luksClose"
assert_contains "close_device records mapping name" "$(calls)" "luksClose luks-root"

# --- main: open mapping argument -> closes it -----------------------------
begin
printf 'luks-root\n' > "$DM"
out=$(main luks-root 2>&1); rc=$?
assert_eq "main <open> exits 0" 0 "$rc"
assert_contains "main <open> records luksClose" "$(calls)" "luksClose luks-root"
assert_not_contains "main <open> does not error" "$out" "is not open"

# --- main: not-open mapping argument -> error, no cryptsetup call --------
begin
printf 'luks-root\n' > "$DM"
out=$(main nope 2>&1); rc=$?
assert_exit_eq "main <not-open> exits 1" 1 "$rc"
assert_contains "main <not-open> reports not open" "$out" "is not open"
assert_eq "main <not-open> makes no cryptsetup call" "" "$(calls)"

# --- show_all_devices: lists open mappings with header -------------------
begin
printf 'luks-root\nluks-data\n' > "$DM"
out=$(show_all_devices 2>&1); rc=$?
assert_eq "show_all_devices exits 0" 0 "$rc"
assert_contains "show_all_devices prints header" "$out" "=== Open LUKS Devices"
assert_contains "show_all_devices lists root mapping" "$out" "luks-root"
assert_contains "show_all_devices lists data mapping" "$out" "luks-data"
assert_contains "show_all_devices hints at luksList" "$out" "luksList"

# --- main no-args: no open devices -> bail before the picker -------------
begin
out=$(main </dev/null 2>&1); rc=$?
assert_exit_eq "main no-open exits 1" 1 "$rc"
assert_contains "main no-open reports none found" "$out" "No open LUKS devices found"
assert_eq "main no-open makes no cryptsetup call" "" "$(calls)"

# --- main no-args: interactive select closes the chosen mapping ----------
begin
printf 'luks-root\n' > "$DM"
out=$(main <<< '1' 2>&1); rc=$?
assert_eq "main select exits 0" 0 "$rc"
assert_contains "main select records luksClose" "$(calls)" "luksClose luks-root"
assert_contains "main select announces closing" "$out" "Closing LUKS device: luks-root"

rm -rf "$FIX"
finish
