#!/usr/bin/env bash
# tests/test_lukslist_units.sh - unit tests for luksList's pure helpers.
# Sourced at top level so is_block_device/open_names/C_* are real globals.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
source "$ROOT_DIR/luksList.sh" || { ng "source luksList" "source failed"; finish; }
set +eu
ok "source luksList is side-effect free (main guarded)"

FIX=$(mktemp -d)
prepare_mock_dir "$FIX"
export PATH="$FIX/bin:$ORIG_PATH"
printf '/dev/sda1\tTEST-UUID-1\n' > "$FIX/cryptsetup.map"
export CRYPTSETUP_MAP="$FIX/cryptsetup.map"

# --- pad ---------------------------------------------------------------
s=$(pad abc 5);       assert_eq "pad('abc',5) is left-justified to width 5" 5 "${#s}"
s=$(pad abc 5);       assert_eq "pad('abc',5) preserves text"      "abc"  "${s%"${s#abc}"}"  # 'abc' prefix
s=$(pad abcdef 3);    assert_eq "pad('abcdef',3) does not truncate" 6 "${#s}"
s=$(pad '' 4);        assert_eq "pad('',4) is 4 spaces"            4 "${#s}"

# --- is_mapping_open ---------------------------------------------------
open_names=(mapperA mapperB)
assert_eq "is_mapping_open finds an open mapper"   "OPENED" "$(is_mapping_open mapperA || true)"
assert_eq "is_mapping_open reports CLOSED for unknown" "CLOSED" "$(is_mapping_open nope || true)"
open_names=()           # reset for later tests

# --- inspect_luks ------------------------------------------------------
# N/A: not a block device (no stub -> real [ -b ] is false for a bogus path)
stub_devices   # present-devices list empty -> is_block_device always false
assert_eq "inspect_luks non-block device => N/A" "N/A" "$(inspect_luks /dev/nonexistent_xyz)"

# VALID: block device + valid LUKS header (cryptsetup map has it)
stub_devices /dev/sda1
assert_eq "inspect_luks block+LUKS => VALID <uuid>" "VALID TEST-UUID-1" "$(inspect_luks /dev/sda1)"

# INVALID: block device present but not a LUKS header (cryptsetup luksDump fails)
stub_devices /dev/sda2
printf '' > "$FIX/cryptsetup.map"   # no valid devices -> luksDump fails
assert_eq "inspect_luks block non-LUKS => INVALID" "INVALID" "$(inspect_luks /dev/sda2)"

# --- print_header ------------------------------------------------------
out=$(print_header)
assert_contains "print_header has Device Path column" "$out" "Device Path"
assert_contains "print_header has Status column"      "$out" "Status"
assert_contains "print_header has Mapping Name column" "$out" "Mapping Name"
assert_contains "print_header has In crypttab column"  "$out" "In crypttab"
assert_contains "print_header has LUKS Header column"  "$out" "LUKS Header"
assert_contains "print_header has UID column"          "$out" "UID"
assert_match  "print_header has a separator line of '='" "$out" '^=+$'

# --- print_row (color OFF: C_* empty at source time since non-TTY) -----
C_GREEN=""; C_RED=""; C_YELLOW=""; C_GREY=""; C_RESET=""
out=$(print_row "-" "/dev/sda1" "NO" "CLOSED" "VALID" "abc-123")
assert_no_color  "print_row colorless -> no ANSI escapes" "$out"
assert_contains  "print_row colorless shows device path"   "$out" "/dev/sda1"
assert_contains  "print_row colorless shows CLOSED status" "$out" "CLOSED"
assert_contains  "print_row colorless shows VALID header"  "$out" "VALID"
assert_contains  "print_row colorless shows uid"           "$out" "abc-123"

# --- print_row (color ON: sentinel escape markers) ---------------------
# Use sentinel strings instead of real ESC so we can assert the wrapping logic.
C_GREEN='<G>'; C_RED='<R>'; C_YELLOW='<Y>'; C_GREY='<X>'; C_RESET='</G>'
out=$(print_row "mycrypt" "/dev/sda1" "YES" "OPENED" "VALID" "abc-123")
assert_contains "print_row YES is wrapped green" "$out" "<G>YES"
assert_contains "print_row OPENED is wrapped green" "$out" "<G>OPENED"
assert_contains "print_row VALID is wrapped green" "$out" "<G>VALID"
assert_not_contains "print_row YES row is not red" "$out" "<R>"

out=$(print_row "-" "/dev/sda1" "NO" "OFFLINE" "INVALID" "")
assert_contains    "print_row '-' mapper is wrapped grey" "$out" "<X>-"
assert_contains    "print_row OFFLINE is wrapped red"     "$out" "<R>OFFLINE"
assert_contains    "print_row INVALID is wrapped red"     "$out" "<R>INVALID"

out=$(print_row "db" "/dev/sdb1" "YES" "OPENED" "N/A" "dead-beef")
assert_contains "print_row N/A header is wrapped yellow" "$out" "<Y>N/A"
assert_contains "print_row N/A header still shows text"    "$out" "N/A"

out=$(print_row "mycrypt" "-" "YES" "OFFLINE" "N/A" "abc-123")
assert_contains "print_row offline '-' device path wrapped grey" "$out" "<X>- "
assert_contains "print_row offline '-' device path still shows text" "$out" "-"
# Header N/A stays yellow - the device path '-' must not be red either.
assert_not_contains "print_row offline '-' device path not red" "$out" "<R>- "

rm -rf "$FIX"
finish
