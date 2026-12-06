#!/usr/bin/env bash
# tests/test_lukslist_integration.sh - end-to-end behaviour of luksList's main()
# with mocked externals + stubbed device-presence checks. Covers the pending
# change: UUID=<uuid> crypttab references (resolve/match, offline '-' + UUID
# surfacing, online readlink resolution) and the disk-scan dedup path.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

FIX=$(mktemp -d)
CT="$FIX/ct"; MAP="$FIX/map"; LSBLK="$FIX/lsblk"; DM="$FIX/dm.open"; RL="$FIX/rl.map"
# CRYPT_FILE is captured at source time (mirrors luksInspect), so CRYPTTAB must
# be exported BEFORE sourcing; fixture *contents* are rewritten per scenario.
export CRYPTTAB="$CT" CRYPTSETUP_MAP="$MAP" LSBLK_PARTS="$LSBLK" DMSETUP_OPEN="$DM" READLINK_MAP="$RL"
source "$ROOT_DIR/luksList.sh" || { ng "source luksList" "source failed"; finish; }
set +eu
ok "source luksList (guarded main)"

prepare_mock_dir "$FIX"
export PATH="$FIX/bin:$ORIG_PATH"

# Start every scenario from a clean, empty baseline + real device checks.
begin() { : >"$CT"; : >"$MAP"; : >"$LSBLK"; : >"$DM"; : >"$RL"; reset_device_stubs; }
# Run main(), capturing stdout; main is expected to exit 0 here (id mocked => root).
run() { out=$(main 2>"$FIX/err"); rc=$?; }

# ---------------------------------------------------------------------------
# Scenario 1 (hunk 2-offline + hunk 3): OFFLINE crypttab entry declared with
# UUID=<uuid>. Device Path is "-" (spec never echoed verbatim), status OFFLINE,
# header N/A, but the UUID is surfaced in the UID column.
# ---------------------------------------------------------------------------
begin
printf 'mycrypt\tUUID=abc-123-def\t-\t-\n' > "$CT"
run
assert_eq "main exits 0" 0 "$rc"
assert_eq "no stderr leaked from main" "" "$(cat "$FIX/err")"
assert_contains "title lists crypttab file" "$out" "merged from disks and"
assert_eq "exactly one table row" 1 "$(count_rows "$out")"
row=$(data_rows "$out")
assert_contains "row is the crypttab mapping" "$row" "mycrypt"
assert_contains "row is in crypttab (YES)"   "$row" "YES"
assert_contains "row is OFFLINE"              "$row" "OFFLINE"
assert_contains "row header is N/A"           "$row" "N/A"
assert_contains "offline UUID entry surfaces UUID in UID column" "$row" "abc-123-def"
assert_not_contains "UUID= spec is never echoed in Device Path column" "$row" "UUID=abc-123-def"
assert_no_color "offline UUID output is colorless (non-TTY)" "$out"

# ---------------------------------------------------------------------------
# Scenario 2 (hunk 3, path-form): OFFLINE crypttab entry whose device is a
# /dev/disk/by-uuid/<u> path. Device Path stays the literal path; UUID surfaced
# in UID column.
# ---------------------------------------------------------------------------
begin
printf 'other\t/dev/disk/by-uuid/deadbeef-00\t-\t-\n' > "$CT"
run
assert_eq "exactly one table row" 1 "$(count_rows "$out")"
row=$(data_rows "$out")
assert_contains "row is 'other'"             "$row" "other"
assert_contains "path-form keeps literal device path" "$row" "/dev/disk/by-uuid/deadbeef-00"
assert_contains "path-form offline"         "$row" "OFFLINE"
assert_contains "path-form UUID surfaced in UID" "$row" "deadbeef-00"

# ---------------------------------------------------------------------------
# Scenario 3 (regression, no stub): non-UUID crypttab entry pointing at a real
# regular file -> "present" (not OFFLINE), but not a block device -> N/A.
# ---------------------------------------------------------------------------
begin
src="$FIX/sdasrc"; : >"$src"
printf 'plain\t%s\t-\t-\n' "$src" > "$CT"
run
assert_eq "exactly one table row" 1 "$(count_rows "$out")"
assert_contains "present non-LUKS device path shown" "$out" "$src"
plain_row=$(printf '%s\n' "$out" | grep -F "plain")
assert_contains "present device status CLOSED" "$plain_row" "CLOSED"
assert_not_contains "present device row is not OFFLINE" "$plain_row" "OFFLINE"
assert_contains "present non-block header is N/A" "$plain_row" "N/A"

# ---------------------------------------------------------------------------
# Scenario 4 (empty crypttab + empty scan): just header + legend, zero rows.
# ---------------------------------------------------------------------------
begin
run
assert_eq "no table rows" 0 "$(count_rows "$out")"
assert_contains "still prints title" "$out" "All LUKS Devices"
assert_contains "still prints legend" "$out" "Legend:"

# ---------------------------------------------------------------------------
# Scenario 5 (NO_COLOR): output contains no ANSI escapes.
# ---------------------------------------------------------------------------
begin
printf 'mycrypt\tUUID=abc-123-def\t-\t-\n' > "$CT"
out=$(NO_COLOR=1 main 2>/dev/null)
assert_no_color "NO_COLOR => no ANSI escapes" "$out"

# ---------------------------------------------------------------------------
# Scenario 6 (hunk 1 + hunk 2 online): disk is present. crypttab maps a name to
# UUID=<u>; the same disk is found by the scan with that UUID -> it must be
# matched/managed by crypttab (NOT duplicated as a standalone row) and the
# online branch resolves the device path via readlink.
# ---------------------------------------------------------------------------
begin
printf 'mycrypt\tUUID=ABC-123\t-\t-\n' > "$CT"
printf 'sda1\tpart\n' > "$LSBLK"
printf '/dev/sda1\tABC-123\n/dev/disk/by-uuid/ABC-123\tABC-123\n' > "$MAP"
stub_devices /dev/sda1 /dev/disk/by-uuid/ABC-123
printf '/dev/disk/by-uuid/ABC-123\t/dev/sda1\n' > "$RL"
run
assert_eq "main exits 0" 0 "$rc"
assert_eq "UUID-managed disk is NOT duplicated as a standalone row" 1 "$(count_rows "$out")"
row=$(data_rows "$out")
assert_contains "managed row uses mapping name" "$row" "mycrypt"
assert_contains "managed row in crypttab YES"   "$row" "YES"
assert_contains "online UUID resolves device path via readlink" "$row" "/dev/sda1"
assert_contains "online UUID header VALID"      "$row" "VALID"
assert_contains "online UUID surfaces UUID in UID" "$row" "ABC-123"

# ---------------------------------------------------------------------------
# Scenario 7 (disk scan): standalone LUKS device not in crypttab -> listed once
# with mapping "-" and In crypttab NO. A non-LUKS partition is silently skipped
# by the scan (luksDump fails).
# ---------------------------------------------------------------------------
begin
printf 'sda1\tpart\nsda2\tpart\n' > "$LSBLK"
printf '/dev/sda1\tSTANDALONE-UUID\n' > "$MAP"   # sda2 absent => not LUKS, skipped
stub_devices /dev/sda1 /dev/sda2
run
assert_eq "exactly one scanned standalone row" 1 "$(count_rows "$out")"
row=$(data_rows "$out")
assert_contains "standalone row header VALID"        "$row" "VALID"
assert_contains "standalone row uid surfaced"        "$row" "STANDALONE-UUID"
assert_contains "standalone row in crypttab NO"      "$row" "NO"
assert_contains "standalone row uses '-' mapping name" "$row" "-"
assert_not_contains "non-LUKS partition sda2 is not listed" "$row" "sda2"

# ---------------------------------------------------------------------------
# Scenario 8 (inspect_luks branches via main): two crypttab path entries, one
# valid LUKS block device (VALID) and one non-LUKS block device (INVALID).
# ---------------------------------------------------------------------------
begin
printf 'valid\t/dev/sda1\t-\t-\nbroken\t/dev/sda2\t-\t-\n' > "$CT"
printf '/dev/sda1\tUUID-V\n' > "$MAP"     # sda2 absent => luksDump fails
stub_devices /dev/sda1 /dev/sda2
run
assert_eq "main exits 0" 0 "$rc"
assert_eq "two rows (valid + broken)" 2 "$(count_rows "$out")"
rows=$(data_rows "$out")
assert_contains "valid entry header VALID"   "$rows" "VALID"
assert_contains "valid entry uuid surfaced"  "$rows" "UUID-V"
assert_contains "broken entry header INVALID" "$rows" "INVALID"

# ---------------------------------------------------------------------------
# Scenario 9: an OPEN mapping reported by dmsetup shows OPENED status.
# ---------------------------------------------------------------------------
begin
printf 'mycrypt\tUUID=ABC-123\t-\t-\n' > "$CT"
printf 'mycrypt\n' > "$DM"                      # dmsetup reports mycrypt as open
printf '/dev/disk/by-uuid/ABC-123\t/dev/sda1\n' > "$RL"
printf '/dev/disk/by-uuid/ABC-123\tABC-123\n/dev/sda1\tABC-123\n' > "$MAP"
stub_devices /dev/disk/by-uuid/ABC-123
run
assert_eq "exactly one table row" 1 "$(count_rows "$out")"
row=$(data_rows "$out")
assert_contains "open mapping shows OPENED" "$row" "OPENED"
assert_contains "open mapping row still names mycrypt" "$row" "mycrypt"
assert_contains "open mapping resolves device path via readlink" "$row" "/dev/sda1"

# ---------------------------------------------------------------------------
# Scenario 10 (execution path): running the script as a real process exercises
# the BASH_SOURCE guard + shebang entry (not just source+main). Same offline
# UUID expectation as scenario 1.
# ---------------------------------------------------------------------------
begin
printf 'diskcrypt\tUUID=zzz-999\t-\t-\n' > "$CT"
out=$(bash "$ROOT_DIR/luksList.sh" 2>"$FIX/err"); rc=$?
assert_eq "executed script exits 0" 0 "$rc"
assert_eq "exactly one table row (subprocess)" 1 "$(count_rows "$out")"
row=$(data_rows "$out")
assert_contains "subprocess offline UUID surfaced" "$row" "zzz-999"
assert_contains "subprocess row OFFLINE" "$row" "OFFLINE"
assert_not_contains "subprocess row device path is '-' (not the UUID spec)" "$row" "UUID=zzz-999"

# ---------------------------------------------------------------------------
# Scenario 11 (BUG REGRESSION): a standalone LUKS partition opened under a
# CUSTOM mapper name that does NOT embed the partition's UUID (e.g. "cryptroot"
# - the usual case for a root LUKS container unlocked by the initramfs, which
# is typically NOT in /etc/crypttab) must be listed as OPENED under that name.
# The old UUID-substring matcher misses it, so the partition is wrongly shown
# CLOSED with mapping name "-".
# ---------------------------------------------------------------------------
begin
printf '/dev/sda2\tROOT-UUID-7\n' > "$MAP"                 # scan: /dev/sda2 is LUKS, UUID=...
printf 'sda2\tpart\n' > "$LSBLK"
printf 'cryptroot\n' > "$DM"                                # open mapper = "cryptroot" (no UUID in name)
printf 'cryptroot\t/dev/sda2\n' > "$FIX/status.map"        # cryptsetup status cryptroot -> backing dev
export CRYPTSETUP_STATUS="$FIX/status.map"
stub_devices /dev/sda2
run
assert_eq "main exits 0" 0 "$rc"
row=$(data_rows "$out")
assert_contains    "custom-named open device shows mapping name" "$row" "cryptroot"
assert_contains    "custom-named open device is OPENED"          "$row" "OPENED"
assert_contains    "custom-named open device header VALID"       "$row" "VALID"
assert_contains    "custom-named open device uuid surfaced"      "$row" "ROOT-UUID-7"
assert_not_contains "custom-named open device is not CLOSED"      "$row" "CLOSED"

rm -rf "$FIX"
finish
