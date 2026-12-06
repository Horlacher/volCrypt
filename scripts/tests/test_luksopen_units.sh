#!/usr/bin/env bash
# tests/test_luksopen_units.sh - unit + integration tests for luksOpen.
#
# luksOpen (like luksList/luksInspect) is sourceable: its main() is guarded by
# BASH_SOURCE, so we source it once and call functions / main() directly. The
# privileged externals (id -> root, cryptsetup -> records calls, dmsetup) are
# mocked via lib.sh's prepare_mock_dir; device/crypttab presence is faked with
# CRYPTTAB + a fixture file so no root or real devices are needed.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

FIX=$(mktemp -d)
CT="$FIX/crypttab"; CALLS="$FIX/cryptsetup.calls"
DM="$FIX/dmsetup.open"
# CRYPTTAB must be exported BEFORE sourcing so luksOpen's CRYPT_FILE picks it up.
export CRYPTTAB="$CT" CRYPTSETUP_CALLS="$CALLS" DMSETUP_OPEN="$DM"
: > "$CT"; : > "$CALLS"; : > "$DM"
source "$ROOT_DIR/luksOpen.sh" || { ng "source luksOpen" "source failed"; finish; }
set +eu            # luksOpen enables -euo; release errexit/nounset for asserts
ok "source luksOpen (guarded main)"

prepare_mock_dir "$FIX"
export PATH="$FIX/bin:$ORIG_PATH"

# Reset per-scenario fixtures. CALLS is emptied so each assertion sees only the
# cryptsetup calls from the current scenario.
begin() { : >"$CT"; : >"$CALLS"; : >"$DM"; }

calls() { cat "$CALLS"; }

# --- privilege: non-root is refused (uses the REAL, non-root id) ---------
err=$(PATH="$ORIG_PATH" bash "$ROOT_DIR/luksOpen.sh" 2>&1 1>/dev/null); nrc=$?
assert_exit_eq "non-root luksOpen exits 1" 1 "$nrc"
assert_contains "non-root luksOpen reports root requirement" "$err" "root"

# --- open_device: keyfile + crypttab options ------------------------------
begin
printf 'mycrypt\t/dev/sda1\t/etc/luks-keys/mycrypt\tdiscard,key-slot=0,timeout=5,noauto,nofail\n' > "$CT"
out=$(open_device mycrypt 2>&1); rc=$?
assert_eq "open_device with keyfile exits 0" 0 "$rc"
assert_contains "open_device announces mapping + device" "$out" "Opening LUKS device: mycrypt (/dev/sda1)"
assert_contains "open_device records luksOpen subcommand" "$(calls)" "luksOpen"
assert_contains "open_device uses --key-file=<keyfile>" "$(calls)" "--key-file=/etc/luks-keys/mycrypt"
assert_contains "open_device passes device then mapping" "$(calls)" "luksOpen /dev/sda1 mycrypt"
assert_contains "open_device translates discard" "$(calls)" "--allow-discards"
assert_contains "open_device translates key-slot" "$(calls)" "--key-slot=0"
assert_contains "open_device translates timeout" "$(calls)" "--timeout=5"
assert_not_contains "open_device ignores systemd-only noauto" "$(calls)" "noauto"
assert_not_contains "open_device ignores systemd-only nofail" "$(calls)" "nofail"
assert_not_contains "open_device does not leak keyfile path into options" "$(calls)" "/etc/luks-keys/mycrypt discard" # sanity: no duplication

# --- open_device: legacy whitespace options and raw cryptsetup flags -----
begin
printf 'legacy\t/dev/sdd1\t-\t--allow-discards --readonly\n' > "$CT"
out=$(open_device legacy 2>&1); rc=$?
assert_eq "open_device legacy raw flags exits 0" 0 "$rc"
assert_contains "legacy raw flag is passed through" "$(calls)" "--allow-discards"
assert_contains "legacy raw readonly is passed through" "$(calls)" "--readonly"

# --- open_device: readonly spelling variants -----------------------------
begin
printf 'ro\t/dev/sde1\t-\tread-only\n' > "$CT"
open_device ro >/dev/null 2>&1
assert_contains "read-only is translated to --readonly" "$(calls)" "--readonly"

# --- open_device: header and keyfile options -----------------------------
begin
printf 'hdr\t/dev/sdg1\t-\theader=/etc/luks/header,keyfile-size=32,keyfile-offset=16\n' > "$CT"
open_device hdr >/dev/null 2>&1
assert_contains "header is translated" "$(calls)" "--header=/etc/luks/header"
assert_contains "keyfile-size is translated" "$(calls)" "--keyfile-size=32"
assert_contains "keyfile-offset is translated" "$(calls)" "--keyfile-offset=16"

# --- open_device: systemd-only options are ignored -----------------------
begin
printf 'sysd\t/dev/sdh1\t-\tluks,noauto,nofail,noearly,x-systemd.device-timeout=5,password-cache=no\n' > "$CT"
open_device sysd >/dev/null 2>&1
assert_not_contains "noauto is not passed to cryptsetup" "$(calls)" "noauto"
assert_not_contains "nofail is not passed to cryptsetup" "$(calls)" "nofail"
assert_not_contains "noearly is not passed to cryptsetup" "$(calls)" "noearly"
assert_not_contains "x-systemd options are not passed to cryptsetup" "$(calls)" "x-systemd"
assert_not_contains "password-cache is not passed to cryptsetup" "$(calls)" "password-cache"

# --- open_device: unknown options warn and are ignored -------------------
begin
printf 'unknown\t/dev/sdi1\t-\tbogus-option\n' > "$CT"
out=$(open_device unknown 2>&1); rc=$?
assert_eq "unknown option exits 0" 0 "$rc"
assert_contains "unknown option is reported" "$out" "ignoring unsupported crypttab option: bogus-option"
assert_not_contains "unknown option is not passed to cryptsetup" "$(calls)" "bogus-option"

# --- open_device: no keyfile (keyfile "-") -------------------------------
begin
printf 'plain\t/dev/sdb1\t-\n' > "$CT"
out=$(open_device plain 2>&1); rc=$?
assert_eq "open_device no-keyfile exits 0" 0 "$rc"
assert_contains "no-keyfile announces device" "$out" "Opening LUKS device: plain (/dev/sdb1)"
assert_contains "no-keyfile records plain luksOpen" "$(calls)" "luksOpen /dev/sdb1 plain"
assert_not_contains "no-keyfile omits --key-file" "$(calls)" "--key-file"

# --- open_device: no keyfile (keyfile "none") ----------------------------
begin
printf 'nocryptkey\t/dev/sdc1\tnone\n' > "$CT"
out=$(open_device nocryptkey 2>&1); rc=$?
assert_eq "open_device 'none' keyfile exits 0" 0 "$rc"
assert_contains "none-keyfile records plain luksOpen" "$(calls)" "luksOpen /dev/sdc1 nocryptkey"
assert_not_contains "none-keyfile omits --key-file" "$(calls)" "--key-file"

# --- main: valid mapping argument dispatches to open_device --------------
begin
printf 'mycrypt\t/dev/sda1\t/etc/luks-keys/mycrypt\tnoearly\n' > "$CT"
out=$(main mycrypt 2>&1); rc=$?
assert_eq "main <name> exits 0" 0 "$rc"
assert_contains "main <name> opens the right device/mapping" "$(calls)" "luksOpen /dev/sda1 mycrypt"
assert_contains "main <name> passes --key-file" "$(calls)" "--key-file=/etc/luks-keys/mycrypt"

# --- main: name not in crypttab -> error, no cryptsetup call -------------
begin
printf 'mycrypt\t/dev/sda1\t/etc/luks-keys/mycrypt\n' > "$CT"
out=$(main nope 2>&1); rc=$?
assert_exit_eq "main <missing> exits 1" 1 "$rc"
assert_contains "main <missing> reports not found" "$out" "not found in"
assert_eq "main <missing> makes no cryptsetup call" "" "$(calls)"

# --- main: word-boundary (no substring match) ---------------------------
# crypttab has "mycrypt"; querying "my" must NOT match (\\b after "my").
begin
printf 'mycrypt\t/dev/sda1\t/etc/luks-keys/mycrypt\n' > "$CT"
out=$(main my 2>&1); rc=$?
assert_exit_eq "main 'my' does not substring-match 'mycrypt'" 1 "$rc"
assert_contains "main 'my' reports not found" "$out" "not found in"

# --- show_all_devices: lists crypttab entries, marks opened ones ---------
begin
printf 'mycrypt\t/dev/sda1\t-\nothercrypt\t/dev/sdb2\t-\n' > "$CT"
printf 'mycrypt\n' > "$DM"
out=$(show_all_devices 2>&1); rc=$?
assert_eq "show_all_devices exits 0" 0 "$rc"
assert_contains "show_all_devices prints header" "$out" "=== Available LUKS Devices"
assert_contains "show_all_devices marks opened mapping" "$out" "mycrypt -> /dev/sda1 (Opened)"
assert_contains "show_all_devices shows closed mapping without marker" "$out" "othercrypt -> /dev/sdb2"
assert_not_contains "closed mapping is not marked Opened" "$out" "othercrypt (Opened)"

# --- main no-args: empty crypttab -> bail before the picker -------------
begin
out=$(main </dev/null 2>&1); rc=$?
assert_exit_eq "main empty crypttab exits 1" 1 "$rc"
assert_contains "main empty crypttab reports no devices" "$out" "No LUKS devices found"

# --- main no-args: all opened -> bail before the picker -----------------
begin
printf 'mycrypt\t/dev/sda1\t-\nothercrypt\t/dev/sdb2\t-\n' > "$CT"
printf 'mycrypt\nothercrypt\n' > "$DM"
out=$(main </dev/null 2>&1); rc=$?
assert_exit_eq "main all-opened exits 1" 1 "$rc"
assert_contains "main all-opened reports already opened" "$out" "already opened"

# --- main no-args: interactive select opens the chosen (first) mapping ----
begin
printf 'alpha\t/dev/sda1\t-\nbeta\t/dev/sdb1\t-\n' > "$CT"
# neither is opened -> both appear in the picker; "1" selects "alpha"
out=$(main <<< '1' 2>&1); rc=$?
assert_eq "main select exits 0" 0 "$rc"
assert_contains "main select opens the first mapping" "$(calls)" "luksOpen /dev/sda1 alpha"
assert_not_contains "main select does not open the second mapping" "$(calls)" " /dev/sdb1 beta"

# --- main: device arg, no crypttab entry -> inform + ask passphrase + open ---
# A device spec that isn't a crypttab mapping falls back to a manual unlock:
# the script reports the missing entry, asks for the passphrase, and opens with
# a derived mapper name, passing the passphrase on stdin (--key-file=-) rather
# than writing it to a temporary file on disk.
begin
printf 'other\t/dev/sda1\t-\n' > "$CT"   # an entry exists, but not for /dev/sdb1
export CRYPTSETUP_STDIN_OUT="$FIX/cryptsetup.stdin"
out=$(main /dev/sdb1 <<< 's3cret' 2>&1); rc=$?
assert_eq "main <device> no crypttab entry exits 0" 0 "$rc"
assert_contains "main <device> reports no crypttab entry" "$out" "No entry for '/dev/sdb1'"
assert_contains "main <device> asks for the passphrase" "$out" "Enter passphrase"
assert_contains "main <device> announces manual open" "$out" "manually"
assert_contains "main <device> derives mapper from basename" "$(calls)" "luksOpen /dev/sdb1 sdb1"
assert_contains "main <device> passes passphrase via stdin keyfile" "$(calls)" "--key-file=-"
assert_eq "main <device> delivers passphrase on stdin" "s3cret" "$(cat "$CRYPTSETUP_STDIN_OUT")"
assert_not_contains "main <device> does not leak crypttab keyfile" "$(calls)" "/etc/luks-keys"
unset CRYPTSETUP_STDIN_OUT

# --- main: device arg, empty passphrase -> error, no cryptsetup call --------
begin
out=$(main /dev/sdb1 <<< '' 2>&1); rc=$?
assert_exit_eq "main <device> empty passphrase exits 1" 1 "$rc"
assert_contains "main <device> empty passphrase reports error" "$out" "must not be empty"
assert_eq "main <device> empty passphrase makes no cryptsetup call" "" "$(calls)"

# --- main: device arg with UUID= specifier resolves to a node + basename mapper
begin
printf 'mycrypt\t/dev/sda1\t-\n' > "$CT"
export READLINK_MAP="$FIX/readlink.map"
printf '/dev/disk/by-uuid/abc\t/dev/sdc2\n' > "$READLINK_MAP"
out=$(main /dev/disk/by-uuid/abc <<< 'pw' 2>&1); rc=$?
assert_eq "main <UUID-device> resolves+opens exits 0" 0 "$rc"
assert_contains "main <UUID-device> calls luksOpen with resolved device+name" "$(calls)" "luksOpen /dev/sdc2 sdc2"
unset READLINK_MAP

rm -rf "$FIX"
finish
