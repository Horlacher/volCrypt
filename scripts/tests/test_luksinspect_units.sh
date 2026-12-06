#!/usr/bin/env bash
# tests/test_luksstatus_units.sh - unit + integration tests for luksInspect.
#
# These pin the three reported regressions:
#   * Bug 1: LUKS label hidden for closed/locked containers (header never probed)
#   * Bug 2: false OFFLINE/CLOSED for a device-path arg on an unlocked disk
#   * Bug 3: a device-path arg prints /dev/mapper/<name> instead of the backing device
#   * plus the new LUKS "Label" field and GPT "Partition name" field.
#
# No root, no real block devices: luksInspect is sourced (its main() is guarded)
# and its raw [ -b ]/[ -e ]/[ -f ] checks are routed through overridable wrappers
# (is_block_device / is_regular_file / path_exists), so device presence is stubbed
# exactly like the luksList tests. The cryptsetup/lsblk/dmsetup/readlink mocks in
# lib.sh are driven by per-test fixture files. NOTE: those mocks are separate
# processes, so the CRYPTSETUP_* / DMSETUP_* / LSBLK_* fixtures must be `export`ed.
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
source "$ROOT_DIR/luksInspect.sh" || { ng "source luksInspect" "source failed"; finish; }
set +eu
ok "source luksInspect is side-effect free (main guarded)"

FIX=$(mktemp -d)
prepare_mock_dir "$FIX"
export PATH="$FIX/bin:$ORIG_PATH"

# Restore the real, non-stubbed is_mapper_present (tests override it to fake an
# open mapper node). luksInspect defines this at source time; we just rebind it.
real_is_mapper_present() { [ -b "/dev/mapper/$1" ]; }
is_mapper_present() { real_is_mapper_present "$1"; }

# build_device_index caches its result for the whole process; reset the cache and
# arrays between scenarios so each gets a clean mapper<->container resolution.
reset_index() {
    _index_built=0; dev_to_mapper=(); mapper_to_dev=()
    # uuid_to_dev is write-only by design (kept for parity with luksList), so
    # silence the "appears unused" warning in the reset too.
    # shellcheck disable=SC2034
    uuid_to_dev=()
}

# --- shared fixtures ----------------------------------------------------
CRYPTFILE="$FIX/crypttab"
: > "$CRYPTFILE"
export CRYPT_FILE="$CRYPTFILE"

LSBLK_F="$FIX/lsblk_fields"
printf '/dev/nvme0n1p2\tFSTYPE\tcrypto_LUKS\n' >  "$LSBLK_F"
printf '/dev/nvme0n1p2\tPARTNAME\trootpart\n'   >> "$LSBLK_F"
printf '/dev/mapper/luks-root\tFSTYPE\text4\n'  >> "$LSBLK_F"
printf '/dev/mapper/luks-root\tUUID\tfs-uuid\n' >> "$LSBLK_F"
printf '/dev/mapper/luks-root\tLABEL\trootfs\n' >> "$LSBLK_F"
export LSBLK_FIELDS="$LSBLK_F"

DUMP_L2="$FIX/dump.l2"        # LUKS2 dump WITH a Label
printf 'LUKS2 header:\n  Version:     2\n  UUID:          uuid-2-4-5\n  Label:         dump-two-label\n  Subsystem:     crypt\n' > "$DUMP_L2"
DUMP_L2_NOLABEL="$FIX/dump.l2.nolabel"  # LUKS2 dump WITHOUT a Label (exercises config fallback)
printf 'LUKS2 header:\n  Version:     2\n  UUID:          uuid-2-4-5\n  Subsystem:     crypt\n' > "$DUMP_L2_NOLABEL"
DUMP_L1="$FIX/dump.l1"        # LUKS1 dump WITH a Label
printf 'LUKS1 header:\n  Version:     1\n  UUID:          uuid-1-2-3\n  Label:         dump-one-label\n' > "$DUMP_L1"
LABELS_F="$FIX/labels"       # cryptsetup config --label-get fallback table
printf '/dev/nvme0n1p2\tconfig-label\n' > "$LABELS_F"

# --- _dump_get: the label/uuid parsing primitive (Bug 1 mechanism) -----
LUKSDUMP=$(<"$DUMP_L2")
assert_eq "_dump_get Label"            "dump-two-label" "$(_dump_get Label)"
assert_eq "_dump_get UUID"             "uuid-2-4-5"     "$(_dump_get UUID)"
assert_eq "_dump_get Version"          "2"              "$(_dump_get Version)"
LUKSDUMP=$(<"$DUMP_L1")
assert_eq "_dump_get Label (LUKS1)"    "dump-one-label" "$(_dump_get Label)"
assert_eq "_dump_get Version (LUKS1)"  "1"              "$(_dump_get Version)"
assert_eq "_dump_get missing field is empty" "" "$(_dump_get Nonexistent)"

# --- luks_inspect: VALID via the luksDump "Label:" line (Bug 1 mechanism) -
stub_devices /dev/sda1
export CRYPTSETUP_DUMP_FILE="$DUMP_L2"
unset  CRYPTSETUP_LABELS      # dump carries the label; config must NOT be used
luks_inspect /dev/sda1
assert_eq "inspect: block+LUKS => VALID"         "VALID"         "${LUKS_VALID:-}"
assert_eq "inspect: UUID from dump"               "uuid-2-4-5"    "${LUKS_UUID:-}"
assert_eq "inspect: Label read from dump"         "dump-two-label" "${LUKS_LABEL:-}"
assert_eq "inspect: Version parsed"               "2"             "${LUKS_VER:-}"
unset CRYPTSETUP_DUMP_FILE

# --- luks_inspect: VALID via `cryptsetup config --label-get` fallback ---
# (Used when luksDump does not print a Label line - typical for LUKS2 headers.)
stub_devices /dev/nvme0n1p2
export CRYPTSETUP_DUMP_FILE="$DUMP_L2_NOLABEL"
export CRYPTSETUP_LABELS="$LABELS_F"
luks_inspect /dev/nvme0n1p2
assert_eq "inspect: Label via config --label-get fallback" "config-label" "${LUKS_LABEL:-}"
assert_eq "inspect: still VALID with fallback label"         "VALID"       "${LUKS_VALID:-}"
unset CRYPTSETUP_DUMP_FILE CRYPTSETUP_LABELS

# --- luks_inspect: N/A for a non-block/non-file device --------------------
stub_devices   # present list empty -> is_block_device/is_regular_file always false
luks_inspect /dev/does_not_exist_xyz
assert_eq "inspect: non-block device => N/A" "N/A" "${LUKS_VALID:-}"

# --- luks_inspect: INVALID for a block device without a LUKS header --------
stub_devices /dev/sda2
unset CRYPTSETUP_DUMP_FILE          # luksDump falls back to the membership check...
printf '' > "$FIX/cryptsetup.map"
export CRYPTSETUP_MAP="$FIX/cryptsetup.map"   # ...on an empty map -> luksDump FAILS -> INVALID
luks_inspect /dev/sda2
assert_eq "inspect: non-LUKS block device => INVALID" "INVALID" "${LUKS_VALID:-}"
unset CRYPTSETUP_MAP

# --- wrappers are overridable (parity with luksList testability) ----------
stub_devices /dev/nvme0n1p2
is_block_device /dev/nvme0n1p2  && ok "stubbed is_block_device true for listed path" || ng "stubbed is_block_device true for listed path"
is_block_device /dev/other      && ng "is_block_device false for unlisted path"      || ok "is_block_device false for unlisted path"
reset_device_stubs
is_block_device /dev/nvme0n1p2  && ng "real [ -b ] false for absent node"            || ok "real is_block_device false for absent node"
is_regular_file "$0" && ok "is_regular_file detects a real file" || ng "is_regular_file detects a real file"

# --- resolve_device: crypttab specifiers (UUID=/LABEL=) -> real device node ---
# Without this, a "UUID=<u>" crypttab device reads as a missing path and the
# whole header panel is skipped (the reported "no output" regression). The findfs
# mock (tests/lib.sh, driven by $FINDFS_MAP) resolves the specifier here.
export FINDFS_MAP="$FIX/resolv.map"
printf 'UUID=u-1\t/dev/nvme0n1p2\n'  >  "$FIX/resolv.map"
printf 'LABEL=lab1\t/dev/nvme0n1p2\n' >> "$FIX/resolv.map"
assert_eq "resolve_device resolves UUID= via findfs"  "/dev/nvme0n1p2" "$(resolve_device "UUID=u-1")"
assert_eq "resolve_device resolves LABEL= via findfs" "/dev/nvme0n1p2" "$(resolve_device "LABEL=lab1")"
assert_eq "resolve_device keeps a literal /dev path"   "/dev/nvme0n1p2" "$(resolve_device "/dev/nvme0n1p2")"
assert_eq "resolve_device passes unknown tokens through" "nope" "$(resolve_device "nope")"
# An unresolvable UUID= must still return a non-empty token (never fail / emit
# nothing), so a missing device degrades to OFFLINE instead of aborting show_status.
ru=$(resolve_device "UUID=definitely-not-here")
[ -n "$ru" ] && ok "resolve_device returns non-empty for unresolvable UUID=" || ng "resolve_device returns non-empty for unresolvable UUID="
unset FINDFS_MAP

# --- _blk: set -e + pipefail must not kill the script when lsblk fails -------
# _blk() pipes lsblk | tr; under `set -euo pipefail` a failing lsblk (not
# installed, device vanished, etc.) makes the pipe non-zero, and since _blk is
# called in plain assignments (model=$(_blk ...)) inside _probe_backing_device
# -- which runs BEFORE _render_panel -- the whole script would abort with no
# output. The || true guard prevents that.
mkdir -p "$FIX/failbin"
printf '#!/usr/bin/env bash\nexit 2\n' > "$FIX/failbin/lsblk"
chmod +x "$FIX/failbin/lsblk"
( PATH="$FIX/failbin:$ORIG_PATH" _blk "/dev/test" MODEL 2>/dev/null ) \
    && ok "_blk exits 0 when lsblk fails (set -e + pipefail safe)" \
    || ng "_blk exits 0 when lsblk fails (set -e + pipefail safe)"
rm -rf "$FIX/failbin"

# --- _lsblk_lookup: JSON fallback for lsblk builds that ignore -o ------------
# On some Nix-built lsblk, `lsblk -rno NAME,UUID -d` ignores -o and dumps every
# column, so the text-mode awk finds no match. The JSON fallback
# (`lsblk --json`) should then resolve the UUID via the JSON output.
LSBLK_JSON_F="$FIX/lsblk_json_fields"
printf '/dev/nvme0n1p2\tFSTYPE\tcrypto_LUKS\n'  >  "$LSBLK_JSON_F"
printf '/dev/nvme0n1p2\tUUID\tjson-uuid-2-4-5\n' >> "$LSBLK_JSON_F"
printf '/dev/nvme0n1p2\tLABEL\tjsn-label\n'     >> "$LSBLK_JSON_F"
printf '/dev/nvme0n1p2\tPARTNAME\trootpart\n'   >> "$LSBLK_JSON_F"
ORIG_LSBLK_FIELDS="$LSBLK_FIELDS"
export LSBLK_FIELDS="$LSBLK_JSON_F"
assert_eq "_lsblk_lookup JSON fallback resolves UUID" "/dev/nvme0n1p2" "$(_lsblk_lookup 'UUID=json-uuid-2-4-5')"
assert_eq "_lsblk_lookup JSON fallback resolves LABEL" "/dev/nvme0n1p2" "$(_lsblk_lookup 'LABEL=jsn-label')"
# Restore the shared fixture so later show_status tests see the right lsblk data
export LSBLK_FIELDS="$ORIG_LSBLK_FIELDS"

# --- resolve_device: lowercase by-uuid dir in the readlink fallback ----------
# /dev/disk/by-uuid/ (lower-case) is what udev creates; the old code used
# by-UUID (upper-case from the crypttab token) which never matched.
# We unset FINDFS_MAP so the findfs mock exits 1, and blkid is absent from the
# mock bin dir, forcing the readlink fallback path. The readlink mock (tests/
# lib.sh, driven by $READLINK_MAP) maps the full lower-case path to a device.
export READLINK_MAP="$FIX/rl.map"
printf '/dev/disk/by-uuid/rl-uuid-123\t/dev/nvme0n1p2\n' > "$FIX/rl.map"
unset FINDFS_MAP
assert_eq "resolve_device readlink matches lowercase by-uuid" "/dev/nvme0n1p2" "$(resolve_device "UUID=rl-uuid-123")"
# Upper-case by-UUID must NOT match (old bug used by-UUID which would have
# matched an upper-case dir). With the fix the path is lower-case, so the
# unmapped upper-case token degrades gracefully to the raw crypttab token.
result=$(resolve_device "UUID=rl-uuid-upper")
assert_not_contains "resolve_device readlink does NOT use uppercase by-UUID" "$result" "/dev/nvme0n1p2"
unset READLINK_MAP

# =========================================================================
# show_status integration against the harness 2-device topology:
#   /dev/nvme0n1p2 <-> open mapper luks-root
#   /dev/nvme0n1p3 <-> open mapper luks-data
# (No real /dev nodes exist; device presence is stubbed.)
# =========================================================================

# --- Bug 1 + Bug-2: a CLOSED (locked) crypttab device still shows its header
#     and label, and is reported as CLOSED - not OFFLINE - when the device is
#     present but the mapper is not open. -------------------------------
reset_index
stub_devices /dev/nvme0n1p2
export CRYPTSETUP_DUMP_FILE="$DUMP_L2"
: > "$CRYPTFILE"; printf 'luks-root /dev/nvme0n1p2 - -\n' >> "$CRYPTFILE"
out=$(show_status "luks-root" 2>&1 || true)

assert_contains     "closed: real container device path shown"       "$out" "/dev/nvme0n1p2"
assert_no_match     "closed: Device field is not a mapper path"      "$out" 'Device +: /dev/mapper/'
assert_contains     "closed: LUKS label shown despite locked"        "$out" "dump-two-label"
assert_contains     "closed: LUKS header VALID"                       "$out" "VALID"
assert_contains     "closed: State is CLOSED"                         "$out" "CLOSED"
assert_not_contains "closed: NOT falsely OFFLINE"                     "$out" "OFFLINE"
unset CRYPTSETUP_DUMP_FILE

# --- Regression: a CLOSED crypttab device whose device field is a crypttab
#     "UUID=<uuid>" specifier (the /dev-independent layout) must be RESOLVED to
#     its container before probing - otherwise path_exists/is_block_device/
#     luksDump run against the literal "UUID=..." token, the mapping reads as
#     OFFLINE, and the whole LUKS header panel is skipped ("no output").
reset_index
stub_devices /dev/nvme0n1p2
export CRYPTSETUP_DUMP_FILE="$DUMP_L2"
export FINDFS_MAP="$FIX/resolv.map"                       # UUID=u-1 -> /dev/nvme0n1p2
: > "$CRYPTFILE"; printf 'luks-root UUID=u-1 - -\n' >> "$CRYPTFILE"
out=$(show_status "luks-root" 2>&1 || true)

assert_contains     "closed-uuid: Device row shows resolved container"      "$out" "/dev/nvme0n1p2"
assert_not_contains "closed-uuid: UUID= token does not leak into Device row" "$out" "UUID=u-1"
assert_contains     "closed-uuid: State is CLOSED"                          "$out" "CLOSED"
assert_not_contains "closed-uuid: NOT falsely OFFLINE"                      "$out" "OFFLINE"
assert_contains     "closed-uuid: LUKS header section rendered"            "$out" "LUKS header"
assert_contains     "closed-uuid: header VALID"                             "$out" "VALID"
assert_contains     "closed-uuid: label shown despite locked"               "$out" "dump-two-label"
assert_contains     "closed-uuid: UUID field shown"                         "$out" "uuid-2-4-5"
assert_contains     "closed-uuid: Version field shown"                      "$out" "Version"
unset CRYPTSETUP_DUMP_FILE FINDFS_MAP

# --- Bug 3 + Bug 2 + partition name: an OPEN non-crypttab mapper reached by
#     /dev/mapper/<name> device path shows the real backing device (not the
#     mapper path), the LUKS label, OPENED state, and the GPT partition name -
reset_index
stub_devices /dev/nvme0n1p2
export CRYPTSETUP_DUMP_FILE="$DUMP_L2"
printf 'luks-root\n' > "$FIX/dmsetup.open"; export DMSETUP_OPEN="$FIX/dmsetup.open"
printf 'luks-root\t/dev/nvme0n1p2\n' > "$FIX/status.map"; export CRYPTSETUP_STATUS="$FIX/status.map"
: > "$CRYPTFILE"                      # empty crypttab -> mapping is unmanaged
is_mapper_present() { [ "$1" = "luks-root" ]; }   # simulate the live mapper node
out=$(show_status "luks-root" "/dev/mapper/luks-root" 2>&1 || true)

assert_contains     "open: open mapping detected as OPENED"          "$out" "OPENED"
assert_no_match     "open: not OFFLINE"                              "$out" 'OFFLINE'
assert_no_match     "open: Device field is the real backing device"  "$out" 'Device +: /dev/mapper/'
assert_contains     "open: header line shows backing device"         "$out" "Device: /dev/nvme0n1p2"
assert_contains     "open: LUKS label shown"                        "$out" "dump-two-label"
assert_contains     "open: GPT partition name shown"                "$out" "Partition name"
assert_contains     "open: partition name value present"            "$out" "rootpart"
assert_contains     "open: live mapper still reported"              "$out" "Mapper"
assert_match        "open: mapper line is the live mapper path"     "$out" 'Mapper +: /dev/mapper/luks-root'
is_mapper_present() { real_is_mapper_present "$1"; }
unset CRYPTSETUP_DUMP_FILE DMSETUP_OPEN CRYPTSETUP_STATUS

# --- Bug 2 (crypttab-by-UUID entry, unlocked): queried by the container device
#     path. The crypttab name is "luks-root" (not the basename "nvme0n1p2"), so
#     name lookup misses and the path is resolved through cryptsetup status -
#     reporting OPENED + real device + label instead of a false OFFLINE/CLOSED.
reset_index
stub_devices /dev/nvme0n1p2
export CRYPTSETUP_DUMP_FILE="$DUMP_L2"
printf 'luks-root\n' > "$FIX/dmsetup.open"; export DMSETUP_OPEN="$FIX/dmsetup.open"
export CRYPTSETUP_STATUS="$FIX/status.map"
: > "$CRYPTFILE"; printf 'luks-root UUID=b7b3-4f9a - -\n' >> "$CRYPTFILE"
is_mapper_present() { [ "$1" = "luks-root" ]; }
out=$(show_status "nvme0n1p2" "/dev/nvme0n1p2" 2>&1 || true)

assert_contains     "by-uuid device path: OPENED, not false-locked"   "$out" "OPENED"
assert_no_match     "by-uuid device path: not OFFLINE"               "$out" 'OFFLINE'
assert_contains     "by-uuid device path: backing device shown"       "$out" "/dev/nvme0n1p2"
assert_contains     "by-uuid device path: LUKS label shown"           "$out" "dump-two-label"
is_mapper_present() { real_is_mapper_present "$1"; }
unset CRYPTSETUP_DUMP_FILE DMSETUP_OPEN CRYPTSETUP_STATUS

rm -rf "$FIX"
finish
