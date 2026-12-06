# tests/test_luksstatus_extra.bats — additional luksInspect coverage (bats).
#
# The TAP suite (tests/test_luksstatus_units.sh) covers _dump_get, luks_inspect's
# VALID/INVALID/N/A + Label/UUID/Version, and the three pinned regressions. These
# bats tests close remaining gaps, with bats' per-test isolation (fresh temp dir,
# fresh PATH, fresh fixtures):
#
#   * LUKS header detail fields (Cipher / Key size / PBKDF / key slots) for both
#     LUKS2 and LUKS1 — previously only Version/UUID/Label were asserted.
#   * OFFLINE rendering: a crypttab entry whose device is absent renders State
#     OFFLINE and skips the header / backing-device / filesystem sections.
#   * The no-argument "all mappings in $CRYPT_FILE" main path (exercised as a
#     real subprocess, so the shebang + BASH_SOURCE guard are covered): it prints
#     the title, one row per mapping, and the Legend.
#
# Mocks are declared per-test in setup() (id->root, dmsetup->empty,
# cryptsetup->luksDump returns $DUMP_FILE). They're tiny and self-contained, so
# these tests don't depend on tests/lib.sh's TAP helpers.
#
# NOTE: this is a .bats file (bats @test syntax), which shellcheck 0.11 can't
# parse (it errors on @test), so it's intentionally excluded from
# tests/test_shellcheck.sh — the bash tests it complements are linted there.

# Capture the clean system PATH once, before any mock touches $PATH, so mocks
# never leak between tests (bats reuses one shell process across tests).
if [ -z "${SYS_PATH:-}" ]; then export SYS_PATH="$PATH"; fi

setup() {
    FIX="$(mktemp -d)"
    BIN="$FIX/bin"
    mkdir -p "$BIN"

    # id -> always root (bypasses luksInspect's privilege gate in subprocess tests)
    printf '#!/usr/bin/env bash\necho 0\n' > "$BIN/id"
    chmod +x "$BIN/id"

    # dmsetup -> no open mappers (empty); keeps closed/standalone detection clean
    printf '#!/usr/bin/env bash\n' > "$BIN/dmsetup"
    chmod +x "$BIN/dmsetup"

    # cryptsetup mock: luksDump prints $DUMP_FILE (the header fixture); other
    # subcommands are no-ops (status/config/luksUUID exit 0 with no output).
    cat > "$BIN/cryptsetup" <<'MOCK'
#!/usr/bin/env bash
case "${1:-}" in
  luksDump)
    if [ -n "${DUMP_FILE:-}" ]; then cat "$DUMP_FILE" 2>/dev/null; fi
    exit 0
    ;;
esac
exit 0
MOCK
    chmod +x "$BIN/cryptsetup"

    # findfs mock: resolve a crypttab UUID=/LABEL= specifier (the exact syntax
    # luksInspect's resolve_device feeds it) from $FINDFS_MAP (<spec>\t<device>);
    # exit 1 when unmapped, like real findfs. Default map is empty.
    cat > "$BIN/findfs" <<'MOCK'
#!/usr/bin/env bash
case "${1:-}" in
  UUID=*|LABEL=*)
    out=$(awk -v s="$1" -F'\t' '$1==s{print $2;exit}' "${FINDFS_MAP:-/dev/null}")
    [ -n "$out" ] && { printf '%s\n' "$out"; exit 0; }
    ;;
esac
exit 1
MOCK
    chmod +x "$BIN/findfs"

    # Per-test crypttab + dump fixture. CRYPTTAB must be exported BEFORE sourcing
    # luksInspect, which captures CRYPT_FILE="${CRYPTTAB:-/etc/crypttab}" at source.
    : > "$FIX/ct"
    export CRYPTTAB="$FIX/ct"
    rm -f "$FIX/dump"
    export DUMP_FILE="$FIX/dump"
    rm -f "$FIX/findfs.map"
    export FINDFS_MAP="$FIX/findfs.map"

    # Restore a clean PATH, then layer mocks on top.
    PATH="$SYS_PATH"
    export PATH="$BIN:$SYS_PATH"

    # Source luksInspect fresh (main() is guarded by BASH_SOURCE so it doesn't run).
    # It enables `set -euo pipefail`; release nounset + pipefail (the scripts' own
    # -u/pipefail trip on unset vars / pipes we don't care about here). We KEEP
    # errexit (-e): bats reports a test as failed when a command returns non-zero,
    # so a failing `[ ]` / `[[ ]]` assertion aborts the test. Releasing -e would
    # silently swallow assertion failures.
    source "$BATS_TEST_DIRNAME/../luksInspect.sh"
    set +u
    set +o pipefail

    ROOT_DIR="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
}

teardown() {
    rm -rf "$FIX"
}

# Write a LUKS header dump to $DUMP_FILE so the cryptsetup mock returns it.
_dump() {
    printf '%s\n' "$1" > "$DUMP_FILE"
}

# --- LUKS2 detail fields ----------------------------------------------------
@test "luks_inspect exposes LUKS2 header detail fields" {
    _dump 'LUKS2 header:
  Version:        2
  UUID:           uuid-2-42
  Label:          l2-label
  Subsystem:      crypt
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id
  Time cost:      4
  Memory:         1048576
  Threads:        4
  Keyslots:
    0: luks2
    1: luks2'
    luks_inspect "$DUMP_FILE"
    [ "$LUKS_VALID" = "VALID" ]
    [ "$LUKS_VER" = "2" ]
    [ "$LUKS_UUID" = "uuid-2-42" ]
    [ "$LUKS_LABEL" = "l2-label" ]
    [ "$LUKS_CIPHER" = "aes-xts-plain64" ]
    [ "$LUKS_KEYBITS" = "256 bits" ]
    [ "$LUKS_PBKDF" = "argon2id (time cost 4, memory 1048576, threads 4)" ]
    [ "$LUKS_KEYSLOTS" -eq 2 ]
    [ "$LUKS_KEYSLOTLIST" = "0,1" ]
}

# --- LUKS1 detail fields ----------------------------------------------------
@test "luks_inspect exposes LUKS1 header detail fields" {
    _dump 'LUKS1 header:
  Version:        1
  UUID:           uuid-1-42
  Label:          dump-one-label
  Cipher name:    aes
  Cipher mode:    xts-plain64
  MK bits:        256
  Hash spec:      sha512
  MK iterations:  1000
Key Slot 0: ENABLED
Key Slot 1: ENABLED'
    luks_inspect "$DUMP_FILE"
    [ "$LUKS_VALID" = "VALID" ]
    [ "$LUKS_VER" = "1" ]
    [ "$LUKS_UUID" = "uuid-1-42" ]
    [ "$LUKS_LABEL" = "dump-one-label" ]
    [ "$LUKS_CIPHER" = "aes-xts-plain64" ]
    [ "$LUKS_KEYBITS" = "256 bits" ]
    [ "$LUKS_PBKDF" = "pbkdf2-sha512, 1000 iterations" ]
    [ "$LUKS_KEYSLOTS" -eq 2 ]
    [ "$LUKS_KEYSLOTLIST" = "0,1" ]
}

# --- OFFLINE rendering ------------------------------------------------------
@test "OFFLINE crypttab entry skips header detail and reports OFFLINE" {
    # Device path absent on this host: real [ -e ] / [ -b ] are false, so the
    # entry is OFFLINE and show_status returns before probing the header.
    printf 'missing /dev/never-here-xyz - -\n' > "$FIX/ct"
    out="$(show_status missing 2>&1)"
    [[ "$out" == *"State"* ]]
    [[ "$out" == *"OFFLINE"* ]]
    [[ "$out" == *"/dev/never-here-xyz"* ]]
    # Header / backing-device / filesystem sections must be absent (OFFLINE
    # returns early). A present string would make `[[ ]]` return 1 -> fail the
    # test under errexit, so guard with `if`.
    if [[ "$out" == *"LUKS header"* ]]; then false; fi
    if [[ "$out" == *"Backing device"* ]]; then false; fi
}

# --- no-arg main path (real subprocess) -------------------------------------
@test "no-arg main lists every crypttab mapping and prints the Legend" {
    printf 'alpha /dev/absent-a - -\nbeta /dev/absent-b - -\n' > "$FIX/ct"
    run bash "$ROOT_DIR/luksInspect.sh"
    [ "$status" -eq 0 ]
    [[ "$output" == *"LUKS status: all mappings"* ]]
    [[ "$output" == *"Legend"* ]]
    [[ "$output" == *"Mapping: alpha"* ]]
    [[ "$output" == *"Mapping: beta"* ]]
}

# --- UUID= crypttab specifier resolution (the "no output" regression) -------
# A crypttab device field of "UUID=<uuid>" (the /dev-independent layout) used to
# be passed to path_exists/is_block_device/cryptsetup luksDump as a literal
# token, so the mapping read as OFFLINE and the LUKS header panel was never
# rendered. With resolve_device(), the specifier is resolved to its container
# and the full header detail renders for a closed (locked) device.
@test "UUID= crypttab device resolves and renders the full LUKS2 header panel" {
    # A regular file stands in for the container: is_regular_file is accepted by
    # luks_inspect's gate, and lsblk is never invoked on a non-block device, so
    # host lsblk quirks don't pollute the assertions.
    : > "$FIX/devfile"
    printf 'luks-root UUID=uuid-2-42 - -\n' > "$FIX/ct"
    printf 'UUID=uuid-2-42\t%s\n' "$FIX/devfile" > "$FIX/findfs.map"

    _dump 'LUKS2 header:
  Version:        2
  UUID:           uuid-2-42
  Label:          l2-label
  Subsystem:      crypt
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id
  Time cost:      4
  Memory:         1048576
  Threads:        4
  Keyslots:
    0: luks2
    1: luks2'

    out="$(show_status luks-root 2>&1)"
    [[ "$out" == *"$FIX/devfile"* ]]
    [[ "$out" == *"State"* && "$out" == *"CLOSED"* ]]
    [[ "$out" == *"Device exists"* && "$out" == *"yes"* ]]
    [[ "$out" == *"LUKS header"* ]]
    [[ "$out" == *"VALID"* ]]
    [[ "$out" == *"Version"* && "$out" == *"2"* ]]
    [[ "$out" == *"aes-xts-plain64"* ]]
    [[ "$out" == *"256 bits"* ]]
    [[ "$out" == *"argon2id"* ]]
    [[ "$out" == *"Key slots in use"* ]]
    [[ "$out" == *"l2-label"* ]]
    # The raw UUID= token must not leak into the output (Device row resolved).
    if [[ "$out" == *"UUID=uuid-2-42"* ]]; then false; fi
}

# --- show_status survives failing lsblk under set -euo pipefail --------------
# Regression for the "no output" bug: under `set -euo pipefail`, a failing
# lsblk inside _blk's `lsblk | tr` pipe makes the pipeline non-zero, and since
# _blk is called in command substitutions inside _probe_backing_device — which
# runs BEFORE _render_panel — the whole script aborts with no output. The `||
# true` guard in _blk prevents that; this test re-enables pipefail (setup()
# released it) so the regression would actually abort the test under set -e.
@test "show_status survives failing lsblk under set -euo pipefail" {
    # Override is_block_device -> always true so _probe_backing_device calls _blk.
    is_block_device() { return 0; }

    # Failing lsblk mock (exit 2, like a broken/missing lsblk on this box).
    printf '#!/usr/bin/env bash\nexit 2\n' > "$BIN/lsblk"
    chmod +x "$BIN/lsblk"

    # Re-enable pipefail — _blk's `lsblk | tr` pipe needs it to simulate the
    # real `set -euo pipefail` crash path.
    set -o pipefail

    # Crypttab + dump fixture: a closed (locked) LUKS2 container that IS
    # present (device file exists), so show_status reaches _probe_backing_device.
    : > "$FIX/devfile"
    printf 'luks-root UUID=uuid-2-42 - -\n' > "$FIX/ct"
    printf 'UUID=uuid-2-42\t%s\n' "$FIX/devfile" > "$FIX/findfs.map"
    _dump 'LUKS2 header:
  Version:        2
  UUID:           uuid-2-42
  Label:          crash-test-label
  Cipher:         aes-xts-plain64
  Cipher key:     256 bits
  PBKDF:          argon2id'

    out="$(show_status luks-root 2>&1)"
    # Must NOT crash: the LUKS header panel (independent of lsblk) is rendered.
    [[ "$out" == *"$FIX/devfile"* ]]
    [[ "$out" == *"State"* && "$out" == *"CLOSED"* ]]
    [[ "$out" == *"LUKS header"* ]]
    [[ "$out" == *"VALID"* ]]
    [[ "$out" == *"Version"* && "$out" == *"2"* ]]
    [[ "$out" == *"crash-test-label"* ]]
    [[ "$out" == *"aes-xts-plain64"* ]]
    [[ "$out" == *"256 bits"* ]]
}
