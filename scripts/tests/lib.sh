# shellcheck shell=bash
# tests/lib.sh - minimal TAP-ish helpers + mock scaffolding for luks-utils tests.
# Vendored (no bats/shellcheck required): every test file does `source lib.sh`.
# Sourced, NOT executed, so defining functions/vars here does not run tests.

# Resolve project root from this file's location (tests/ -> repo root).
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export ROOT_DIR
ROOT_DIR="$(cd "$LIB_DIR/.." && pwd)"

# Bash interpreter in this environment (Nix: no /bin/bash, no /usr/bin/env).
# Mock scripts use this path as their shebang so they actually execute.
BASH_BIN="${BASH_BIN:-$(command -v bash)}"
export ORIG_PATH="$PATH"

# --- TAP-style counters -------------------------------------------------
T_COUNT=0; T_PASS=0; T_FAIL=0
# A CSI sequence (ESC [ - the start of any ANSI color escape). Stored as a single
# literal so assert_no_color can grep for it; writing "$ESC[" makes shellcheck
# misread $ESC as array indexing (SC1087).
CSI=$'\x1b['

ok()   { T_COUNT=$((T_COUNT+1)); T_PASS=$((T_PASS+1)); printf 'ok %d - %s\n' "$T_COUNT" "$1"; }
ng()   { T_COUNT=$((T_COUNT+1)); T_FAIL=$((T_FAIL+1));
        printf 'not ok %d - %s\n' "$T_COUNT" "$1";
        [ -n "${2:-}" ] && printf '  ---\n  message: %s\n  ---\n' "$2"; }

assert_eq()        { if [ "$2" = "$3" ]; then ok "$1"; else ng "$1" "expected: [$2] got: [$3]"; fi; }
assert_contains()  { if printf '%s' "$2" | grep -qF -- "$3"; then ok "$1"; else ng "$1" "expected output to contain: [$3]"; fi; }
assert_not_contains(){ if printf '%s' "$2" | grep -qF -- "$3"; then ng "$1" "output unexpectedly contains: [$3]"; else ok "$1"; fi; }
assert_match()     { if printf '%s' "$2" | grep -Eq -- "$3"; then ok "$1"; else ng "$1" "expected regex match: [$3]"; fi; }
assert_no_match()  { if printf '%s' "$2" | grep -Eq -- "$3"; then ng "$1" "unexpected regex match: [$3]"; else ok "$1"; fi; }
assert_exit_eq()   { if [ "$2" = "$3" ]; then ok "$1"; else ng "$1" "expected exit code $2, got $3"; fi; }

# Assert a captured output has NO ANSI color escapes.
assert_no_color() {
    if printf '%s' "$2" | grep -qF "$CSI"; then ng "$1" "output contains ANSI escapes"; else ok "$1"; fi
}

# Source luksList at top level (not inside a function) - its `declare -a
# open_names=()` and color globals must remain global for test assertions.

# --- mock external command scaffolding -----------------------------------
# prepare_mock_dir <dir>
# Creates <dir>/bin/{id,dmsetup,lsblk,cryptsetup,readlink} stubs driven by
# env vars / fixture files. Mocks are NO-OP safe with empty fixtures.
prepare_mock_dir() {
    local bin="$1/bin"
    mkdir -p "$bin"

    # id -> always reports root (bypasses luksList's privilege gate in tests)
    { printf '%s\n' "#!$BASH_BIN"; cat <<'BODY'
echo 0
BODY
} > "$bin/id"; chmod +x "$bin/id"

    # dmsetup info -c --noheadings -o name -> lines in $DMSETUP_OPEN
    { printf '%s\n' "#!$BASH_BIN"; cat <<'BODY'
if [ "${1:-}" = "info" ]; then
    cat "${DMSETUP_OPEN:-/dev/null}" 2>/dev/null
fi
BODY
} > "$bin/dmsetup"; chmod +x "$bin/dmsetup"

    # lsblk mock:
    #   multi-column form (-o NAME,TYPE[,...]) -> emit $LSBLK_PARTS ("name type"
    #     rows) as-is (used by luksList's list_partitions).
    #   single-field form `lsblk -rno FIELD -d DEV` (luksInspect's _blk / fs_identity)
    #     -> emit the value for DEV+FIELD from $LSBLK_FIELDS (<dev>\t<field>\t<value>),
    #     empty if absent so callers gracefully degrade.
    #   --json form -> emit a JSON block from $LSBLK_FIELDS (for _lsblk_lookup's
    #     JSON fallback, which kicks in on lsblk builds that ignore -o, e.g. Nix).
    { printf '%s\n' "#!$BASH_BIN"; cat <<'BODY'
json=0
for a in "$@"; do case "$a" in --json) json=1;; esac; done
if [ "$json" = 1 ]; then
    printf '{"blockdevices":['
    awk -F'\t' '
        function flush() {
            if (cur != "") {
                if (started) printf ","
                printf "{\"name\":\"%s\"%s}", cur, fields
                started=1
            }
            cur=""; fields=""
        }
        {
            name=$1; sub("^/dev/", "", name)
            field=tolower($2); val=$3
            if (name != cur) { flush(); cur=name }
            fields=fields sprintf(",\"%s\":\"%s\"", field, val)
        }
        END { flush() }
    ' "${LSBLK_FIELDS:-/dev/null}" 2>/dev/null
    printf ']}\n'
    exit 0
fi
multi=0
for a in "$@"; do case "$a" in *,*) multi=1;; esac; done
if [ "$multi" = 1 ]; then
    cat "${LSBLK_PARTS:-/dev/null}" 2>/dev/null
else
    field=""; dev=""; nxt=""
    for a in "$@"; do
        case "$nxt" in
            field) field="$a"; nxt="" ;;
            dev)   dev="$a";   nxt="" ;;
        esac
        case "$a" in
            -rno|-o) nxt=field ;;
            -d|-D)   nxt=dev ;;
        esac
    done
    if [ -n "$field" ] && [ -n "$dev" ]; then
        awk -v d="$dev" -v f="$field" -F'\t' '$1==d && $2==f{print $3;exit}' "${LSBLK_FIELDS:-/dev/null}" 2>/dev/null
    fi
fi
BODY
} > "$bin/lsblk"; chmod +x "$bin/lsblk"

    # cryptsetup mock:
    #   luksUUID <dev>      -> UUID from $CRYPTSETUP_MAP (<dev>\t<uuid>)
    #   luksDump <dev>      -> if $CRYPTSETUP_DUMP_FILE is set, print its dump text
    #                          (exit 0); else a membership check on $CRYPTSETUP_MAP
    #                          (exit code only, no output). The dump fixture lets
    #                          luksInspect tests assert label/header parsing, while
    #                          luksList tests (which leave DUMP_FILE unset) stay
    #                          exit-code-only as before.
    #   status <mapper>     -> "  device: <backing-dev>" from $CRYPTSETUP_STATUS
    #                          (<mapper>\t<dev>), mirroring `cryptsetup status`.
    #   config --label-get <dev> -> LUKS label from $CRYPTSETUP_LABELS (<dev>\t<label>).
    { printf '%s\n' "#!$BASH_BIN"; cat <<'BODY'
map="${CRYPTSETUP_MAP:-/dev/null}"
case "${1:-}" in
  luksDump)
    if [ -n "${CRYPTSETUP_DUMP_FILE:-}" ]; then
      cat "${CRYPTSETUP_DUMP_FILE}" 2>/dev/null; exit 0
    fi
    awk -v d="$2" -F'\t' '$1==d{f=1;exit} END{exit !f}' "$map" ;;
  luksUUID)
    awk -v d="$2" -F'\t' '$1==d{print $2;exit}' "$map" ;;
  status)
    awk -v d="$2" -F'\t' '$1==d{print "  device: " $2; exit}' "${CRYPTSETUP_STATUS:-/dev/null}" ;;
  config)
    case "$2" in
      --label-get) awk -v d="$3" -F'\t' '$1==d{print $2;exit}' "${CRYPTSETUP_LABELS:-/dev/null}" ;;
    esac
    ;;
  luksOpen|luksClose)
    # Record the full invocation (subcommand + args) so luksOpen/luksClose
    # tests can assert on the exact cryptsetup call constructed from crypttab.
    # When --key-file=- is used, the passphrase arrives on stdin; consume and
    # (optionally) capture it so tests can assert delivery without a temp file.
    stdin_data=""
    for a in "$@"; do
      if [ "$a" = "--key-file=-" ]; then
        stdin_data=$(cat)
        break
      fi
    done
    printf '%s\n' "$*" >> "${CRYPTSETUP_CALLS:-/dev/null}"
    if [ -n "${CRYPTSETUP_STDIN_OUT:-}" ]; then
      printf '%s' "$stdin_data" > "$CRYPTSETUP_STDIN_OUT"
    fi
    ;;
esac
BODY
} > "$bin/cryptsetup"; chmod +x "$bin/cryptsetup"

    # readlink -f -> resolved path from $READLINK_MAP (<dev>\t<resolved>), else identity
    { printf '%s\n' "#!$BASH_BIN"; cat <<'BODY'
if [ "${1:-}" = "-f" ]; then
    res=$(awk -v d="$2" -F'\t' '$1==d{print $2;exit}' "${READLINK_MAP:-/dev/null}" 2>/dev/null)
    printf '%s\n' "${res:-$2}"
fi
BODY
} > "$bin/readlink"; chmod +x "$bin/readlink"

    # findfs mock: resolve a crypttab UUID=/LABEL= specifier (the exact syntax
    # luksInspect's resolve_device feeds it) to a device node from
    # $FINDFS_MAP (<spec>\t<device>); exit 1 (no output) when unmapped, like
    # real findfs. Default map is empty -> resolves nothing, so every other
    # test (which uses literal /dev paths) is unaffected.
    { printf '%s\n' "#!$BASH_BIN"; cat <<'BODY'
case "${1:-}" in
  UUID=*|LABEL=*)
    out=$(awk -v s="$1" -F'\t' '$1==s{print $2;exit}' "${FINDFS_MAP:-/dev/null}")
    [ -n "$out" ] && { printf '%s\n' "$out"; exit 0; }
    ;;
esac
exit 1
BODY
} > "$bin/findfs"; chmod +x "$bin/findfs"
}

# stub_devices <path> ...
# Override luksList's is_block_device()/path_exists() so the listed paths count
# as present block devices (used to simulate "the disk is there" without root).
stub_devices() {
    __PRESENT="$*"
    is_block_device() { local d; for d in $__PRESENT; do [ "$d" = "$1" ] && return 0; done; return 1; }
    is_regular_file() { local d; for d in $__PRESENT; do [ "$d" = "$1" ] && return 0; done; return 1; }
    path_exists()     { local d; for d in $__PRESENT; do [ "$d" = "$1" ] && return 0; done; return 1; }
}

# Restore luksInspect/luksList's real [ -b ] / [ -f ] / [ -e ] checks.
reset_device_stubs() {
    is_block_device() { [ -b "$1" ]; }
    is_regular_file() { [ -f "$1" ]; }
    path_exists()     { [ -e "$1" ]; }
}

# Count data rows in luksList output: excludes the title, header row, the
# "===" separator, the Legend block (indented) and blank lines.
count_rows() {
    printf '%s\n' "$1" | grep -cvE '^(=+|Device Path|Legend:|  |=== |$)'
}

# Print only the data rows of a luksList table (strips title/header/separator/
# legend/blanks) so assertions can target the actual device rows, not legend text.
data_rows() {
    printf '%s\n' "$1" | grep -vE '^(=+|Device Path|Legend:|  |=== |$)'
}


# Run luksList's main() with mocks on PATH and fixtures set; capture stdout.
# Usage: out=$(run_main); rc=$?
run_main() {
    main "$@"
}

# Print TAP plan + summary (call at end of each test file).
finish() {
    printf '1..%d\n' "$T_COUNT"
    printf '# %d passed, %d failed\n' "$T_PASS" "$T_FAIL"
    [ "$T_FAIL" -eq 0 ]
}
