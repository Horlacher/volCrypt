# shellcheck shell=bash
# libluks.sh - shared helpers (color palette, pad, device stubs, CRYPT_FILE,
# crypttab lookups) for luksList, luksInspect and luksOpen. Sourced at runtime
# (never executed directly), so it must live next to the scripts that use it.
# Symbols look "assigned but unused" to static analysis (consumed by siblings)
# - SC2329/SC2034 suppressions follow on each block. luksClose is standalone.

# --- colour setup (shared palette) ---------------------------------------
# Colors are emitted only when stdout is a terminal (and NO_COLOR is unset), so
# piping/grepping the tools stays clean. Cells are padded to their column width
# *before* wrapping in escape codes, so tables stay aligned even when some cells
# are colored and others aren't.
# shellcheck disable=SC2034  # consumed by luksList/luksInspect, who source this lib
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_GREEN=$'\033[0;32m'
    C_RED=$'\033[0;31m'
    C_YELLOW=$'\033[0;33m'
    C_GREY=$'\033[0;90m'
    C_CYAN=$'\033[0;36m'
    C_BOLD=$'\033[1m'
    C_RESET=$'\033[0m'
else
    C_GREEN=""; C_RED=""; C_YELLOW=""; C_GREY=""; C_CYAN=""; C_BOLD=""; C_RESET=""
fi

# /etc/crypttab may be overridden via $CRYPTTAB (useful for tests/chroots).
# shellcheck disable=SC2034  # consumed by luksList/luksInspect/luksOpen
CRYPT_FILE="${CRYPTTAB:-/etc/crypttab}"

# Crypttab lookups shared by luksOpen and luksInspect - these replace the
# `^${name}[[:space:]]` match that was previously duplicated inline in both
# scripts. (luksList builds a device→mapping dict instead, so it doesn't need
# these.) Stderr is deliberately left un-redirected so each caller keeps its own
# original behavior - luksInspect redirects at the call site for the OFFLINE path.
# shellcheck disable=SC2034  # consumed by luksOpen/luksInspect, who source this lib
crypttab_has_mapping() { grep -q "^${1}[[:space:]]" "$CRYPT_FILE"; }
crypttab_line_for()    { grep    "^${1}[[:space:]]" "$CRYPT_FILE"; }

# Left-justify $1, padded to width $2 (visible columns only - no escape codes).
# shellcheck disable=SC2034  # consumed by luksList/luksInspect
pad() { printf '%-*s' "$2" "$1"; }

# --- device-presence stubs (overridable by the test suite) ----------------
# Wrapped as functions so tests can stub device presence without root or real
# /dev nodes: they redefine is_block_device()/path_exists()/is_mapper_present()
# after sourcing a script but before calling its main(). luksList/luksInspect
# route all `-b`/`-e`/`-f` checks through these wrappers.
# shellcheck disable=SC2034  # consumed by luksList/luksInspect (and stubbed in tests)
is_block_device() { [ -b "$1" ]; }
is_regular_file() { [ -f "$1" ]; }
path_exists()     { [ -e "$1" ]; }

# Is /dev/mapper/<name> an open dm-crypt/mapper device? (root-independent: the
# node only exists while the mapping is active.)
# shellcheck disable=SC2034  # consumed by luksInspect (and stubbed in tests)
is_mapper_present() { [ -b "/dev/mapper/$1" ]; }

# Resolve a /etc/crypttab "device" field to a real block-device node.
#
# crypttab devices are commonly "UUID=<uuid>", "LABEL=<label>", or
# /dev/disk/by-{uuid,label,id,...}/... rather than a literal /dev path (the
# UUID= form is the recommended, device-path-independent layout). Every probe in
# luksInspect - is_block_device / path_exists / `cryptsetup luksDump` - only
# understands a real device node, so an unresolved "UUID=<uuid>" token reads as
# a missing device: the mapping is classified OFFLINE and its header / backing
# device / filesystem / mount sections are skipped (reads as "no output").
#
# Resolution order (first hit wins, all non-fatal): findfs (speaks the crypttab
# specifier syntax directly) -> blkid -U/-L -> the /dev/disk/by-* symlink
# (udev) -> an lsblk NAME,UUID/NAME,LABEL scan. If nothing resolves, the
# original token is returned unchanged, so a genuinely-absent device still
# classifies OFFLINE exactly as before.
# shellcheck disable=SC2034  # consumed by luksInspect
resolve_device() {
    local dev="$1" d=""
    case "$dev" in
        UUID=*|LABEL=*)
            command -v findfs >/dev/null 2>&1 && d=$(findfs "$dev" 2>/dev/null) || true
            if [ -z "$d" ] && command -v blkid >/dev/null 2>&1; then
                case "$dev" in
                    UUID=*)  d=$(blkid -U "${dev#UUID=}" 2>/dev/null) || true ;;
                    LABEL=*) d=$(blkid -L "${dev#LABEL=}" 2>/dev/null) || true ;;
                esac
            fi
            # readlink fallback: /dev/disk/by-{uuid,label}/<value> (lower-case dirs,
            # as udev creates them - the old code used by-UUID/by-LABEL which never
            # matched a real system).
            case "$dev" in
                UUID=*)  [ -z "$d" ] && d=$(readlink -f "/dev/disk/by-uuid/${dev#UUID=}" 2>/dev/null) || true ;;
                LABEL=*) [ -z "$d" ] && d=$(readlink -f "/dev/disk/by-label/${dev#LABEL=}" 2>/dev/null) || true ;;
            esac
            [ -z "$d" ] && d=$(_lsblk_lookup "$dev") || true
            printf '%s\n' "${d:-$dev}"
            ;;
        /dev/*)
            d=$(readlink -f "$dev" 2>/dev/null) || true
            printf '%s\n' "${d:-$dev}"
            ;;
        *)
            printf '%s\n' "$dev"
            ;;
    esac
}

# _lsblk_lookup <UUID=...|LABEL=...>: last-resort specifier -> /dev/<name> via
# lsblk's NAME+UUID/NAME+LABEL columns (covers crypto_LUKS partitions whose
# header UUID lsblk reports on the container partition). Non-fatal; empty on any
# miss (lsblk absent, no match, parse mismatch).
#
# Some lsblk builds (notably Nix) silently ignore -o and always print every
# column, which breaks the text-mode awk. When that happens the JSON fallback
# (`lsblk --json`, which all modern lsblk honour) takes over.
# shellcheck disable=SC2034  # consumed by resolve_device
_lsblk_lookup() {
    local key val lckey d
    case "$1" in
        UUID=*)  key=UUID; lckey=uuid;  val="${1#UUID=}"  ;;
        LABEL=*) key=LABEL; lckey=label; val="${1#LABEL=}" ;;
        *) return 0 ;;
    esac
    # Text mode (works on lsblk builds that honour -o)
    d=$(lsblk -rno NAME,"$key" -d 2>/dev/null \
        | awk -v v="$val" '$2==v { print "/dev/" $1; exit }')
    [ -n "$d" ] && { printf '%s\n' "$d"; return; }
    # JSON fallback: track the last "name" seen, then when its uuid/label
    # matches, emit /dev/<name>.
    lsblk --json 2>/dev/null | awk -v k="$lckey" -v v="$val" '
        index($0, "\"name\":") {
            name=$0; sub(/.*"name":[[:space:]]*"/, "", name); sub(/".*/, "", name)
        }
        index($0, "\"" k "\":") {
            u=$0; sub(".*\"" k "\":[[:space:]]*\"", "", u); sub(/".*/, "", u)
            if (u == v) { print "/dev/" name; exit }
        }
    ' 2>/dev/null
}
