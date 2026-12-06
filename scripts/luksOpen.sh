#!/usr/bin/env bash
set -euo pipefail

# Shared helpers (color palette, pad, device-stubs, CRYPT_FILE, and the
# crypttab-lookup helpers) live in libluks.sh, sourced next to this script so
# luksList, luksInspect, and luksOpen share a single copy. luksClose is the only
# standalone script - it has no crypttab/colors/pad to share.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=libluks.sh
source "$SCRIPT_DIR/libluks.sh"

# Print the names of currently-open dm-crypt/dmsetup mappings (one per line).
# Factored out so show_all_devices() and the interactive picker share one
# snapshot instead of each re-running the dmsetup pipeline.
open_mappings() {
    dmsetup info -c --noheadings -o name 2>/dev/null | awk '{print $1}'
}

# Show all available LUKS devices from crypttab, with opened status
show_all_devices() {
    echo "=== Available LUKS Devices (from $CRYPT_FILE) ==="
    opened_devices=$(open_mappings)
    grep -v '^#' "$CRYPT_FILE" | grep -v '^[[:space:]]*$' | while read -r mapping device rest; do
        if echo "$opened_devices" | grep -q "^$mapping$"; then
            echo "$mapping -> $device (Opened)"
        else
            echo "$mapping -> $device"
        fi
    done | sort -u
    echo ""
    echo "  (run 'luksList' for a detailed table: header validity, UUIDs, sizes, mounts)"
}

# Translate the crypttab options field (field 4) into cryptsetup arguments.
# crypttab options are comma-separated (systemd-cryptsetup format); for
# backwards compatibility we also accept whitespace-separated tokens and raw
# cryptsetup flags beginning with '-'. Only options with a direct cryptsetup
# equivalent are translated. systemd-only options are ignored, and unknown
# options are reported so a typo doesn't silently become a no-op.
cryptsetup_args_for_options() {
    local raw="$1" opt
    local -a opts=()
    # Commas and whitespace both delimit options. (Escaped commas in values
    # aren't relevant to the options translated here.)
    read -r -a opts <<< "${raw//,/ }"
    for opt in "${opts[@]}"; do
        case "$opt" in
            ''|-)
                ;;
            -*)
                # Already a cryptsetup argument (legacy / power-user form).
                printf '%s\n' "$opt"
                ;;
            discard)
                printf '%s\n' "--allow-discards"
                ;;
            key-slot=*|timeout=*|tries=*|header=*|keyfile-size=*|keyfile-offset=*|sector-size=*|\
            same-cpu-crypt|submit-from-crypt-cpus|no-read-workqueue|no-write-workqueue)
                printf '%s\n' "--$opt"
                ;;
            read-only|readonly)
                printf '%s\n' "--readonly"
                ;;
            # Different encryption mode: luksOpen cannot open these.
            plain|tcrypt|tcrypt-*|bitlk|veracrypt-*|swap|tmp=*)
                printf 'luksOpen: only LUKS devices are supported; ignoring mode option: %s\n' "$opt" >&2
                ;;
            # systemd-cryptsetup-only: boot ordering, key acquisition via
            # TPM2/FIDO2/PKCS#11, caching, etc. They don't make sense for a
            # one-shot cryptsetup invocation, so silently ignore them.
            luks|noauto|nofail|noearly|late|_netdev|x-*|verify|\
            password-cache=*|password-cache-ttl=*|password-echo=*|headless=*|\
            token-timeout=*|keyfile-timeout=*|keyfile-erase|\
            tpm2-*|fido2-*|pkcs11-*|link-volume-key=*|fixate-volume-key=*)
                ;;
            *)
                printf 'luksOpen: ignoring unsupported crypttab option: %s\n' "$opt" >&2
                ;;
        esac
    done
}

# Open a LUKS device, respecting crypttab options and keyfile.
open_device() {
    local mapping="$1"
    local line device keyfile options
    line=$(crypttab_line_for "$mapping")
    device=$(echo "$line" | awk '{print $2}')
    keyfile=$(echo "$line" | awk '{print $3}')
    options=$(echo "$line" | awk '{$1=$2=$3=""; print $0}' | sed 's/^[ \t]*//')

    local -a cryptsetup_args=()
    mapfile -t cryptsetup_args < <(cryptsetup_args_for_options "$options")

    # Build argv instead of relying on unquoted expansion, so values with
    # spaces and empty option lists are handled correctly.
    local -a cmd=(cryptsetup luksOpen "$device" "$mapping")
    if [ "$keyfile" != "-" ] && [ "$keyfile" != "none" ] && [ -n "$keyfile" ]; then
        cmd+=("--key-file=$keyfile")
    fi
    # Guard the expansion: bash < 4.4 treats "${empty[@]}" under `set -u` as
    # an unbound variable.
    if [ ${#cryptsetup_args[@]} -gt 0 ]; then
        cmd+=("${cryptsetup_args[@]}")
    fi

    echo "Opening LUKS device: $mapping ($device)"
    "${cmd[@]}"
}

# Is $1 a device specifier the user typed (a /dev node, or a UUID=/LABEL=
# token), as opposed to a crypttab mapping name? Used by main() to decide
# whether a "no crypttab entry" result should offer a manual unlock instead of
# an error: a plain missing name stays an error, a real device spec gets the
# passphrase prompt.
is_device_arg() {
    case "$1" in
        /dev/*|UUID=*|LABEL=*) return 0 ;;
        *)                     return 1 ;;
    esac
}

# Open a device the user supplied on the CLI when crypttab has no entry for it
# (hence no keyfile to try). We prompt for the passphrase ourselves and pass it
# to cryptsetup via stdin (--key-file=-) instead of writing a temporary file to
# disk. The script gathers the passphrase so the test harness (which mocks
# cryptsetup and cannot prompt on a tty) can feed it on stdin and observe the
# exact open call and supplied passphrase; the passphrase never appears in argv.
manual_open() {
    local device="$1" mapping password rc realdev
    realdev="$(resolve_device "$device")"
    mapping="$(basename "$realdev")"
    echo "No entry for '$device' in $CRYPT_FILE." >&2
    echo "No keyfile configured - enter the passphrase to unlock it." >&2
    printf 'Opening LUKS device manually: %s (mapper: %s)\n' "$device" "$mapping" >&2
    # Read the passphrase from stdin. We print the prompt ourselves (to stderr)
    # and use `read -rs` (without -p) so the prompt is also emitted on non-tty
    # stdin - bash's `read -p` only shows its prompt on a terminal, which would
    # make the "ask for password" step invisible to the mocked test harness.
    printf 'Enter passphrase for %s: ' "$device" >&2
    if ! read -rs password; then
        printf '\n' >&2
        echo "manual_open: no passphrase provided (end of input)" >&2
        return 1
    fi
    printf '\n' >&2   # move the cursor off the (unechoed) password line on a tty
    if [ -z "$password" ]; then
        echo "manual_open: passphrase must not be empty" >&2
        return 1
    fi
    # Pass the passphrase on stdin (--key-file=-) so it never touches the
    # filesystem or argv. printf '%s' avoids adding a trailing newline.
    printf '%s' "$password" | cryptsetup luksOpen "$realdev" "$mapping" --key-file=- || rc=$?
    rc=${rc:-0}
    return "$rc"
}

# --- main (guarded so the script can be sourced for tests) ---------------
main() {
    # cryptsetup luksOpen needs root to create the dm-crypt mapping.
    if [ "$(id -u)" -ne 0 ]; then
        echo "luksOpen: this action requires root privileges." >&2
        echo "  Re-run with: sudo $0 $*" >&2
        exit 1
    fi

    if [ $# -ge 1 ]; then
        local arg="$1"
        if crypttab_has_mapping "$arg"; then
            open_device "$arg"
        elif is_device_arg "$arg"; then
            manual_open "$arg"
        else
            echo "Error: Mapping named '$arg' not found in $CRYPT_FILE" >&2
            exit 1
        fi
    else
        show_all_devices
        echo "=== Select a LUKS device to open (opened are excluded) ==="
        mapfile -t mappings < <(grep -v '^#' "$CRYPT_FILE" | grep -v '^[[:space:]]*$' | awk '{print $1}' | sort -u)
        if [ ${#mappings[@]} -eq 0 ]; then
            echo "No LUKS devices found in $CRYPT_FILE."
            exit 1
        fi
        opened_devices=$(open_mappings)
        local filtered_mappings=()
        for mapping in "${mappings[@]}"; do
            if [ -n "$mapping" ] && ! echo "$opened_devices" | grep -q "^${mapping}$"; then
                filtered_mappings+=("$mapping")
            fi
        done
        if [ ${#filtered_mappings[@]} -eq 0 ]; then
            echo "All LUKS devices are already opened."
            exit 1
        fi
        PS3="Enter the number of the device to open: "
        select mapping in "${filtered_mappings[@]}"; do
            if [ -n "$mapping" ]; then
                open_device "$mapping"
                break
            else
                echo "Invalid selection. Please try again."
            fi
        done
    fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
