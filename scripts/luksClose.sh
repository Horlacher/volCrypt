#!/usr/bin/env bash
set -euo pipefail

# --- privilege check ---------------------------------------------------
# dmsetup and cryptsetup need root.  Rather than prefixing every call with
# `sudo` (which prompts mid-interactive-menu and was inconsistent: show_all_devices
# used sudo but the selection logic did not), bail out up-front.

# Print currently-open dm-crypt/dmsetup mapper names (one per line).
# Shared by the picker and the existence check so dmsetup isn't invoked inline
# in each, matching the convention in luksOpen.
open_mappings() {
    dmsetup info -c --noheadings -o name 2>/dev/null | awk '{print $1}'
}

# List currently-open LUKS mappings (one per line) with a hint to luksList.
# Shows the mapper device path (always derivable from the name) rather than the
# dmsetup UUID, which can be blank for some device-mapper devices, matching the
# "name -> device_path" format luksOpen uses from crypttab.
show_all_devices() {
    echo "=== Open LUKS Devices ==="
    open_mappings | sort -u | while read -r name; do
        [ -n "$name" ] && echo "$name -> /dev/mapper/$name"
    done
    echo ""
    echo "  (run 'luksList' for a detailed table: backing device, UUIDs, mounts)"
}

close_device() {
    local mapping="$1"
    echo "Closing LUKS device: $mapping"
    cryptsetup luksClose "$mapping"
}

# --- main (guarded so the script can be sourced for tests) ---------------
main() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "luksClose: this action requires root privileges." >&2
        echo "  Re-run with: sudo $0 $*" >&2
        exit 1
    fi

    if [ $# -ge 1 ]; then
        local mapping="$1"
        if ! open_mappings | grep -q "^$mapping$"; then
            echo "Error: '$mapping' is not open" >&2
            exit 1
        fi
        close_device "$mapping"
    else
        show_all_devices
        echo "=== Select a LUKS device to close ==="
        mapfile -t mappings < <(open_mappings | sort -u)
        if [ ${#mappings[@]} -eq 0 ]; then
            echo "No open LUKS devices found."
            exit 1
        fi
        PS3="Enter the number of the device to close: "
        select mapping in "${mappings[@]}"; do
            if [ -n "$mapping" ]; then
                close_device "$mapping"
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
