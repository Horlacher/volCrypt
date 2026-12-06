#!/usr/bin/env bash
set -euo pipefail

# Shared helpers (color palette, pad, device-presence stubs, CRYPT_FILE override)
# live in libluks.sh, sourced next to this script so the two rich scripts share
# one copy. luksOpen/luksClose stay self-contained (no shared deps).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=libluks.sh
source "$SCRIPT_DIR/libluks.sh"

# List all partition block devices (sd*, nvme*, mmcblk*, vd*, hd*, xvd*, ...).
# lsblk exposes every partition uniformly with TYPE=part; the old glob approach
# (`${dev}??`) silently skipped single-digit partitions (sda1, nvme0n1p1, ...).
# A find-based fallback is used when lsblk is unavailable so the script still
# works on minimal systems.
list_partitions() {
    if command -v lsblk >/dev/null 2>&1; then
        lsblk -r -n -o NAME,TYPE 2>/dev/null \
            | awk '$2 == "part" { print "/dev/" $1 }'
    else
        find /dev -maxdepth 1 -type b \
            \( -name 'sd[a-z][0-9]*' -o -name 'vd[a-z][0-9]*' \
               -o -name 'hd[a-z][0-9]*' -o -name 'xvd[a-z][0-9]*' \
               -o -name 'nvme*n*p[0-9]*' -o -name 'mmcblk*p[0-9]*' \) 2>/dev/null
    fi
}



# Snapshot of currently open dm-crypt/dm device names; populated by main() at
# runtime (declared here so is_mapping_open is safe to call before main runs,
# e.g. in unit tests).
declare -a open_names=()

# Is $1 currently an open dm-crypt/dm device? Echoes OPENED/CLOSED.
# (Uses the precomputed open_names snapshot instead of calling dmsetup per row.)
is_mapping_open() {
    local m="$1" n
    for n in "${open_names[@]}"; do
        [ "$n" = "$m" ] && { echo OPENED; return 0; }
    done
    echo CLOSED
    return 1
}

# Inspect a device's LUKS header, printing "VALID <uuid>", "INVALID" or "N/A".
#  - N/A     : path is not a block device (e.g. crypttab entry absent on disk)
#  - INVALID : block device present but not a valid LUKS header
#  - VALID   : valid LUKS header (followed by its UUID)
# Always exits successfully so it's safe to capture in an assignment under
# set -e (the old helper `return 1` for invalid/closed devices, which aborted
# the whole script before the table was printed).
inspect_luks() {
    local device="$1"
    if is_block_device "$device" && cryptsetup luksDump "$device" >/dev/null 2>&1; then
        local uuid
        uuid=$(cryptsetup luksUUID "$device" 2>/dev/null || echo "")
        echo "VALID $uuid"
    elif is_block_device "$device"; then
        echo "INVALID"
    else
        echo "N/A"
    fi
}

print_header() {
    printf '%s %s %s %s %s %s\n' \
        "$(pad "Device Path" 43)" \
        "$(pad "Status" 10)" \
        "$(pad "Mapping Name" 44)" \
        "$(pad "In crypttab" 11)" \
        "$(pad "LUKS Header" 14)" \
        "UID"
    printf '%s\n' "$(printf '=%.0s' {1..150})"
}

# Column widths must match print_header.
print_row() {
    local display_name="$1" device_path="$2" in_crypttab="$3" is_opened="$4" luks_header="$5" luks_uuid="$6"
    local name_cell ct_cell st_cell hdr_cell dev_cell

    # Device Path: grey the "-" placeholder shown when the disk is offline
    # (device not present). A real device path never equals "-", so this is an
    # unambiguous "not present" sentinel. Padding is applied to the plain text
    # *before* wrapping in escape codes so the column width is unaffected.
    if [ "$device_path" = "-" ]; then
        dev_cell="${C_GREY}$(pad "$device_path" 43)${C_RESET}"
    else
        dev_cell=$(pad "$device_path" 43)
    fi

    # Mapping Name: grey the "-" placeholder of a closed, unmanaged device.
    name_cell=$(pad "$display_name" 44)
    if [ "$display_name" = "-" ]; then
        name_cell="${C_GREY}${name_cell}${C_RESET}"
    fi

    # In crypttab: YES (green) / NO (grey - de-emphasize unmanaged devices)
    if [ "$in_crypttab" = "YES" ]; then
        ct_cell="${C_GREEN}$(pad YES 11)${C_RESET}"
    else
        ct_cell="${C_GREY}$(pad NO 11)${C_RESET}"
    fi

    # Status: OPENED (green) / OFFLINE (red) / CLOSED plain
    case "$is_opened" in
        OPENED)  st_cell="${C_GREEN}$(pad OPENED 10)${C_RESET}" ;;
        OFFLINE) st_cell="${C_RED}$(pad OFFLINE 10)${C_RESET}" ;;
        *)       st_cell=$(pad "$is_opened" 10) ;;
    esac

    # LUKS header: VALID (green) / INVALID (red) / N/A (yellow)
    case "$luks_header" in
        VALID)   hdr_cell="${C_GREEN}$(pad VALID 14)${C_RESET}" ;;
        INVALID) hdr_cell="${C_RED}$(pad INVALID 14)${C_RESET}" ;;
        N/A)     hdr_cell="${C_YELLOW}$(pad "N/A" 14)${C_RESET}" ;;
        *)       hdr_cell=$(pad "$luks_header" 14) ;;
    esac

    printf '%s %s %s %s %s %s\n' \
        "$dev_cell" "$st_cell" "$name_cell" "$ct_cell" "$hdr_cell" "$luks_uuid"
}

# --- main (guarded so the script can be sourced for tests) --------------
main() {
# --- privilege check ---------------------------------------------------
# dmsetup and cryptsetup need CAP_SYS_ADMIN to read device-mapper state and
# LUKS headers, so the list would be empty without root. Bail out up-front
# with a short message rather than printing a half-empty table.
if [ "$(id -u)" -ne 0 ]; then
    echo "luksList: this action requires root privileges." >&2
    echo "  Re-run with: sudo $0 $*" >&2
    exit 1
fi

# Re-snapshot open dm-crypt/dm mappings for this run (see open_names above).
mapfile -t open_names < <(dmsetup info -c --noheadings -o name 2>/dev/null || true)

# Map each open dm-crypt mapper to its backing block device. A LUKS partition
# opened under a custom mapper name (one that does NOT embed the partition's
# UUID, e.g. "cryptroot" for a root container unlocked by the initramfs) is
# otherwise indistinguishable from a closed device, because the only signal
# luksList has is the partition path. Matching by backing device (the "device:"
# line of `cryptsetup status`) recovers the opener name so such devices are
# shown OPENED under their mapper name instead of wrongly CLOSED under "-".
declare -A bdev_to_mapper=()
for n in "${open_names[@]}"; do
    bdev=$(cryptsetup status "$n" 2>/dev/null | awk -F': ' '/^[[:space:]]*device:/{print $2}' | tr -d '[:space:]' || true)
    [ -n "$bdev" ] && bdev_to_mapper["$bdev"]="$n"
done

echo "=== All LUKS Devices (merged from disks and $CRYPT_FILE) ==="
echo ""

print_header

declare -A crypttab_entries
declare -A device_paths

# First pass: collect all crypttab entries.
while IFS= read -r line; do
    [[ "$line" =~ ^# ]] && continue
    [[ -z "$line" ]] && continue

    mapping=$(echo "$line" | awk '{print $1}')
    device=$(echo "$line" | awk '{print $2}')

    if [ -n "$mapping" ] && [ -n "$device" ]; then
        crypttab_entries["$mapping"]="$device"
        device_paths["$mapping"]="$device"
    fi
done < <(cat "$CRYPT_FILE" 2>/dev/null || true)

# Second pass: scan all partitions for LUKS headers (sd*, nvme*, mmcblk*, etc.,
# including single-digit partitions). Crypttab matches are skipped; open
# mappers with custom names (UUID not embedded) are recovered via the backing
# device so they show OPENED instead of CLOSED.
mapfile -t scan_parts < <(list_partitions)
for part in "${scan_parts[@]}"; do
    if is_block_device "$part" && cryptsetup luksDump "$part" >/dev/null 2>&1; then
        luks_uuid=$(cryptsetup luksUUID "$part" 2>/dev/null || echo "unknown")

        # Already managed via crypttab? -> skip, it's listed under its name.
        matched=0
        for mapping in "${!crypttab_entries[@]}"; do
            mapped_device="${crypttab_entries[$mapping]}"
            # crypttab may reference the device by UUID=<uuid> rather than a
            # path; resolve to /dev/disk/by-uuid/<uuid> so a present disk is
            # matched here and not re-listed as a standalone duplicate.
            case "$mapped_device" in
                UUID=*) mapped_device="/dev/disk/by-uuid/${mapped_device#UUID=}" ;;
            esac
            if is_block_device "$mapped_device"; then
                mapped_uuid=$(cryptsetup luksUUID "$mapped_device" 2>/dev/null || echo "")
                if [ "$mapped_uuid" = "$luks_uuid" ]; then
                    matched=1
                    break
                fi
            fi
        done
        [ "$matched" = 1 ] && continue

        # Standalone LUKS device: recover an open mapper name for this UUID
        # (covers manually-opened devices, e.g. "luks-<uuid>"), else fall back
        # to the partition path as the unique key.
        mapper_name=""
        for n in "${open_names[@]}"; do
            [[ "$n" == *"$luks_uuid"* ]] && { mapper_name="$n"; break; }
        done
        # Fall back to the partition's backing device: a mapper whose name does
        # not embed the UUID (e.g. "cryptroot") is matched by the "device:" line
        # of `cryptsetup status` computed above. Without this, an unlocked
        # root/system LUKS device opened under a custom name is shown CLOSED.
        [ -z "$mapper_name" ] && mapper_name="${bdev_to_mapper[$part]:-}"
        key="${mapper_name:-$part}"

        # Don't clobber a crypttab-managed mapping that happens to share the name
        [ -n "${crypttab_entries[$key]+x}" ] && continue

        crypttab_entries["$key"]="-"
        device_paths["$key"]="$part"
    fi
done

# Third pass: render one row per entry. Offline devices show "-" and surface
# their crypttab UUID even though the disk is off-line.
for mapping in $(printf '%s\n' "${!crypttab_entries[@]}" | sort); do
    device="${crypttab_entries[$mapping]}"
    device_path="${device_paths[$mapping]}"
    is_opened=$(is_mapping_open "$mapping" || true)

    if [ "$device" = "-" ] || [ -z "$device" ]; then
        # Standalone LUKS device (not declared in /etc/crypttab)
        in_crypttab="NO"
        if [ "$is_opened" = "OPENED" ]; then
            display_name="$mapping"   # the open dm-crypt mapper name
        else
            display_name="-"          # closed, not in crypttab: no mapping name
        fi
        inspect="$device_path"
    else
        # /etc/crypttab-managed mapping
        in_crypttab="YES"
        display_name="$mapping"
        # crypttab may reference the device by UUID=<uuid> instead of a real
        # path. Resolve it to /dev/disk/by-uuid/<uuid> so we can stat/probe the
        # backing device when the disk is present, and so this UUID surfaces in
        # the UID column below even when the disk is offline. UUID= is a lookup
        # spec (not a device path), so it is never echoed verbatim in the
        # Device Path column - "-" is shown when the disk is offline.
        case "$device" in
            UUID=*)
                inspect="/dev/disk/by-uuid/${device#UUID=}"
                if path_exists "$inspect"; then
                    device_path=$(readlink -f "$inspect" 2>/dev/null || echo "$inspect")
                else
                    device_path="-"
                    is_opened="OFFLINE"
                fi
                ;;
            *)
                inspect="$device"
                # Disk referenced by crypttab but not currently present?
                if ! path_exists "$device"; then
                    is_opened="OFFLINE"
                fi
                ;;
        esac
    fi

    # LUKS header validity + UUID from a single cryptsetup probe
    luks_line=$(inspect_luks "$inspect")
    if [[ "$luks_line" == VALID* ]]; then
        luks_header="VALID"
        luks_uuid="${luks_line#VALID }"
    elif [[ "$luks_line" == N/A ]]; then
        luks_header="N/A"
        luks_uuid=""
    else
        luks_header="INVALID"
        luks_uuid=""
    fi

    # Offline crypttab entry referenced by UUID - either as a /dev/disk/by-uuid/
    # path or as a UUID=<uuid> spec (normalised to the by-uuid path above) -
    # surface that UUID even though the device isn't present to read it from.
    if [ -z "$luks_uuid" ] && [[ "$inspect" == /dev/disk/by-uuid/* ]]; then
        luks_uuid="${inspect#/dev/disk/by-uuid/}"
    fi

    print_row "$display_name" "$device_path" "$in_crypttab" "$is_opened" "$luks_header" "$luks_uuid"
done

echo ""
echo "Legend:"
echo "  Status:      OPENED (green) / OFFLINE (red) / CLOSED"
echo "  In crypttab: YES (green) / NO (grey)"
echo "  LUKS Header: VALID (green) / INVALID (red) / N/A (yellow)"
echo "  Device Path '-' (grey): offline crypttab device (disk not present)"
echo "  Mapping Name '-' (grey): closed LUKS device on disk, not in /etc/crypttab"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
