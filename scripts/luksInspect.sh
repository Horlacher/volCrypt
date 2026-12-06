#!/usr/bin/env bash
set -euo pipefail

# luksInspect - detailed, colorized status for one LUKS mapping or device (or
# all mappings in /etc/crypttab).
#
# It mirrors luksList's colour vocabulary and legend, then augments the
# crypttab + dmsetup picture with:
#   * LUKS header detail - version, cipher, key size, PBKDF + params, key-slot
#     occupancy - for both LUKS1 and LUKS2 (so it agrees with `cryptsetup
#     luksDump` without you reading the raw dump).
#   * the backing block device - model, size, logical/physical sector size,
#     read-only flag (via lsblk, so it also works against /dev/disk/by-uuid).
#   * the inner filesystem - type, UUID and label (lsblk first, blkid fallback),
#     shown for the decrypted mapper when the device is open.
#   * mounted views + `df` usage, kept btrfs-aware.
#
# State terminology matches luksList:
#   OPENED  - dm-crypt mapping exists                 (green)
#   OFFLINE - device path missing                     (red)
#   CLOSED  - device present but not yet opened       (grey)
# LUKS header:  VALID / INVALID / N/A  (green / red / yellow)
#
# Usage:
#   luksInspect              # every mapping in $CRYPT_FILE (default /etc/crypttab)
#   luksInspect <name>       # a mapping name found in crypttab (or currently open)
#   luksInspect <device>     # a block device path, e.g. /dev/nvme0n1p2 or
#                           # /dev/mapper/luks-<uuid>; the LUKS header / fs are
#                           # read straight off that device.
# Set CRYPTTAB=<path> to read mappings from a non-default crypttab (handy for
# tests/chroots). Honors NO_COLOR / TTY like luksList.

# Shared helpers (color palette, pad, device-presence stubs, CRYPT_FILE override)
# live in libluks.sh, sourced next to this script so the two rich scripts share
# one copy. luksOpen/luksClose stay self-contained (no shared deps).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=libluks.sh
source "$SCRIPT_DIR/libluks.sh"

field() { printf '    %s%s%s : %s\n' "$C_GREY" "$(pad "$1" 20)" "$C_RESET" "$2"; }
section() { printf '\n  %s%s%s\n' "$C_BOLD" "$1" "$C_RESET"; }

# A lazily-built, run-time cache of the relation between LUKS container devices
# and their open dm-crypt mappers - the same relation luksList computes via
# `dmsetup` + `cryptsetup status`. Built at most once per invocation and reused by
# every call to show_status, so the (single) pass happens only when something
# actually needs it (a device-path argument, or an open mapping not in crypttab).
declare -A dev_to_mapper    # /dev/<container-name> -> open mapper name
declare -A mapper_to_dev    # open mapper name -> /dev/<container-name>
declare -A uuid_to_dev      # LUKS-uuid -> container device path (kept for parity w/ luksList)
_index_built=0
build_device_index() {
    [ "$_index_built" = 1 ] && return
    _index_built=1
    command -v dmsetup >/dev/null 2>&1 || return
    local name bdev
    # Primary source: open dm-crypt mapper name -> backing device via
    # `cryptsetup status`. This is reliable for custom mapper names that don't
    # embed the partition's UUID (e.g. the initramfs "cryptroot"), which lsblk's
    # PKNAME column misses - PKNAME is often empty for dm-crypt devices and so the
    # old lsblk-only path left such devices with no resolved container (and thus
    # no header probe / wrong "locked" status / mapper path shown).
    while read -r name; do
        [ -z "$name" ] && continue
        bdev=$(cryptsetup status "$name" 2>/dev/null \
                | awk -F': ' '/^[[:space:]]*device:/{print $2}' \
                | tr -d '[:space:]' || true)
        if [ -n "$bdev" ]; then
            mapper_to_dev["$name"]="$bdev"
            dev_to_mapper["$bdev"]="$name"
        fi
    done < <(dmsetup info -c --noheadings -o name 2>/dev/null || true)

    # Fallback: lsblk crypt rows carrying PKNAME (whole-disk containers, etc.).
    command -v lsblk >/dev/null 2>&1 || return
    local ptype fstype uuid pkname
    while read -r name ptype fstype uuid pkname; do
        [ -z "$name" ] && continue
        case "$ptype" in
            crypt)
                [ -z "${mapper_to_dev[$name]+x}" ] || continue
                [ -n "$pkname" ] && [ "$pkname" != "$name" ] || continue
                bdev="/dev/$pkname"
                mapper_to_dev["$name"]="$bdev"
                dev_to_mapper["$bdev"]="$name"
                ;;
            part)
                # a LUKS container partition
                if [ "$fstype" = "crypto_LUKS" ] && [ -n "$uuid" ]; then
                    # Kept for parity with luksList (UUID -> device cache); not
                    # consumed by show_status, so silence the "unused" warning.
                    # shellcheck disable=SC2034
                    uuid_to_dev["$uuid"]="/dev/$name"
                fi
                ;;
        esac
    done < <(lsblk -r -n -o NAME,TYPE,FSTYPE,UUID,PKNAME 2>/dev/null || true)
}

# value of a "Label:<tab/spaces>value" line from a captured luksDump blob.
# $1 = label name (without colon). Matches at any indentation, first hit wins.
_dump_get() {
    awk -v k="$1:" -v D="$LUKSDUMP" '
        { line=$0; sub(/^[ \t]+/,"",line)
          if (substr(line,1,length(k))==k) { v=substr(line,length(k)+1)
            sub(/^[ \t]+/,"",v); sub(/[ \t\r]+$/,"",v); print v; exit } }' \
        <<<"$LUKSDUMP"
}

# Probe a block device's LUKS header once and stash the result in LUKS_* globals.
#   LUKS_VALID   = VALID | INVALID | N/A  (N/A if path isn't a block/file device)
#   LUKS_VER     = 1 | 2 | ""
#   LUKS_UUID / LUKS_LABEL / LUKS_CIPHER / LUKS_KEYBITS / LUKS_PBKDF
#   LUKS_KEYSLOTS / LUKS_KEYSLOTLIST  (populated when LUKS_VALID = VALID)
# Never fails under `set -e`.
luks_inspect() {
    local dev="$1"
    LUKS_VALID="N/A"; LUKS_VER=""; LUKS_UUID=""; LUKS_LABEL=""
    LUKS_CIPHER=""; LUKS_KEYBITS=""; LUKS_PBKDF=""; LUKS_KEYSLOTS=0
    LUKS_KEYSLOTLIST=""; LUKSDUMP=""

    # crypttab devices are block devices or /dev/disk/by-* symlinks to one. A
    # regular file is accepted too (offline parsing / tests). Anything else → N/A.
    { is_block_device "$dev" || is_regular_file "$dev"; } || return 0
    if ! LUKSDUMP=$(cryptsetup luksDump "$dev" 2>/dev/null); then
        LUKS_VALID="INVALID"; return 0
    fi
    LUKS_VALID="VALID"

    LUKS_VER=$(_dump_get Version)
    LUKS_UUID=$(_dump_get UUID)
    LUKS_LABEL=$(_dump_get Label)
    # cryptsetup luksDump doesn't always emit a "Label:" line (LUKS2 notably
    # doesn't in the default dump), so fall back to `cryptsetup config
    # --label-get`, which reads the header directly and works on a *locked*
    # container too - i.e. the label is visible whether the mapper is open or not.
    if [ -z "$LUKS_LABEL" ]; then
        LUKS_LABEL=$(cryptsetup config --label-get "$dev" 2>/dev/null || true)
    fi

    case "$LUKS_VER" in
        1)
            local cn cm hash iters
            cn=$(_dump_get "Cipher name")
            cm=$(_dump_get "Cipher mode")
            LUKS_CIPHER="${cn:--}${cm:+-$cm}"
            LUKS_KEYBITS="$(_dump_get "MK bits") bits"
            hash=$(_dump_get "Hash spec")
            iters=$(_dump_get "MK iterations")
            LUKS_PBKDF="pbkdf2-$hash, $iters iterations"
            LUKS_KEYSLOTS=$(awk '/^Key Slot [0-9]+: ENABLED/{c++} END{print c+0}' <<<"$LUKSDUMP")
            LUKS_KEYSLOTLIST=$(awk '/^Key Slot [0-9]+: ENABLED/{print $3}' <<<"$LUKSDUMP" \
                               | sed 's/://' | paste -sd, - || true)
            ;;
        2)
            LUKS_CIPHER=$(_dump_get Cipher)
            LUKS_KEYBITS=$(_dump_get "Cipher key")
            local tc mem thr
            tc=$(_dump_get "Time cost")
            mem=$(_dump_get Memory)
            thr=$(_dump_get Threads)
            LUKS_PBKDF="$(_dump_get PBKDF) (time cost $tc, memory $mem, threads $thr)"
            LUKS_KEYSLOTS=$(awk '/^[ \t]+[0-9]+:[ \t]+luks2/{c++} END{print c+0}' <<<"$LUKSDUMP")
            LUKS_KEYSLOTLIST=$(awk '/^[ \t]+[0-9]+:[ \t]+luks2/{print $1}' <<<"$LUKSDUMP" \
                               | sed 's/://' | paste -sd, - || true)
            ;;
    esac
}

# Minimal lsblk accessor: echo a single field for device $2, silently empty.
# The `|| true` guards against set -e + pipefail: if lsblk fails (e.g. not
# installed, device vanished) the pipe returns non-zero and would abort the
# whole script before _render_panel emits anything.
_blk() { lsblk -rno "$2" -d "$1" 2>/dev/null | tr -d '\n' || true; }

# Resolve filesystem identity for a path -> "TYPE|UUID|LABEL" (or "N/A").
fs_identity() {
    local path="$1" fst uuids label
    fst=$(lsblk -rno FSTYPE -d "$path" 2>/dev/null) || true
    if [ -z "$fst" ]; then
        fst=$(blkid -o value -s TYPE "$path" 2>/dev/null) || true
    fi
    [ -z "$fst" ] && { echo "N/A"; return; }
    uuids=$(lsblk -rno UUID -d "$path" 2>/dev/null) || true
    [ -z "$uuids" ] && uuids=$(blkid -o value -s UUID "$path" 2>/dev/null) || true
    label=$(lsblk -rno LABEL -d "$path" 2>/dev/null) || true
    [ -z "$label" ] && label=$(blkid -o value -s LABEL "$path" 2>/dev/null) || true
    printf '%s|%s|%s' "$fst" "${uuids:-unknown}" "${label:-(none)}"
}

# --- show_status phase helpers -------------------------------------------

# Phase 1 - resolve the crypttab row for the mapping, or - if an unmanaged
# device-path argument was given - reverse-match it (by resolved path) to its
# crypttab name. Sets device/keyfile/options/in_crypttab (and `mapping` when a
# device path maps to a managed name).
_resolve_crypttab() {
    # crypttab entry by mapping name (field-by-field, robust to spaces/options).
    if [ -r "$CRYPT_FILE" ]; then
        while read -r name dev key opts; do
            [ "$name" = "$mapping" ] && { device="$(resolve_device "$dev")"; keyfile="$key";
                                         options="$opts"; in_crypttab="YES"; break; }
        done < "$CRYPT_FILE"
    fi

    # device-path argument: first try to match it to a crypttab entry by device
    # path (resolving symlinks, since crypttab often stores /dev/disk/by-uuid/...).
    # If it's a managed device, behave exactly like querying by name would.
    if [ -n "$device_hint" ] && [ "$in_crypttab" != "YES" ] && [ -r "$CRYPT_FILE" ]; then
        local h_real d_real found=""
        h_real=$(readlink -f "$device_hint" 2>/dev/null || echo "$device_hint")
        while read -r name dev key opts; do
            [ -z "$dev" ] && continue
            case "$dev" in /dev/mapper/*) continue ;; esac   # crypttab device is the container, not the mapper
            # Resolve the crypttab specifier (UUID=/LABEL=/by-uuid/... -> real
            # node) so a /dev/nvme0n1p2 device-path arg matches a `UUID=...`
            # crypttab entry - previously the raw "UUID=..." token never matched.
            d_real="$(resolve_device "$dev")"
            if [ -n "$d_real" ] && { [ "$d_real" = "$h_real" ] || [ "$dev" = "$device_hint" ]; }; then
                found="$name"; device="$d_real"; keyfile="$key"; options="$opts"; break
            fi
        done < "$CRYPT_FILE"
        if [ -n "$found" ]; then
            mapping="$found"; in_crypttab="YES"
        fi
    fi
}

# Phase 2 - for an unmanaged device-path argument, build the lazy
# container<->mapper index and resolve device/mapping/container/is_open.
_resolve_unmanaged() {
    if [ "$in_crypttab" != "YES" ] && [ -n "$device_hint" ]; then
        build_device_index
        device="$device_hint"
        if [[ "$device" == /dev/mapper/* ]]; then
            # an open mapper was passed by path
            mapping="${device##*/}"
            container="${mapper_to_dev[$mapping]:-}"
        else
            # a container device path: discover any open mapper mapped from it
            local cpath _m
            cpath=$(readlink -f "$device" 2>/dev/null || echo "$device")
            _m="${dev_to_mapper[$cpath]:-}"
            if [ -n "$_m" ]; then
                mapping="$_m"
                is_open="OPENED"
            fi
            container="$device"
        fi
    fi
}

# Phase 3 - detect open/closed via the mapper node, then back-fill the container
# for open mappers (crypttab-managed devices use their crypttab device as the
# container).
_detect_open() {
    # Open detection (root-independent: the mapper node only exists while open).
    if [ "$is_open" != "OPENED" ]; then
        if is_mapper_present "$mapping"; then is_open="OPENED"; else is_open="CLOSED"; fi
    fi

    # For an open mapper whose container we don't know yet, reverse-map it.
    if [ "$is_open" = "OPENED" ] && [ -z "$container" ]; then
        build_device_index
        container="${mapper_to_dev[$mapping]:-}"
    fi
    # crypttab-managed open mapping: container is its crypttab device.
    if [ "$in_crypttab" = "YES" ] && [ -z "$container" ] && [ -n "$device" ] \
       && [[ "$device" != /dev/mapper/* ]]; then
        container="$device"
    fi
}

# Phase 4 - state + colour: OPENED / OFFLINE (device missing) / CLOSED.
_compute_state() {
    case "$is_open" in
        OPENED) state="OPENED"; state_c="$C_GREEN" ;;
        *)      if [ -n "$device" ] && path_exists "$device"; then
                    state="CLOSED"; state_c="$C_GREY"
                else
                    state="OFFLINE"; state_c="$C_RED"
                fi ;;
    esac
}

# Phase 5 - for an open non-crypttab mapping, report the real backing container
# as `device` (not the /dev/mapper/<name> the caller typed) and set probe_dev
# (the LUKS header target - always the container, never the decrypted mapper).
_resolve_probe() {
    if [ "$in_crypttab" != "YES" ] && [ "$state" = "OPENED" ]; then
        if [ -z "$device" ] || [[ "$device" == /dev/mapper/* ]]; then
            device="${container:-/dev/mapper/$mapping}"
        fi
    fi
    probe_dev="$container"
}

# Phase 6 - probe the LUKS header into the LUKS_* globals (single luksDump
# call), or reset them to N/A when nothing is probeable. Also derives valid_c.
_probe_header() {
    if [ -n "$probe_dev" ] && path_exists "$probe_dev"; then
        luks_inspect "$probe_dev"
    else
        LUKS_VALID="N/A"; LUKS_VER=""; LUKS_UUID=""; LUKS_LABEL=""
        LUKS_CIPHER=""; LUKS_KEYBITS=""; LUKS_PBKDF=""; LUKS_KEYSLOTS=0
        LUKS_KEYSLOTLIST=""; LUKSDUMP=""
    fi
    case "$LUKS_VALID" in
        VALID)   valid_c="$C_GREEN" ;;
        INVALID) valid_c="$C_RED"   ;;
        *)       valid_c="$C_YELLOW" ;;
    esac
}

# Phase 7 - backing-device attributes (lsblk): prefer the container; fall back
# to the live mapper so an open-but-unmanaged device still shows size/sectors.
_probe_backing_device() {
    bdev="$device"
    if { [ -z "$bdev" ] || ! is_block_device "$bdev"; } && [ "$state" = "OPENED" ] \
       && is_mapper_present "$mapping"; then
        bdev="/dev/mapper/$mapping"
    fi
    model=""; size=""; logsec=""; physec=""; roflag=""; partname=""
    if [ -n "$bdev" ] && is_block_device "$bdev"; then
        model=$(_blk "$bdev" MODEL)
        size=$(_blk "$bdev" SIZE)
        logsec=$(_blk "$bdev" LOG-SEC)
        physec=$(_blk "$bdev" PHY-SEC)
        roflag=$(_blk "$bdev" RO)
        partname=$(_blk "$bdev" PARTNAME)
    fi
}

# Phase 8 - inner filesystem identity (the decrypted mapper when open, else the
# container, else N/A): fstype / fs_uuid / fs_label.
_probe_filesystem() {
    fsline=""
    fstype="N/A"; fs_uuid=""; fs_label=""
    if [ "$state" = "OPENED" ] && is_mapper_present "$mapping"; then
        fsline=$(fs_identity "/dev/mapper/$mapping")
    elif [ -n "$probe_dev" ] && path_exists "$probe_dev"; then
        fsline=$(fs_identity "$probe_dev")
    else
        fsline="N/A"
    fi
    if [ "$fsline" != "N/A" ]; then
        fstype=${fsline%%|*}; local rest=${fsline#*|}
        fs_uuid=${rest%%|*};  fs_label=${rest#*|}
    fi
}

# Phase 9 - render the identity header (Device/Mapping + underline) plus the
# State / Mapper / In-crypttab rows and the crypttab detail block (device
# exists / keyfile + perms / options).
_render_panel() {
    echo ""
    if [ -n "$device_hint" ]; then
        printf '%s%s Device: %s%s\n' "$C_BOLD" "$C_CYAN" "$device" "$C_RESET"
    else
        printf '%s%s Mapping: %s%s\n' "$C_BOLD" "$C_CYAN" "$mapping" "$C_RESET"
    fi
    printf '%s%s%s\n' "$C_GREY" "$(printf -- '-%.0s' {1..60})" "$C_RESET"

    field "Device"        "${device:-(none)}"
    field "State"         "${state_c}${state}${C_RESET}"
    if [ "$state" = "OPENED" ] && is_mapper_present "$mapping" \
       && [ "$device" != "/dev/mapper/$mapping" ]; then
        field "Mapper" "${C_GREEN}/dev/mapper/$mapping${C_RESET}"
    fi
    field "In crypttab"   "$([ "$in_crypttab" = "YES" ] && echo "${C_GREEN}YES${C_RESET}" || echo "${C_GREY}NO${C_RESET}")"

    if [ "$in_crypttab" = "YES" ]; then
        if path_exists "$device"; then
            field "Device exists" "${C_GREEN}yes${C_RESET}"
        else
            field "Device exists" "${C_RED}no ($device missing)${C_RESET}"
        fi
        if [ -n "$keyfile" ] && [ "$keyfile" != "-" ] && [ "$keyfile" != "none" ]; then
            if path_exists "$keyfile"; then
                field "Keyfile" "${C_GREEN}$keyfile${C_RESET}"
                # Security hint: a keyfile readable by group/other is dangerous.
                local kmode kperms
                kmode=$(stat -c '%a' "$keyfile" 2>/dev/null || true)
                if [ -n "$kmode" ] && (( 8#$kmode & 077 )); then
                    kperms=$(stat -c '%A' "$keyfile" 2>/dev/null || true)
                    field "Keyfile perms" "${C_YELLOW}${kperms:-$kmode} - group/other bits set; should be 0600 or 0400${C_RESET}"
                fi
            else
                field "Keyfile" "${C_RED}$keyfile (missing)${C_RESET}"
            fi
        else
            field "Keyfile" "${C_GREY}${keyfile:-(none)}${C_RESET}"
        fi
        field "Options" "${options:-(none)}"
    fi
}

# Phase 10 - render the Backing device / LUKS header / Filesystem sections
# (only reached when the device is not OFFLINE).
_render_device_sections() {
    # Backing device section (only if lsblk surfaced anything useful).
    if [ -n "$model" ] || [ -n "$size" ] || [ -n "$logsec" ] || [ -n "$physec" ] || [ "$roflag" = "1" ] || [ -n "$partname" ]; then
        section "Backing device"
        [ -n "$model" ]  && field "Model"            "$model"
        [ -n "$size" ]   && field "Size"             "$size"
        [ -n "$logsec" ] && field "Logical sector"   "${logsec} B"
        [ -n "$physec" ] && field "Physical sector"  "${physec} B"
        [ "$roflag" = "1" ] && field "Read-only"     "${C_YELLOW}yes${C_RESET}"
        [ -n "$partname" ] && field "Partition name" "$partname"
    fi

    section "LUKS header"
    if [ "$LUKS_VALID" = "VALID" ]; then
        field "Header" "${C_GREEN}VALID${C_RESET}"
        [ -n "$LUKS_VER" ]     && field "Version" "$LUKS_VER"
        [ -n "$LUKS_CIPHER" ]  && field "Cipher" "$LUKS_CIPHER"
        [ -n "$LUKS_KEYBITS" ] && field "Key size" "$LUKS_KEYBITS"
        [ -n "$LUKS_UUID" ]    && field "LUKS UUID" "$LUKS_UUID"
        [ -n "$LUKS_PBKDF" ]   && field "PBKDF" "$LUKS_PBKDF"
        if [ "$LUKS_KEYSLOTS" -gt 0 ]; then
            field "Key slots in use" "$LUKS_KEYSLOTS${LUKS_KEYSLOTLIST:+ ($LUKS_KEYSLOTLIST)}"
        else
            field "Key slots in use" "0"
        fi
        field "Label" "${LUKS_LABEL:-(no label)}"
    elif [ "$state" = "OPENED" ] && [ "$in_crypttab" = "NO" ] && [ -z "$probe_dev" ]; then
        # Open but not managed by crypttab and no backing container resolved.
        field "Header" "${C_GREY}(open but not in $CRYPT_FILE - run luksList to find the backing device)${C_RESET}"
    else
        field "Header" "${valid_c}${LUKS_VALID}${C_RESET}"
    fi

    section "Filesystem"
    field "Type" "$fstype"
    if [ "$fstype" = "crypto_LUKS" ]; then
        field "  (container)" "${C_GREY}open the mapper to inspect the inner filesystem${C_RESET}"
    elif [ "$fstype" != "N/A" ] && [ "$fstype" != "?" ]; then
        [ -n "$fs_uuid" ]  && [ "$fs_uuid" != "unknown" ] && field "FS UUID" "$fs_uuid"
        [ -n "$fs_label" ] && [ "$fs_label" != "(none)" ] && field "FS Label" "$fs_label"
    fi
}

# Phase 11 - mounted views + usage (btrfs-aware: one shared df; else one per
# mount). Only meaningful for an open, live mapper.
_render_mounts() {
    if [ "$state" = "OPENED" ] && is_mapper_present "$mapping"; then
        mapfile -t mountpoints < <(findmnt -rn -o TARGET "/dev/mapper/$mapping" 2>/dev/null || true)
        if [ "${#mountpoints[@]}" -gt 0 ]; then
            section "Mounts"
            for mp in "${mountpoints[@]}"; do
                [ -z "$mp" ] && continue
                local src mfs mopt mlabel mp_disp mlabel_part=""
                src=$(findmnt -rn -o SOURCE "$mp" 2>/dev/null || true)
                mfs=$(findmnt -rn -o FSTYPE "$mp" 2>/dev/null || true)
                mopt=$(findmnt -rn -o OPTIONS "$mp" 2>/dev/null || true)
                mlabel=$(blkid -o value -s LABEL "$src" 2>/dev/null || true)
                [ -n "$mlabel" ] && mlabel_part=" ${C_GREY}[$mlabel]${C_RESET}"
                # Truncate long mount points so the value column stays aligned.
                mp_disp="$mp"
                [ "${#mp_disp}" -gt 28 ] && mp_disp="${mp:0:25}…"
                printf '    %s%s%s : %s(%s)%s%s opts: %s\n' \
                    "$C_CYAN" "$(pad "$mp_disp" 28)" "$C_RESET" \
                    "$C_GREEN" "${mfs:-?}" "$C_RESET" \
                    "$mlabel_part" \
                    "${mopt:-any}"
            done

            local fstype0
            fstype0=$(findmnt -rn -o FSTYPE "${mountpoints[0]}" 2>/dev/null || true)
            if [ "$fstype0" = "btrfs" ]; then
                df -h --output=source,size,used,avail,pcent,target "${mountpoints[0]}" 2>/dev/null | tail -1 \
                    | awk '{ printf "    df: %s @ %s - %s used (%s) of %s, %s free\n", $1, $6, $3, $5, $2, $4 }' \
                    || true
                echo "    ${C_GREY}(${#mountpoints[@]} btrfs subvolume(s) share this device; df is shared)${C_RESET}"
            else
                for mp in "${mountpoints[@]}"; do
                    [ -z "$mp" ] && continue
                    df -h --output=size,used,avail,pcent "$mp" 2>/dev/null | tail -1 \
                        | awk '{ printf "    df: used %s (%s) of %s total, %s free\n", $2, $4, $1, $3 }' \
                        || true
                done
            fi
        else
            section "Mounts"
            field "  (not mounted)" "${C_GREY}device is open but has no mount point${C_RESET}"
        fi
    fi
}

# Pretty-print the status of one mapping.
# $1 = mapping name (used for crypttab lookup + /dev/mapper/$1 when open)
# $2 = optional device path (used when the name isn't in crypttab)
# Drives the ordered phases above; shared state flows through `local` vars via
# dynamic scoping. Returns 0 after rendering (OFFLINE devices skip device/fs detail).
show_status() {
    local mapping="$1"
    local device_hint="${2:-}"
    local device="" in_crypttab="NO" keyfile="" options=""
    local container=""   # the LUKS *container* device (header probe target)
    local is_open="CLOSED"
    local state state_c probe_dev valid_c bdev
    local model size logsec physec roflag partname
    local fsline fstype fs_uuid fs_label
    local mountpoints

    _resolve_crypttab
    _resolve_unmanaged
    _detect_open
    _compute_state
    _resolve_probe
    _probe_header
    _probe_backing_device
    _probe_filesystem
    _render_panel
    # Offline crypttab devices have no container to probe: stop after the panel.
    [ "$state" = "OFFLINE" ] && return 0
    _render_device_sections
    _render_mounts
}

# --- main (guarded so the script can be sourced for tests) ---------------
main() {
    # cryptsetup luksDump needs root to read LUKS headers, so header details
    # would come back N/A/INVALID without it. Bail out up-front with a short
    # message rather than printing incomplete output.
    if [ "$(id -u)" -ne 0 ]; then
        echo "luksInspect: this action requires root privileges." >&2
        echo "  Re-run with: sudo $0 $*" >&2
        exit 1
    fi
    if [ $# -ge 1 ]; then
        target="$1"
        # A device path (block device, or any path containing a "/") -> resolve
        # it directly; a bare token (no "/") is a mapping name. crypttab names
        # never contain a slash, so this can't collide with a name.
        if is_block_device "$target" || [[ "$target" == */* ]]; then
            mapping="${target##*/}"
            show_status "$mapping" "$target"
        else
            mapping="$target"
            if ! crypttab_has_mapping "$mapping" 2>/dev/null \
               && ! is_mapper_present "$mapping"; then
                echo "Error: mapping '$mapping' is neither in $CRYPT_FILE nor currently open." >&2
                exit 1
            fi
            show_status "$mapping"
        fi
    else
        if [ ! -r "$CRYPT_FILE" ]; then
            echo "Error: cannot read $CRYPT_FILE (run as root or set CRYPTTAB=...). No mappings to show." >&2
            exit 1
        fi
        echo "=== LUKS status: all mappings in $CRYPT_FILE ==="
        while read -r mapping _dev _rest; do
            [[ "$mapping" =~ ^[[:space:]]*# ]] && continue
            [ -z "$mapping" ] && continue
            show_status "$mapping"
        done < "$CRYPT_FILE"
        echo ""
        echo "${C_BOLD}Legend${C_RESET}"
        echo "  State:    ${C_GREEN}OPENED${C_RESET} / ${C_GREY}CLOSED${C_RESET} / ${C_RED}OFFLINE${C_RESET} (device path missing)"
        echo "  Header:   ${C_GREEN}VALID${C_RESET} / ${C_RED}INVALID${C_RESET} / ${C_YELLOW}N/A${C_RESET} (device missing)"
        echo "  ${C_GREEN}green${C_RESET} = present/yes · ${C_RED}red${C_RESET} = missing/offline · ${C_GREY}grey${C_RESET} = not applicable"
    fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
