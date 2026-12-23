#!/usr/bin/env bash
# Assemble the animated WebP previews from generated SVG screenshots.
#
# Generate the screenshots first with `cargo run --bin gen-screenshots`.
# Requires rsvg-convert (librsvg) and img2webp (libwebp); override the
# binaries with RSVG_CONVERT / IMG2WEBP, and the per-frame delay with
# PREVIEW_DELAY_MS.
#
# Usage: gen-preview.sh [preview|story-keys|story-unlock|all]   (default: all)
#
# preview       a short tour: main -> inspect -> findings -> key slots
# story-keys    removing a key slot and its result
# story-unlock  unlocking a closed crypttab volume
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
media="$root/docs/media"
rsvg_convert=${RSVG_CONVERT:-rsvg-convert}
img2webp=${IMG2WEBP:-img2webp}
delay=${PREVIEW_DELAY_MS:-2500}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

render() {
    local output=$1
    shift
    local frames=("$@")
    local args=(-loop 0)
    for name in "${frames[@]}"; do
        local svg="$media/$name.svg"
        if [ ! -f "$svg" ]; then
            echo "error: $svg not found; run cargo run --bin gen-screenshots" >&2
            exit 1
        fi
        "$rsvg_convert" -o "$tmp/$name.png" "$svg"
        args+=(-d "$delay" "$tmp/$name.png")
    done
    "$img2webp" "${args[@]}" -o "$media/$output"
    echo "wrote $media/$output"
}

preview=(main preview-inspect inspect-findings inspect-keyslots)
story_keys=(main inspect keys key-dialog key-confirm key-removed)
story_unlock=(story-unlock-main story-unlock-inspect unlock story-unlock-ok)

case "${1:-all}" in
    preview) render preview.webp "${preview[@]}" ;;
    story-keys) render story-keys.webp "${story_keys[@]}" ;;
    story-unlock) render story-unlock.webp "${story_unlock[@]}" ;;
    all)
        render preview.webp "${preview[@]}"
        render story-keys.webp "${story_keys[@]}"
        render story-unlock.webp "${story_unlock[@]}"
        ;;
    *)
        echo "usage: $0 [preview|story-keys|story-unlock|all]" >&2
        exit 2
        ;;
esac
