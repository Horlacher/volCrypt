#!/usr/bin/env bash
# Build a Debian package from an already-compiled volcrypt binary.
#
# Usage: scripts/package-deb.sh <binary> <version> [output-dir]
#
# The version is used verbatim (strip a leading "v" before calling this).
# DEB_ARCH and MAINTAINER override the detected architecture and the
# control-file maintainer. dpkg-deb must be installed.
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 <binary> <version> [output-dir]" >&2
    exit 2
fi

binary=$1
version=$2
out=${3:-dist}

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/package-env.sh
source "$(dirname "${BASH_SOURCE[0]}")/package-env.sh"
binary=$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")
[ -x "$binary" ] || { echo "error: $binary is not executable" >&2; exit 1; }

case "$version" in
    [0-9]*) ;;
    *) echo "error: Debian version must start with a digit: $version" >&2; exit 1 ;;
esac
case "$version" in
    *[[:space:]/]*) echo "error: invalid Debian version: $version" >&2; exit 1 ;;
esac

case "$(uname -m)" in
    x86_64) default_arch=amd64 ;;
    aarch64|arm64) default_arch=arm64 ;;
    armv7l) default_arch=armhf ;;
    *) default_arch=$(uname -m) ;;
esac
deb_arch=${DEB_ARCH:-$default_arch}
maintainer=${MAINTAINER:-$package_maintainer_default}

command -v dpkg-deb >/dev/null 2>&1 || {
    echo "error: dpkg-deb is not installed" >&2
    exit 1
}

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

pkg=$stage/volcrypt
install -Dm755 "$binary" "$pkg/usr/bin/volcrypt"

install -d "$pkg/usr/share/man/man1"
install -m644 "$root"/man/man1/*.1 "$pkg/usr/share/man/man1/"

install -Dm644 "$root/README.md" "$pkg/usr/share/doc/volcrypt/README.md"
install -Dm644 "$root/CHANGELOG.md" "$pkg/usr/share/doc/volcrypt/CHANGELOG.md"
install -Dm644 "$root/LICENSE" "$pkg/usr/share/doc/volcrypt/copyright"

install -d \
    "$pkg/usr/share/bash-completion/completions" \
    "$pkg/usr/share/zsh/site-functions" \
    "$pkg/usr/share/fish/vendor_completions.d" \
    "$pkg/usr/share/elvish/lib"
"$binary" completions bash > "$pkg/usr/share/bash-completion/completions/volcrypt"
"$binary" completions zsh > "$pkg/usr/share/zsh/site-functions/_volcrypt"
"$binary" completions fish > "$pkg/usr/share/fish/vendor_completions.d/volcrypt.fish"
"$binary" completions elvish > "$pkg/usr/share/elvish/lib/volcrypt.elv"

installed_size=$(du -sk --apparent-size "$pkg" | cut -f1)

mkdir -p "$pkg/DEBIAN"
cat > "$pkg/DEBIAN/control" <<EOF
Package: volcrypt
Version: $version
Architecture: $deb_arch
Maintainer: $maintainer
Installed-Size: $installed_size
Depends: cryptsetup, libc6
Section: utils
Priority: optional
Homepage: https://codeberg.org/horlacher/volCrypt
Description: TUI and CLI for crypttab-managed encrypted volumes
 volCrypt manages encrypted Linux volumes through a keyboard-driven TUI and a
 scriptable CLI built on cryptsetup, dmsetup and lsblk. It treats /etc/crypttab
 entries as named volumes and can inspect, unlock, lock, format and maintain
 LUKS/LUKS2 headers, key slots and crypttab entries.
EOF

mkdir -p "$out"
deb="volcrypt_${version}_${deb_arch}.deb"
deb_opts=()
# Capture first: under `pipefail`, `grep -q` exiting on a match would make
# dpkg-deb's SIGPIPE fail the pipeline.
dpkg_help=$(dpkg-deb --help 2>&1) || true
case "$dpkg_help" in
    *--root-owner-group*) deb_opts+=(--root-owner-group) ;;
esac
dpkg-deb --build "${deb_opts[@]}" "$pkg" "$out/$deb"
( cd "$out" && sha256sum "$deb" > "$deb.sha256" )

echo "$out/$deb"
