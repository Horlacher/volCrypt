#!/usr/bin/env bash
# Build an RPM package from an already-compiled volcrypt binary.
#
# Usage: scripts/package-rpm.sh <binary> <version> [output-dir]
#
# rpmbuild must be installed. RPM_ARCH overrides the detected architecture and
# PACKAGER overrides the spec Packager field.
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
    *[[:space:]/]*) echo "error: invalid RPM version: $version" >&2; exit 1 ;;
esac

# The RPM Version field must not contain a hyphen.
rpm_version=${version//-/_}

case "$(uname -m)" in
    x86_64|aarch64) default_arch=$(uname -m) ;;
    armv7l) default_arch=armv7hl ;;
    *) default_arch=$(uname -m) ;;
esac
rpm_arch=${RPM_ARCH:-$default_arch}
packager=${PACKAGER:-$package_maintainer_default}

command -v rpmbuild >/dev/null 2>&1 || {
    echo "error: rpmbuild is not installed" >&2
    exit 1
}

topdir=$(mktemp -d)
trap 'rm -rf "$topdir"' EXIT
mkdir -p "$topdir"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

payload=$topdir/SOURCES/payload
install -Dm755 "$binary" "$payload/usr/bin/volcrypt"

install -d "$payload/usr/share/man/man1"
install -m644 "$root"/man/man1/*.1 "$payload/usr/share/man/man1/"

install -Dm644 "$root/README.md" "$payload/usr/share/doc/volcrypt/README.md"
install -Dm644 "$root/CHANGELOG.md" "$payload/usr/share/doc/volcrypt/CHANGELOG.md"
install -Dm644 "$root/LICENSE" "$payload/usr/share/licenses/volcrypt/LICENSE"

install -d \
    "$payload/usr/share/bash-completion/completions" \
    "$payload/usr/share/zsh/site-functions" \
    "$payload/usr/share/fish/vendor_completions.d" \
    "$payload/usr/share/elvish/lib"
"$binary" completions bash > "$payload/usr/share/bash-completion/completions/volcrypt"
"$binary" completions zsh > "$payload/usr/share/zsh/site-functions/_volcrypt"
"$binary" completions fish > "$payload/usr/share/fish/vendor_completions.d/volcrypt.fish"
"$binary" completions elvish > "$payload/usr/share/elvish/lib/volcrypt.elv"

cat > "$topdir/SPECS/volcrypt.spec" <<EOF
Name:           volcrypt
Version:        $rpm_version
Release:        1%{?dist}
Summary:        TUI and CLI for crypttab-managed encrypted volumes
License:        AGPL-3.0-or-later
URL:            https://codeberg.org/horlacher/volCrypt
Packager:       $packager
Requires:       cryptsetup
BuildArch:      $rpm_arch

%description
volCrypt manages encrypted Linux volumes through a keyboard-driven TUI and a
scriptable CLI built on cryptsetup, dmsetup and lsblk. It treats /etc/crypttab
entries as named volumes and can inspect, unlock, lock, format and maintain
LUKS/LUKS2 headers, key slots and crypttab entries.

%install
mkdir -p %{buildroot}
cp -a %{_sourcedir}/payload/. %{buildroot}/

%files
%{_bindir}/volcrypt
# brp-compress gzips man pages before %files is checked, so match both.
%{_mandir}/man1/*
%{_datadir}/bash-completion/completions/volcrypt
%{_datadir}/zsh/site-functions/_volcrypt
%{_datadir}/fish/vendor_completions.d/volcrypt.fish
%{_datadir}/elvish/lib/volcrypt.elv
%{_datadir}/doc/volcrypt/*
%{_datadir}/licenses/volcrypt/*
EOF

# Pin the install prefix so the macros expand to /usr even when rpmbuild
# itself lives outside /usr (for example in a Nix profile).
rpmbuild -bb --define "_topdir $topdir" --define "_prefix /usr" \
    "$topdir/SPECS/volcrypt.spec"

shopt -s nullglob
rpms=("$topdir"/RPMS/*/*.rpm)
shopt -u nullglob
if [ "${#rpms[@]}" -ne 1 ]; then
    echo "error: expected one RPM, found ${#rpms[@]}" >&2
    exit 1
fi

mkdir -p "$out"
rpm=${rpms[0]}
cp "$rpm" "$out/"
rpm=$(basename "$rpm")
( cd "$out" && sha256sum "$rpm" > "$rpm.sha256" )

echo "$out/$rpm"
