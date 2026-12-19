#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

fail() {
  echo "docs check: $*" >&2
  exit 1
}

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || fail "could not read version from Cargo.toml"

echo "==> checking relative markdown links"
link_errors=0
while IFS= read -r file; do
  dir=$(dirname "$file")
  # Extract markdown link targets: [text](target) and ![alt](target)
  while IFS=$'\t' read -r lineno target; do
    # strip optional title ("..." or '...')
    target=$(printf '%s\n' "$target" | sed -E "s/[[:space:]]+[\"'].*[\"'][[:space:]]*$//")
    # ignore external links, pure anchors, and absolute paths
    case "$target" in
      http://*|https://*|mailto:*|\#*|/*|"") continue ;;
    esac
    # strip anchor fragment
    path_part=${target%%#*}
    [ -n "$path_part" ] || continue
    resolved="$dir/$path_part"
    if [ ! -e "$resolved" ]; then
      echo "$file:$lineno: broken relative link '$target' (resolved: $resolved)" >&2
      link_errors=1
    fi
  done < <(python3 - "$file" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8").read()

# Mask fenced code blocks but preserve newlines so line numbers stay stable.
masked = []
fence = None
for line in text.split("\n"):
    if fence is None:
        m = re.match(r"^\s{0,3}([`~]{3,})", line)
        if m:
            fence = m.group(1)
            masked.append("")
        else:
            masked.append(line)
    else:
        masked.append("")
        m = re.match(r"^\s{0,3}([`~]{3,})[ \t]*$", line)
        if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
            fence = None

# Mask inline code spans (cheap false-positive guard).
masked_text = re.sub(
    r"`[^`\n]+`", lambda m: " " * len(m.group(0)), "\n".join(masked)
)

# Scan across newlines so wrapped links are not missed.
for m in re.finditer(r"!?\[[^\]]*\]\(([^)]*)\)", masked_text, re.DOTALL):
    lineno = masked_text[: m.start()].count("\n") + 1
    target = " ".join(m.group(1).split())
    print(f"{lineno}\t{target}")
PY
  )
done < <(printf '%s\n' README.md; find docs -type f -name '*.md' | sort)

[ "$link_errors" -eq 0 ] || fail "broken relative markdown links found"

echo "==> checking version references in docs/ and man/"
version_errors=0
while IFS= read -r file; do
  while IFS=: read -r lineno line; do
    # find version-like tokens vX.Y.Z or X.Y.Z
    while IFS= read -r found; do
      [ -n "$found" ] || continue
      # normalize leading v
      norm=${found#v}
      if [ "$norm" != "$version" ]; then
        echo "$file:$lineno: stale version reference '$found' (expected $version)" >&2
        version_errors=1
      fi
    done < <(printf '%s\n' "$line" | grep -Eo '(^|[^0-9A-Za-z.])v?[0-9]+\.[0-9]+\.[0-9]+([^0-9A-Za-z.]|$)' | grep -Eo 'v?[0-9]+\.[0-9]+\.[0-9]+' || true)
  done < <(grep -nE '(^|[^0-9A-Za-z.])v?[0-9]+\.[0-9]+\.[0-9]+([^0-9A-Za-z.]|$)' "$file" || true)
done < <(find docs man -type f \( -name '*.md' -o -name '*.1' \) | sort)

[ "$version_errors" -eq 0 ] || fail "stale version references found (docs/man must match Cargo.toml version $version; CHANGELOG history is exempt)"

echo "==> checking testing.md claim-to-test map covers tests/*.rs"
map_errors=0
for test_file in tests/*.rs; do
  base=$(basename "$test_file")
  if ! grep -Fq "\`tests/$base\`" docs/testing.md; then
    echo "docs/testing.md: missing test file in claim-to-test map: tests/$base" >&2
    map_errors=1
  fi
done
[ "$map_errors" -eq 0 ] || fail "testing.md claim-to-test map is incomplete"

echo "==> checking generated man pages are up to date"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo run --quiet --example gen-man -- "$tmp" >/dev/null
if ! diff -ru man/man1 "$tmp"; then
  fail "man/man1 is out of date; run: cargo run --example gen-man"
fi


echo "docs check: ok"
