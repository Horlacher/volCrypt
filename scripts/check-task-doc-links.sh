#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

fail() {
  echo "task-doc links: $*" >&2
  exit 1
}

echo "==> checking relative markdown links under .devtools-projectdocs"
link_errors=0
while IFS= read -r file; do
  dir=$(dirname "$file")
  while IFS=: read -r lineno match; do
    target=$(printf '%s\n' "$match" | sed -E 's/.*\(([^)]+)\).*/\1/')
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
  done < <(grep -nEo '!?[[][^]]*[]][(][^)]*[)]' "$file" || true)
done < <(find .devtools-projectdocs/ -type f -name '*.md' | sort)

[ "$link_errors" -eq 0 ] || fail "broken relative markdown links found in .devtools-projectdocs"
echo "task-doc links: ok"
