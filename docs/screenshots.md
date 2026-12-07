# Screenshots

Static SVG screenshots are generated deterministically from `ratatui::TestBackend` + fixture data (no real devices).

```sh
cargo run --bin gen-screenshots          # writes docs/media/*.svg
cargo run --bin gen-screenshots out/dir  # custom output dir
```

The animated `docs/media/preview.webp` is assembled from those SVGs with external tools (not required for normal tests):

```sh
for name in main inspect key-dialog add-key-dialog help; do
  rsvg-convert -o "/tmp/$name.png" "docs/media/$name.svg"
done
img2webp -loop 0 -d 2500 /tmp/main.png -d 2500 /tmp/inspect.png \
  -d 2500 /tmp/key-dialog.png -d 2500 /tmp/add-key-dialog.png \
  -d 2500 /tmp/help.png -o docs/media/preview.webp
```

Requires `rsvg-convert` (librsvg) and `img2webp` (libwebp).
