# Screenshots

The TUI rendered from fixture data at 100×35 cells (`ratatui::TestBackend`), except
the fully expanded inspect reference, which is 100×98 so the whole accordion fits.
No real device is touched, but the widgets, layout and popup layering are the real
ones: dialogs are drawn over the dimmed screen below them, exactly as in the running
TUI.

![Animated preview](media/preview.webp)

The animated preview is a short teaser: main screen, inspect, inspect with findings,
inspect with the key-slot grid expanded.

## Main screen

![Main screen](media/main.svg)

Volumes and Crypttab are peer tabs in the header (the active tab is highlighted and
the volume count follows). The merged crypttab + disk-scan table shows ten volumes
covering the interesting states (open/closed/offline), LUKS1/LUKS2/BitLocker/plain,
crypttab-managed (`YES`), standalone (`NO`) and session (`TMP`) rows, and
clean/warn/error/not-assessed findings. Type, state and warning are shown with
glyphs; the selected row is marked with `▶` and shown in bold. The two-line footer
summarizes the selected volume (format, keys, mount) and its actions on line 1,
with fixed navigation hints on line 2.

## Inspect

![Inspect panel](media/inspect.svg)

Opened with `Enter`, inspect shows everything known about one volume as a
collapsible accordion under a fixed summary strip (volume label/mapper, full
mount state, worst finding): Overview and Filesystem are expanded by default, and
Findings opens when it has findings but starts collapsed when empty. The other
sections (Container, volume header, key slots, tokens, hardware sources,
crypttab, LVM, fstab) start collapsed with a one-line summary.
Filesystem groups mounts by filesystem (shared btrfs subvolumes get one bar) and
shows UUID/label details; the LVM section lists the relevant volume groups,
logical volumes and thin pools.

![Full inspect](media/inspect-full.svg)

The same panel with every section expanded, on a taller canvas: the keyfile comes
from SOPS, the Stack shows one disk with three partition branches (a shared btrfs
with three subvolume mounts, a thin-provisioned LVM, an ext4 root), the key-slot
grid has a token-bound slot selected (with a second PBKDF2 slot flagged by
Findings), and Findings is open with both warnings.

## Key slots

![Key slots](media/keys.svg)

`K` lists the header's key slots with their PBKDF parameters. The yellow line warns
when no header backup exists yet.

## Unlock

![Unlock dialog](media/unlock.svg)

`u` unlocks a closed volume with a passphrase or a key file. The source field switches
between the two, and the passphrase is masked.

## Remove key

![Remove key dialog](media/key-dialog.svg)

`r` on the keys screen removes one slot. An existing key (passphrase or key file) has
to authorize the removal.

![Remove key confirmation](media/key-confirm.svg)

Removing a slot is destructive, so the resolved command is shown and `remove` has to
be typed.

![Remove key result](media/key-removed.svg)

The result message reports the outcome once the command ran.

## Create key

![Add key dialog](media/add-key-dialog.svg)

`c` creates a slot. The existing key is a passphrase or key file; the new source can be a
passphrase, key file, FIDO2 token, or TPM2 chip. Hardware enrollment uses
`systemd-cryptenroll` (LUKS2 only, no detached header) and can add matching crypttab token
options. The `slot` field is empty for the next free slot, and the optional PBKDF
parameters stay hidden (cryptsetup defaults apply) until `advanced options` is set to
`yes`.

![Add key (TPM2) dialog](media/add-key-hardware-dialog.svg)

With a hardware source selected, volCrypt shows the TPM2/FIDO2 device and policy fields
and can add the matching crypttab token options.

## File picker

![File picker](media/picker.svg)

`F2` in a path field opens the built-in browser; directories are cyan and the filter
works like the main table's `/` search.

## Destructive confirmation

![Wipe keys confirmation](media/confirm.svg)

Wiping keys, restoring a header or formatting require typing a confirmation token.
The dialog names the device and explains what is lost.

## Format wizard

![Format wizard](media/format.svg)

`f` on Volumes opens the modal format wizard (Format is no longer a tab).
Choose a whole disk/USB stick, a partition or a file container, then set the
LUKS version, key source (existing key file, a new key file or a passphrase),
PBKDF mode and optional advanced parameters. The destructive confirmation lists
the target, size, identity, guard warnings, child partitions for disks and the
exact `cryptsetup` plan; typing `FORMAT` (or the target name when guards apply)
confirms it. Afterwards the volume can be opened and added to crypttab.

## Crypttab editor

![Crypttab editor](media/crypttab.svg)

The Crypttab tab (`2`, or `Tab` to cycle) edits `/etc/crypttab` in place. Key files
are colored by existence, and a modified document is marked `[modified]` until saved
(with an automatic backup); switching tabs parks the edits instead of losing them.

## Help

![Help](media/help.svg)

`h` (or `F1`/`?`) lists the shortcuts for the current screen only — here the
Volumes keys, under `Commands — Volumes`.

## Settings

![Settings](media/settings.svg)

`,` edits the crypttab path, color mode, the target unlock time for
new LUKS keys, the probe worker count, the key directory used for generated
and browsed key files, and the backup directory used for header backups, token
exports and crypttab copies.

## Result messages

![Result message](media/message.svg)

Command results and errors are shown as a popup with the relevant output; `$` lines
are the commands that were run.

## Regenerating

```sh
cargo run --bin gen-screenshots      # writes docs/media/*.svg (refresh before a release)
scripts/gen-preview.sh              # rebuilds all WebP animations
scripts/gen-preview.sh preview      # only docs/media/preview.webp
scripts/gen-preview.sh story-keys   # only docs/media/story-keys.webp
scripts/gen-preview.sh story-unlock # only docs/media/story-unlock.webp
```

The frame lists live at the bottom of `gen-preview.sh`; keep each animation a
teaser rather than a tour of every screen. It needs `rsvg-convert` and
`img2webp` (`RSVG_CONVERT` / `IMG2WEBP` override the binaries).
