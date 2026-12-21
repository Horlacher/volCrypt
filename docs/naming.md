# Volume naming

Every volume has one display name, shared by the volume list, the inspect
title, crypttab and the CLI. The name is a human handle; the UUID stays in the
UUID column and in the header details, and is never used as the name.

> **Status:** the ladder is the target model. Today the volume list shows the
> mapping name (`luks-<uuid>` for auto-opened volumes) and the inspect title
> prefers the LUKS2 label. CLI display-name aliases are not implemented yet.

## Identity and name

Each row keeps two separate values:

- **key** - the stable identity used for actions and lookups: the mapper name
  while open, the crypttab name when configured, otherwise the container path
  plus the header UUID (or offset) for volumes on the same container.
- **name** - the display name derived from the ladder below. It can change when
  a label is edited or another volume is attached, but not when a volume is
  opened or closed.

## The ladder

First match wins:

1. **crypttab mapping name** - the operational name, unique within the file and
   the argument the CLI already accepts.
2. **LUKS2 header label** - intrinsic to the volume and readable without
   opening it.
3. **nearest container name** - the LV (`vg/lv`), the container file path, the
   block device path; a detached header's file name when the data device is
   shared.

Only names that survive open/close are used. The filesystem label exists only
while the volume is open, and the mapper name exists only while it is open (and
can change when it is reopened), so neither is a display name. Both remain
accepted as CLI aliases, never as the row name.

Labels are not unique, so the ladder is followed by a **uniqueness pass** over
the whole list:

- crypttab names are reserved first;
- every duplicate is suffixed with its container: `name@container`, shortened
  to the shortest unique suffix (`lv1`, then `vg0-lv1`, then
  `nvme0n1p8/vg0-lv1`);
- no duplicate keeps the bare name: two volumes labelled `cachy` become
  `cachy@nvme0n1p8` and `cachy@sda1`, so a bare `cachy` can never silently pick
  one;
- when even the nearest container is shared (two headers on one device,
  volumes stacked at different offsets), the suffix is `#<short-uuid>` or
  `#<offset>`. This is the only place a UUID fragment appears, and only as a
  discriminator;
- a shared parent label such as `LVMCONTAINER` is context, never the base name
  (it may appear in the container suffix).

## Examples

| Situation | Derived name |
| --------- | ------------ |
| LUKS2 label `cachy`, not in crypttab, mapper `luks-39a2…` | `cachy` |
| same volume, crypttab entry named `cryptroot` | `cryptroot` (label stays in the Label column) |
| two unlabelled LUKS volumes on `vg0/lv1` and `vg0/lv2` | `lv1`, `lv2` |
| `lv1` also exists in `vg1` | `vg0-lv1`, `vg1-lv1` |
| two headers on `/dev/nvme0n1p8` at different offsets | `nvme0n1p8#39a2`, `nvme0n1p8#8fc9` |
| file container `/srv/vault.img`, no label | `vault` |
| second `vault.img` in `/backup` | `vault@srv`, `vault@backup` |
| closed `/dev/sda1`, no label, no crypttab | `sda1` |
| open as `shared`, no label, container `/dev/nvme0n1p6` | `nvme0n1p6` (`shared` stays a CLI alias) |
| same volume after `close` and reopen under another mapper | unchanged |

A partition is not a volume identity: LVM, nested LUKS, detached headers and
file containers can all put several volumes under one partition or file. That
is why the ladder uses the nearest container, and why the key includes the
header when the container is shared.

## CLI names

The CLI accepts the stable identity forms: crypttab mapping name, mapper name,
device or container path, `UUID=` (and unique UUID prefixes), `LABEL=`,
`PARTUUID=` and `PARTLABEL=`. `LABEL=` resolves through `findfs`/`blkid` and
`/dev/disk/by-*`, so it is the block or filesystem label, not the LUKS header
label.

Display names are a convenience alias only when they resolve to exactly one
volume: exact crypttab/mapper/path/specifier targets are tried first, so a
label can never shadow them, and an ambiguous display name is an error that
lists the candidates instead of picking the first. Scripts should use stable
identities, because a display name changes when a label is edited or a peer
volume is attached.
