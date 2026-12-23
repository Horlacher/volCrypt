# TUI keys

`h` / `F1` / `?` opens a help page (titled `Commands — <view>`) that lists
only the keys that work on the screen you are on; `Esc` (or `q` / `h` / `?` /
`F1`) closes it and returns to that screen unchanged. There is no
all-commands page: close help and open it on another screen to read that
screen's keys. Help does not open while typing — in the volume filter, in
form fields (including the file picker inside them), or in a confirmation
token — where `h`/`?` are ordinary input.

## Tabs

Volumes and Crypttab are peer tabs under one shared header that
highlights the active tab (`●` on Crypttab marks unsaved edits). The
tab keys work the same on both tab screens; dialogs opened from a tab
(inspect, keys, forms) keep their own keys and return to the tab below
them.

| Key              | Action                      |
| ---------------- | --------------------------- |
| `Tab` / `⇧Tab`   | switch tab (cycle)          |
| `1` / `2`        | volumes / crypttab tab      |
| `Esc` / `q`      | volumes tab (from crypttab) |

Switching tabs keeps your place: unsaved crypttab edits are parked and
restored, not discarded. Leaving a dirty crypttab with `Esc`/`q` asks
before discarding, and so does quitting while unsaved crypttab edits
are parked.

## Main screen (Volumes)

| Key              | Action                      |
| ---------------- | --------------------------- |
| `↑`/`↓`, `j`/`k` | move                        |
| `Home` / `End`   | first / last volume         |
| `Enter`          | inspect                     |
| `o` or `u` / `l` | unlock / lock               |
| `O` or `U`       | unlock with options         |
| `K`              | key slots                   |
| `p`              | change passphrase (finds matching slot(s)) |
| `b`              | header backup               |
| `L` / `F2`       | edit LUKS2 label            |
| `f`              | format volume (wizard)      |
| `a` / `Ctrl+O`   | add a file container        |
| `/`              | filter                      |
| `S` / `R`        | cycle sort column / reverse |
| `r` / `F5`       | re-probe                    |
| `,`              | settings                    |
| `M` / `m`        | last result details         |
| `h` / `F1` / `?` | help for this screen        |
| `q`              | quit                        |

Reading the table: each row shows a type glyph (`⚿` LUKS, `▭` file container, `◎` loop, `⬡` LVM), a state glyph (`● open`, `○ closed`, `✕ offline`) and a warning glyph (`✔` no warnings/only info, `⚠`/`✖` with a count when there are several, `·` not assessed). The active sort header is highlighted; on narrow terminals columns drop by priority (identity and state stay, then Size/Device, then Ctab/Label/UUID) and Warn merges into the `St` column below 80 columns. Column widths follow the text they actually hold: Label, Name and UUID share spare width (Label gets the largest share) and stop growing once their content fits. The footer shows the selected volume and its most-used actions on line 1, with the remaining actions in the help popup (grouped into navigation, volume actions and adding volumes); line 2 has fixed navigation hints. While editing a filter (`/`), `Esc` cancels the edit; with a committed filter, `Esc` clears it.

Adding a file container (`a` or `Ctrl+O`): pick an existing regular file. It
is probed and deduplicated against the list by canonical file path, then you
choose: two different files whose headers share a cloned LUKS UUID are listed
as separate rows (the UUID is only used to recognise the same volume listed
under a by-UUID alias that does not resolve to the file path).

- **session only** — the row shows `TMP` in the Ctab column, survives
  refreshes, and disappears when volCrypt exits (marked `temporary` in
  the footer);
- **add to crypttab** — a form with the mapping name (default from the
  file name), key file and `luks,noauto` options; saving writes the entry
  with the usual backup and the row shows `YES`;
- **format file** — files without a recognizable header go straight to
  the format wizard with the file preselected.

Open file containers that are not in crypttab also appear in the list
while open (Ctab `NO`), shown by their backing file; a file formatted in
this session keeps its `TMP` row instead, even while open.

Unlocking a closed volume, end to end:

![Unlock walkthrough](media/story-unlock.webp)

## Crypttab editor

| Key              | Action                                  |
| ---------------- | --------------------------------------- |
| `↑`/`↓`, `j`/`k` | move                                    |
| `c`              | create entry                            |
| `e` / `Enter`    | edit entry                              |
| `d` / `Del`      | delete entry                            |
| `s`              | save with backup                        |
| `Tab` / `⇧Tab`, `1`/`2` | switch tab                 |
| `Esc` / `q`      | volumes tab (a dirty editor asks first) |
| `M` / `m`        | last result details                     |
| `h` / `F1` / `?` | help for this screen                    |

## Format wizard

Opened with `f` from Volumes. Format is a modal flow (not a tab).

Steps: target -> options -> confirm -> post-format.

| Key              | Action                          |
| ---------------- | ------------------------------- |
| `↑`/`↓`, `j`/`k` | select target                   |
| `PgUp` / `PgDn`  | jump 10 targets                 |
| `Home` / `End`   | first / last target             |
| `Enter`          | choose target / open options    |
| `f`              | pick a file container           |
| `r`              | rescan targets                  |
| `Esc` / `q`      | back one step                   |
| `h` / `F1` / `?` | help for this screen            |

Target: pick a block device/partition, an existing file container, or type
a not-yet-existing path to create a new file container. A new file shows a
`size` field in the options (default `1G`, minimum 32MiB); the file is
created sparse with mode `0600` only after confirmation, and creation
fails without touching anything if the path appeared in the meantime.
Existing files are formatted in place and never resized.

Options (form): choose LUKS version, key source, PBKDF mode and (LUKS2)
label. Set **detached header (optional)** to a not-yet-existing absolute path
to write the LUKS header to a separate file (`--header`) instead of the data
device; the parent directory must be private and the data device is still
formatted and guarded as usual. The post-format form suggests
`header=<path>` in the crypttab entry and uses it for "open now". Key source is one of:

- key file (existing path)
- create key file (a new random key file is created on confirmation)
- passphrase (entered twice; never written to disk)

`advanced options` expands cipher, key size, PBKDF parameters and
(LUKS2) subsystem in the same form; collapsing it keeps what was typed
for the next expansion. When the advanced fields are visible, their
values take precedence over the `recommended` PBKDF benchmark.

Confirm: shows target, size, identity, any guard reasons, child
partitions for disks, the destructive warning and the exact `cryptsetup`
plan. Type `FORMAT` to confirm. If guard reasons are present, type the
target short name (e.g. `sda1` or the file name) to explicitly override
the guards. Creating a new container file instead just asks for a simple
Enter confirmation — nothing is overwritten, so there is no destructive
warning and no typed token. The CLI `format` enforces the same disk-child
guards and needs `--force` to override them. Going back (`Esc`) from the confirm
screen discards the typed passphrase for hygiene, so you must retype it
on the options form. An existing key file path is checked when the
options form is submitted, before any confirmation.

Post-format: optionally add a crypttab entry and/or open the volume now.
Adding to crypttab is preselected (`yes` by default). `noauto` is
preselected in the crypttab options for file containers. The `name`
field is the mapper name used when opening right away with a key file,
and the crypttab entry name when adding an entry; a default name that
collides with an existing entry or open mapper is uniquified, and a
typed name that already exists in crypttab is rejected instead of
replacing that entry. Passphrase-formatted volumes open via the unlock
form (the passphrase is not retained), so the mapper then comes from the
crypttab entry name if you added and saved one, otherwise from the
device basename. Rescanning targets (`r`) keeps a previously picked
file container in the list.

## Inspect

Inspect is an accordion under a fixed summary strip (the shared
[display name](naming.md); full mount state; and the worst finding).
Sections are grouped as Volume / Container / Encryption Volume / Storage contents. Overview,
Stack and Filesystem start expanded; Findings starts expanded when there are
findings and collapsed when empty. The other sections start collapsed
with a one-line summary.

Overview rows are State / Mountpoint / Mapper / In crypttab (Mountpoint
and Mapper are shown only when the volume is opened; State includes
`read-only` when the volume is opened read-only). The In-crypttab row carries the keyfile
source: a basename, `sops:<name>` / `agenix:<name>` / `cred:<name>` /
`random` / `keyscript:<name>` / `initrd`, or `passphrase`.

Stack merges every mount's device chain into one tree, from the physical
disk (or file/loop device) down to the mount source. Each layer carries a
type marker (`▣` disk, `▤` partition, `◎` loop, `▥` md/raid, `⬡` LVM,
`⚿` LUKS, `▧` multipath, `▭` file, `▩` filesystem, `◇` subvolume) and shows
only the attributes it introduces: disk model, partition/GPT label, LUKS
header label and format, filesystem label, and one branch per btrfs
subvolume. Labels lead, then the technical name, then attributes: a disk
reads `<model> · <disk> · <size>`, a partition `<label> · <partition> ·
<size>`, the LUKS layer `<header label> · <format>` (the mapper · format
when unlabelled), and a labelled filesystem `<label> · <fstype>`.
Markers and labels are colored by layer kind (blue physical, cyan aggregate,
magenta virtual/loop/file, yellow encryption, green storage contents),
technical names are plain gray, details are dim and sizes cyan, so the parts
of a row do not melt together. An unbranched
chain stays on one row; a node with several children continues on its own
row after `→`, so branches hang under that node instead of under the first
layer of the chain. A size is shown only when it differs from the layer above
by more than 1%, so a LUKS header or a filesystem on the same block device
does not repeat the partition size. A volume with no mounts (locked, or
opened but unmounted) still gets a Stack: the container chain from the
physical ancestor down to the container (down to the mapper when opened),
ending at the closed encryption layer (`⚿ <header label> · <format>`, or
`⚿ <format>` when unlabelled) for a locked volume, without probing anything
inside the payload (no filesystem, subvolume or mapper layers). A file
container is its own `▭` layer even before a loop device is attached. Each
mounted branch ends at its mountpoint (`… → ▩ ext4 → /srv`,
`◇ @media → /mnt/media`), so the tree shows both the device chain and where
it is mounted. It is omitted when the volume reports no device chain at all.

Container groups the outside identity of the volume (device or file path,
model/partition name/GPT label/size, file permissions when the container is a
regular file, loop backing when relevant). The model is also part of the
collapsed one-line summary, truncated to the available width. Volume header shows
encryption/header details (type/version/label/UUID/cipher/key size/PBKDF/
subsystem/requirements); when the on-disk header has no cipher or key size,
the live mapping values are shown as `Cipher (active)` / `Key size (active)`
(and `Type (active)` when it differs from the format row).

Inspect opens instantly from the cached report when one is available and
refreshes in the background (the summary strip shows `⟳ refreshing`); the
first open of a volume still probes once. Actions invalidate the cached
report and re-probe automatically, preserving folds and selection. `r`
forces a background refresh.

Filesystem is shown for opened volumes; for a closed volume it lists only
unmounted LVs outside the closed payload (fstab targets stay in the fstab
section) and is omitted when there is nothing to mount. An offline volume has
no Filesystem section: its devices do not exist, so nothing can be mounted. It
groups mounts by filesystem instance: btrfs subvolumes and bind mounts share
one bar, separate partitions each get their own aligned bar, and a
missing usage result shows a placeholder bar without shifting the other
rows. Every group also lists each of its mountpoints on its own line, so a
single-mount filesystem still shows where it is mounted. For Btrfs, space usage comes from `btrfs filesystem usage` (chunk
accounting, no tree walk) when `btrfs-progs` is installed; without it volCrypt
falls back to `df` and marks the value as an estimate. Each filesystem group
also shows its UUID and label on a dim detail line when known. When a mounted
LV is thin-provisioned, the pool's data/metadata usage is shown once per pool.
The LVM section lists the volume groups, logical volumes and thin pools that
intersect the inspected volume's stack; a thin pool at 90% or more also appears
in Findings.

Collapsed chapter previews carry the gist without expanding: Filesystem
shows the filesystem size and free percentage — with several filesystems
mounted it shows the worst (least-free) one, not an average, so a full
partition cannot hide behind an empty one. A filesystem at 90% or more
used also raises a finding (error at 98% or more). A Btrfs `df` estimate is
reported as an info finding instead, because `df` can over- or under-report
shared extents.

When a LUKS2 reencryption is interrupted, mutating actions are suppressed and
inspect shows an `reencryption-in-progress` finding. The only volume action is
`E` (resume), which shows the `volcrypt reencrypt --resume ...` command to run
in a terminal (the TUI does not auto-resume).

Filesystem also lists what is not mounted yet: unmounted LVs, the opened
mapper's own filesystem, unmounted filesystems on partitions or nested block
devices inside the opened payload, plus unmounted fstab
targets for this volume. `Enter` on such a row mounts it — via its fstab
target when one matches, otherwise the directory picker opens (starting at
`/mnt`, `Space`/`x`/`s` choose a directory, `O` creates one) and the device
is mounted at the chosen target with an explicit `mount <device> <target>`;
inspect then refreshes. The CLI prints the same available rows (no action)
and `inspect --json` carries them in the additive `available` field.

Hardware sources (when present) lists configured FIDO2/TPM2/PKCS#11
options, keyscript and block-device key sources; secret PIN values are
never shown.

The fstab section is an aligned grid (`Target | Spec | Type | Options`).
Mounted entries show a check marker and have no action (browse them from
Filesystem); unmounted entries keep `Enter` to mount.

The Key slots section shows enabled slots as an aligned grid (slot, kind,
PBKDF, iterations, memory, threads, token; missing values as `--`). For a
normal slot, `Enter` opens the edit-keyslot form prefilled with that slot and
`r` opens the guarded remove form. For a token-bound slot, `Enter` shows the
token, re-derive is not offered, and `r` removes the slot and its exclusive
token(s) after a verified header backup and token export (typed confirmation).
A token that also unlocks another slot is kept (listed in the confirmation and
result) and its reference to the removed slot becomes stale until re-enrolled.
The section header offers `c` to create a new key and `K` to open the full Keys screen.

The Tokens section is an aligned grid (`Token | Type | Slot | Detail`). Slot
lists the linked keyslots (`--` when none, `(missing)` when a link points at a
slot that no longer exists). Detail is a handler-aware summary (FIDO2 relying
party/PIN/presence/verification, TPM2 PCR policy/PIN/pcrlock, the PKCS#11 URI,
or the first metadata pairs for unknown handlers). `Enter` opens the token
dialog with every stored handler field: known fields get friendly labels,
unknown ones stay raw and sorted, long base64 values are shortened and
secret-named values are masked. The header stores no authenticator name or
vendor, so the dialog never claims one.

| Key              | Action                          |
| ---------------- | ------------------------------- |
| `Esc` / `q` / `⌫` | back                           |
| `↑`/`↓`, `j`/`k` | move between rows               |
| `Home` / `End`   | first / last row                |
| `PgUp` / `PgDn`  | move by 10 rows                 |
| `Tab` / `⇧Tab`   | next / previous section header  |
| `Space` / `Enter` | fold / unfold a section header |
| `E` / `C`        | expand all / collapse all       |
| `r`              | refresh (or remove the selected key-slot row) |
| `Enter`          | primary action of the selected row: browse a mount, mount an fstab/available row (picker when no fstab target matches), edit a key slot, or fold a section header — never destructive |
| `u`              | unlock, or unmount on a mount row |
| `U`              | unlock with options             |
| `l`              | lock                            |
| `K` / `p` / `b`  | manage keys / change passphrase (finds matching slot(s)) / backup header |
| `v`              | verify header backup (VolumeHeader row or header) |
| `L` / `R`        | edit label / restore header (destructive flows keep their typed confirmations) |
| `G`              | repair header metadata (VolumeHeader / invalid-header finding; backup first, typed `REPAIR`) |
| `X`              | upgrade a LUKS1 header to LUKS2 (destructive; backup + convert + verify) |
| `e` / `c`        | edit crypttab entry / create crypttab entry (`e` is shown when an entry exists, `c` when adding one) |
| `c`              | create a key on the Key slots header |
| `Enter` / `x` / `d` | on a token row: show details / export / remove (removal also removes slots only this token unlocks; a key source is required in that case; shared slots are kept and listed) |
| `i`              | on the Tokens header: import a token JSON file |
| `M`              | last result details             |
| `h` / `F1` / `?` | help for this screen            |

## Keys screen (`K`)

| Key               | Action                      |
| ----------------- | --------------------------- |
| `Esc` / `q` / `⌫` | back                        |
| `↑`/`↓`, `j`/`k`  | select key slot             |
| `c`               | create key slot             |
| `e` / `Enter`     | edit keyslot                |
| `t`               | test key slot               |
| `d`               | re-derive PBKDF (LUKS2)     |
| `r` / `Del`       | remove key (destructive)    |
| `b`               | backup header               |
| `R`               | restore header (destructive)|
| `v`               | verify header backup        |
| `w`               | wipe all keys (destructive) |
| `M` / `m`         | last result details        |
| `h` / `F1` / `?`  | help for this screen        |

Creating a key (`c`) uses cryptsetup's defaults unless `advanced options` is set
to `yes`. That expands optional PBKDF fields (PBKDF, time cost, memory, parallel
threads, or PBKDF2 iterations); collapsing the section drops the hidden values,
so they are never passed to `cryptsetup`. With a key-file source, the path field
is prefilled with the next free `<key directory>/<display name>.key`
(`-1`, `-2`, ... when taken). Submitting creates a random 64-byte key file
(mode `0600`) there before `cryptsetup` runs; Change key creates it only after
you confirm, and a failed operation removes it again. An existing file is never
overwritten; to reuse one, choose it explicitly.

Key sources can be a passphrase or key file. On LUKS2 volumes with an attached
header, hardware tokens are also offered where supported: FIDO2/TPM2 enrollment
for new keys (`systemd-cryptenroll`), FIDO2/TPM2 authorization for supported
token-only operations (test key, add key, crypttab keyfile creation), and
FIDO2/TPM2 unlock authorization for token removal / wipe-slot
(`systemd-cryptenroll --wipe-slot`). Hardware authorize is unavailable when the
slot removal also removes token objects. PKCS#11 enrollment is not offered yet
(systemd-cryptenroll token discovery was not available on the verification
host). Hardware choices are shown disabled with a reason when they cannot work
(non-LUKS2 volumes show `Hardware keys need a LUKS2 header.`, detached header,
missing/old systemd, missing systemd token handler, or no configured token).
The handler plugins are named `libcryptsetup-token-systemd-*.so`.
`VOLCRYPT_CRYPTSETUP_TOKEN_PATH` is resolved first, and the resolved directory
and its ancestors must be root-owned without group/world write (sticky
directories excepted) and without POSIX ACL grants before it is used. Convert
to LUKS2 is passphrase/key-file only. PIN/touch prompts run in the handed-over terminal
after the TUI temporarily steps aside; PINs and passphrases are never passed
via argv, logs, or JSON. After enrollment volCrypt confirms the new token
appeared and can add matching crypttab options to a single matching entry
(opened dirty in the Crypttab tab; nothing is written without explicit save).
Token unlock remains CLI-only (`volcrypt open`).

Testing a key (`t`) opens a form for the selected slot and shows the
`cryptsetup` verdict in a dialog for both pass and fail.

Re-deriving a keyslot's PBKDF (`d`, LUKS2 only) re-derives the slot with new
parameters without changing the passphrase. The form shows the current slot KDF
and the target before you confirm. It takes a verified header backup first,
verifies the key before and after, and needs the typed `CONVERT` token
(`CONVERT LAST` for the last enabled slot). Argon2id keyslots can make a volume
unbootable with boot loaders that only support PBKDF2 (GRUB), so keep a recovery
path.

Removing a key slot, end to end:

![Key removal walkthrough](media/story-keys.webp)

## Settings (`,`)

| Key                  | Action                                          |
| -------------------- | ----------------------------------------------- |
| `Esc` / `q`          | back                                            |
| `↑`/`↓`, `j`/`k`     | select                                          |
| `←`/`→`, `+`/`-`     | change value                                    |
| `Enter`              | edit / toggle                                   |
| `F2` / `Ctrl+O`      | browse path (key directory / backup directory / crypttab path rows only) |
| `h` / `F1` / `?`     | help for this screen                            |

Rows: unlock target (seconds), probe workers, color, key directory,
backup directory, crypttab path. `key directory` is used both for generated
random keyfiles and as the default starting directory when opening key files.
`backup directory` is the root for header backups, token exports and crypttab
copies.

## Status line

Successful actions report on a one-line status at the bottom of the screen
and return to the previous view; no key press is needed. The line clears on
the first key after a short minimum display time (`M` and help excepted), and
never expires while idle. `M` (or `m` where that key is free) reopens the full
command output while the line is shown. Failures, warnings and destructive
successes (wipe, restore header, format) stay in a dialog that has to be
acknowledged.

## Dialogs and forms

Path fields in dialogs (key files, header backup/restore, crypttab path) open a
built-in file browser with `F2` (or `Ctrl-O`) — no external file manager needed.
That is form-field-only: on the Volumes screen `F2` edits the label instead and
`Ctrl+O` is the add-file-container shortcut. Forms submit with `Enter` and
cancel with `Esc`; help stays out of the way while anything is being typed.
