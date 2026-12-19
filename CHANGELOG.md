# Changelog

All notable changes to volCrypt are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- On Volumes, `Ctrl+O` is an alias for `a` (add file container); in forms and
  Settings it still opens the path picker.

### Changed

- Inspect's Stack also renders for locked volumes: the container chain runs
  from the physical ancestor down to the container and ends at the closed
  encryption layer, without probing the filesystem, subvolumes or mapper
  inside the payload. JSON gains an additive `device.stack` companion.
- Inspect's Stack now includes file containers (`▭` layer, even without a
  loop device) and appears for opened-but-unmounted volumes, styles each row
  by role (layer-kind color, gray names, dim details, cyan sizes) instead of
  one flat run, and leads every layer with its label before the technical
  name (`<model> · <disk>`, `<label> · <partition>`,
  `<header label> · <format>` (mapper only when unlabelled),
  `<label> · <fstype>`).
- Inspect's Stack column aligns with field labels, branch rows indent one
  step under their chain, and a filesystem type uses the same dim style as
  the LUKS format.
- Long Stack rows break before a `→` chain arrow when they wrap, so an arrow
  never dangles at the end of a line.

### Fixed

- A file formatted in the TUI stays in the Volumes list for the rest of the
  session as a `TMP` row when it is not added to crypttab or opened; the row
  survives refresh and open→lock, is not duplicated when the same file is
  already listed as a session, crypttab or open standalone row, and a
  crypttab entry still wins (`YES`). A detached header's known header is
  kept when refresh can only probe the data file.

## [0.5.0] - 2026-12-16

### Added

- Format is now a modal wizard opened with `f` from Volumes instead of a
  tab: target -> options -> confirm -> post-format. The target picker lists
  disks, partitions and file slots; options and advanced forms cover
  passphrase and key-file sources; the post-format form can add a crypttab
  entry and/or open the volume. Guards (disk children, in-use targets, file
  safety) are re-checked at confirmation, and the post-format mapper name is
  uniquified or rejected. The path picker gained directory and read-only
  modes.
- File-container support: regular files are probed, sized and listed like
  block devices (including open loop-backed mappers not in crypttab, shown
  by backing file). The TUI gains an `a` add-file flow with session-only
  (`TMP`) rows or a new crypttab entry. `format --size` creates a new 0600
  sparse container file (minimum 32MiB, reported in JSON), and the format
  wizard can create new file containers after confirmation. Existing files
  are never resized, and formatting a file with a LUKS header or loop
  attachment is guarded.
- The key directory used for generated and browsed key files is
  configurable in the TUI settings and persisted with the other settings.
- Inspect is now a sectioned accordion (Overview, Capacity and Findings
  open by default) with a row cursor, `Tab` section jumps, fold controls
  (`Space`/`E`/`C`), a scrollbar, a fixed summary strip and page-wide
  aligned fields with hanging-indent wrapping; the CLI inspect output
  prints the same sections in the same order.
- Inspect capacity is grouped by filesystem instance with aligned usage
  bars (green/yellow/red at 80%/90%), a responsive column ladder and
  placeholder bars when `df` data is missing; btrfs subvolumes share one
  bar. Thin-pool data/metadata usage is shown once per pool in Capacity and
  in the new LVM section (relevant VGs, LV sizes/free space), with a finding
  at ≥90% pool usage (error at ≥98%). Chapter previews show size and free
  space - the worst (least-free) filesystem, never an average - and a
  filesystem at ≥90% used raises a finding (error at ≥98%), mirroring the
  thin-pool thresholds.
- Inspect Capacity also lists unmounted filesystems that can be mounted - LVs
  (and the opened mapper's own filesystem) with a known filesystem, plus
  unmounted fstab targets. `Enter` mounts via the matching fstab target when
  there is one, and otherwise opens the directory picker and mounts the
  device at the chosen target (`mount <device> <target>`). The CLI prints the
  same rows and `inspect --json` gains the additive `available` field.
- Mount rows in Inspect can be browsed read-only with `Enter` (`u`
  unmounts), opening the built-in picker at the mountpoint; browsing never
  writes a path anywhere. Mounted fstab rows also browse with `Enter`.
- Inspect opens from a per-device cache and refreshes in the background
  (generation-guarded, folds and selection preserved); actions invalidate
  the cache and re-probe automatically, and a failed refresh keeps the last
  good report.
- The Backing device section now shows the disk model for partitions and
  mappers too: `MODEL`/serial/WWN are fetched in one batched `lsblk` call
  (down from nine per-field calls) and fall back to the parent disk, which
  is where a partition's model actually lives.

### Changed

- `Enter` on the Volumes table now opens Inspect directly (the `i` shortcut
  and the separate Actions popup are gone). Volume actions live on inspect
  rows: the Overview header carries unlock/lock/keys/passphrase/label
  (backup and restore stay on the Volume header, wipe on the Keys screen,
  crypttab on its own section); mount rows browse on `Enter` (`u`
  unmounts), fstab rows mount when unmounted and browse when mounted, and
  key-slot rows open the Keys screen. `Enter` never runs a destructive
  action. After an action, inspect re-probes with folds and selection
  preserved.
- Inspect Overview keeps a compact crypttab status (`YES · keyfile` /
  `passphrase` / `NO`); crypttab details (device, options, keyfile) moved to
  a collapsed `crypttab` section in the Encryption group.
- The settings screen promotes only the essential keys: `w`/`c`/`d`/`p`
  were removed (select a row and change it instead), the hint now fits the
  modal, and the picker is listed in the settings help. The footer shows
  `F2 browse` only on the key-directory and crypttab-path rows (was
  `F2 pick` on every row), and the settings help now says `browse`.
- Generalizing the trusted-path check also changed `crypttab_path`
  acceptance: a missing parent directory is now allowed, and ancestors
  above the parent are trust-checked when running as root.
- Creating a new container file in the format wizard now uses a simple
  Enter confirmation ("Create new container") instead of the destructive
  "Format device" warning and typed `FORMAT` token, since nothing is
  overwritten. Formatting existing targets is unchanged.

### Fixed

- Inspect rework review (2026-12-16) follow-ups: corrected `lsblk -s`
  ancestry parsing and device-index argv, prefixed mount stacks with
  container/loop context and escaped LVM mapper names, hardened
  mountable-fstype/format-guard checks, preserved empty LVM fields, made
  inspect row keys unique with stale-probe/cache/selection guards, scoped
  inspect crypttab edits to the inspected device, budgeted the capacity
  columns to the content width, finished cache invalidation after every
  state-changing action, and deduplicated fstab row keys. All review items
  are closed.
- Inspect navigation no longer traps `j`/`↓` on the Capacity "not mounted"
  or Findings "no findings" placeholder rows: those rows reused the
  section-header key, so the cursor could never advance past them.
- Inspect/gather mount discovery: btrfs subvolumes (anonymous filesystem
  devno and `[/subvol]` source suffix) are attributed to their block device,
  the block graph indexes lsblk kernel names so device-mapper parent chains
  resolve, multi-parent `lsblk -s` fallback parses real PKNAME output,
  close/lock fall back to a direct mount lookup when graph resolution fails,
  and `df` usage is parsed from the first data line of the machine-readable
  output.
- Key-directory and picker polish: unsafe key directories (non-private,
  untrusted, symlinked or not a directory) are reported the same way
  whether typed or picked, and editing after a warning warns again; the
  picker starts key-file and key-directory fields at the nearest existing
  ancestor while still confirming paths below a not-yet-created directory,
  and shows the typed name while creating one. The format wizard proposes a
  generated keyfile path, and every key-file field opens the picker in the
  configured key directory. `/` (and paths resolving to `/`) is rejected as
  a key directory, and picking a crypttab path in settings clears the parked
  crypttab editor document and refreshes the volume table.

### Fixed

- Filesystem usage on Btrfs reads `btrfs filesystem usage` (chunk
  accounting, no tree walk) when `btrfs-progs` is installed instead of
  `df`, which can over-report shared extents and trigger false nearly-full
  warnings. When `btrfs-progs` is missing, volCrypt falls back to `df` and
  reports the value as an estimate (info) rather than a warning/error.

## [0.4.2] - 2026-12-14

### Fixed

- The weekly drift workflow, the system-test script and the deb packager no
  longer pipe tool help into `grep -q`. With the runners' `pipefail`, grep
  exiting on a match surfaced the writer's SIGPIPE as a failure, so a real
  cryptsetup was reported as missing. The drift checks also pin `LC_ALL=C`
  (cryptsetup output is parsed for English markers) and print the help text
  they saw when they fail.

## [0.4.1] - 2026-12-14

### Fixed

- Security hardening across the CLI: mutating commands require root,
  destructive prompts are stricter, paths and options are never
  interpreted as flags, terminal output is sanitized, and secrets have
  unguessable names and are zeroized on drop.
- Header restore and format verify their inputs and reject in-use
  targets; crypttab writes are atomic and synced, with first-wins
  duplicate names.
- TUI re-probes key slots after mutations, validates mount targets and
  resolves root's home from passwd.
- A permission-denied crypttab read hints to run as root.

## [0.4.0] - 2026-12-13

### Added

- Successful TUI actions (unlock, lock, mount, key changes, label edit,
  header backup, crypttab save) now report on a one-line status at the
  bottom of the screen and return to the previous view instead of opening
  a dialog that needs confirmation. The line shows a past-tense summary
  only; `M` (or `m` where that key is free) reopens the full command
  output. It clears on the next key press after a 2 s minimum display and
  never expires while idle. Failures, warnings and destructive successes
  (wipe, restore header, format) still require acknowledgement.

### Fixed

- Removing a key slot no longer reopens the removal form after a successful
  removal, so the same slot cannot be submitted again; the keys screen below
  is shown with its refreshed slot table. The same success handling closes
  the change-key, label, wipe and header-restore forms, while failures and
  cancelled confirmations still return to their form for a retry.

## [0.3.0] - 2026-12-13

### Added

- The TUI is split into Volumes / Crypttab / Format tabs under one shared
  header that highlights the active tab (and marks unsaved crypttab edits
  with `●`). `Tab`/`⇧Tab` cycle tabs and `1`/`2`/`3` jump directly;
  switching tabs preserves in-progress crypttab edits and format
  selections instead of discarding them. The format wizard's LUKS
  version now toggles with `v`.
- Creating things in the TUI now uses `c`: `c` creates a crypttab entry
  in the crypttab editor and a key slot on the keys screen (was `a`);
  the corresponding dialogs and results say "create" instead of "add".
- TUI help is per-view: `h` / `F1` / `?` now opens help on every screen
  (Volumes, Crypttab, Format, Inspect, Keys, Settings, Actions) listing
  only that screen's keys under `Commands — <view>`, instead of one
  combined list from the Volumes tab. Previously missing keys (e.g. key
  testing with `t`, the Format wizard's `v`/`K`/`L`/`m`/`t`/`i`/`b`,
  `Home`/`End` on Volumes) are documented; help still does not open
  while typing in the filter, forms (including the file picker) or
  confirmation tokens.

### Changed

- Footer and header key hints bold the key itself and keep its description
  dim, and use the `⏎` / `⇥` glyphs instead of the words `Enter` / `Tab`,
  so the key to press stands out from the action it triggers. The help
  page's key column uses the same glyphs (`⇥ / ⇧⇥` for Tab / Shift+Tab)
  and bold keys, while keeping its yellow/red key colors and plain
  descriptions readable.

## [0.2.0] - 2026-12-13

### Added

- Add-key form exposes optional PBKDF settings (PBKDF, time cost, memory,
  parallel threads, or PBKDF2 iterations) when `advanced options` is
  enabled; hidden values are not passed to `cryptsetup`.

### Fixed

- Key slot screen refreshes after key mutations so it no longer shows
  stale slot data.
- Release workflow installs and builds the Nix cache as an unprivileged
  user when the runner executes as root, because the single-user Nix
  installer refuses to run as root.

## [0.1.3] - 2026-12-13

### Fixed

- Release workflow downloads the Nix cache with Forgejo's
  `download-artifact` fork; the upstream action refuses non-GitHub
  runners, so v0.1.2 was published without the Nix binary cache.
- Release tarball names drop the `unknown` vendor component
  (`x86_64-linux-gnu` instead of `x86_64-unknown-linux-gnu`).

## [0.1.2] - 2026-12-12

### Changed

- Installation and shell completions documentation updated for release
  packages and NixOS; releases attach the NixOS binary cache.

## [0.1.1] - 2026-12-11

### Changed

- The TUI closes an unmounted volume immediately and mounts from Inspect
  without an extra confirmation. A volume with active mounts still requires
  choosing `lazy` or `force`.

## [0.1.0] - 2026-12-10

### Status

Early beta (`0.1.0`): CLI flags, JSON output and behavior may change between
releases. CI runs formatting, clippy and the test suite on every push; see
[docs/testing.md](docs/testing.md) for what is covered and what is not.
