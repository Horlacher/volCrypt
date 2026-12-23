# Changelog

All notable changes to volCrypt are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-23

### Changed

- Volume list, inspect title and CLI targets share one stable display name
  (crypttab name, then LUKS2 label, then container/device), so names no longer
  flip to `luks-<uuid>` when a volume is opened. A unique display name is
  accepted as a CLI target alias; identity forms (crypttab name, mapper, path,
  specifier, UUID prefix) win over it and ambiguous names are rejected.
  Ambiguous-name errors list the matching device identities, and the crypttab
  form defaults from the display name instead of a transient `luks-<uuid>`
  mapper name.
- Volume table columns stop growing once their actual text fits. Label, Name
  and UUID share spare width (Label gets the largest share), and Name is no
  longer capped at 24 cells. The TUI and CLI tables use the same weights.
- The Volumes footer only advertises inspect, lock/unlock, format and add file;
  keys, passphrase, header backup and label stay in the help popup, which now
  groups Volumes commands into navigation, volume actions and adding volumes.
- Create key and Change key prefill the new key file path with the next free
  `<keyfile_dir>/<display name>.key` (suffixed `-1`, `-2`, ... when taken). The
  missing file is generated as a random 64-byte `0600` key file before
  `cryptsetup` runs (after confirmation for Change key), and removed again when
  the operation fails. An existing file is never overwritten.

### Fixed

- Inspect view: plain `u` now opens the unlock dialog when it is the only
  unlock action (for example on a standalone device with no crypttab key file),
  instead of doing nothing; `U` still works.
- Inspect Filesystem now lists unmounted filesystems on partitions and nested
  block devices inside an opened volume (for example a btrfs partition), not
  only LVs and the opened mapper's own filesystem. A closed volume keeps the
  section when LVs outside the closed payload are known (fstab targets stay in
  the fstab section), while offline volumes stay omitted.
- Inspect no longer reads the LUKS container's signature when a mapper shares
  its name with the underlying partition (opening `/dev/nvme0n1p8` as
  `nvme0n1p8`): `/dev/mapper/<name>` lookups now prefer the dm device, so the
  filesystem inside is detected and offered as mountable.
- Inspect no longer offers an already-mounted LV as mountable on a closed
  volume: the system mount table is checked independently of the volume's open
  state. Multi-device filesystems (btrfs RAID1, ...) are listed once, because
  a mounted device (including the opened mapper's own filesystem) covers its
  siblings by filesystem UUID. Block-graph name lookups also keep kernel
  device names apart from dm mapper aliases that reuse them.

## [0.7.0] - 2026-12-22

### Added

- TUI hardware key sources: FIDO2/TPM2 tokens can authorize supported LUKS2 actions and be enrolled as new keys; unsupported routes are shown disabled with a reason.

### Changed

- TUI Volumes table uses the Inspect glyph/color vocabulary (type, state and
  warning glyphs), priority-based responsive columns and a two-line footer with
  real action chips; empty and filtered lists are explicit (`Esc` clears a
  committed filter).
- Backups are consolidated under `/var/backups/volcrypt/` (`headers/`,
  `tokens/`, `crypttab/`) instead of `/var/backups/disk-headers/` and the
  crypttab's own directory. The root is configurable with `backup_dir` in the
  Nix settings or `settings.json`; old backup locations are not read, but when
  one exists (including tagged and numbered backups) volcrypt points at it so
  it can be moved or passed explicitly.
- `backup_dir` is editable in the TUI Settings screen.
- The TUI persists only settings changed during the session, so package
  defaults and one-shot CLI overrides no longer become sticky per-user
  settings.

### Fixed

- TUI file pickers now start in the matching volcrypt directory: the
  restore-header backup and format detached-header pickers in
  `<backup_dir>/headers/`, and token import in `<backup_dir>/tokens/`, instead
  of the home directory.
- Changing `backup_dir` in the TUI Settings screen invalidates cached inspect
  reports.
- The format preflight now checks the backup root too, so an unusable
  `backup_dir` fails before the format starts.
- Regenerated subcommand man pages for the consolidated backup paths.
- Token exports from TUI removal flows now land in `<backup_dir>/tokens/`
  instead of the header backup directory.
- Crypttab backup files are written `0600` regardless of the source crypttab
  mode.
- A crypttab save that cannot prepare `backup_dir` now fails with an actionable
  error naming the setting.
- Unique backup names keep the counter before the extension
  (`cryptroot-1.bak`, not `cryptroot.bak-1`).

## [0.6.1] - 2026-12-20

### Changed

- Inspect gathers the block graph, loop map, mount inventory and dm names once
  per call (per-inspect snapshot), skips the mount scan for closed non-LVM
  volumes, resolves open dm devices from the lsblk tree instead of probing
  every dm device with `cryptsetup status` (the inspected mapping is queried at
  most once), gates the LVM inventory on LVM evidence and prefers a single
  `lvm fullreport`, and reuses the cached lsblk tree for LV filesystem identity
  lookups.
- Inspect `container` paths for dm-backed parents are canonicalized to
  `/dev/mapper/<display>` instead of `/dev/dm-N` or the invalid
  `/dev/<vg>-<lv>` alias.
- LUKS2 header probing skips redundant `cryptsetup config` label/subsystem calls
  when the dump already reports them as unset, and header-backup verification
  reuses the already-parsed live header.
- Header `tokens` JSON now serializes as objects (`id`/`kind`/`keyslots`) with
  handler metadata kept internal; token-bound LUKS2 keyslots no longer trigger a
  `keyslot-pbkdf2` warning and PBKDF2 iterations are parsed from dumps.
- TUI Inspect shows token metadata (Token/Type/Slot/Detail grid, full detail
  dialog) and a Token column for key slots; token-bound keyslot rows show token
  info instead of edit/re-derive. Removing a token or a token-bound keyslot
  removes both halves of that unlock path after a verified header backup and
  token export, refuses to remove the last keyslot, lists kept shared
  tokens/slots in confirmations/results, and refreshes both views
  (CLI `token remove` stays token-only and warns when linked keyslots become
  unusable by that token).

## [0.6.0] - 2026-12-19

### Added
- LUKS2 header, key and token management from both frontends: `verify-header`
  (backup vs live verdicts `match`/`stale`/`invalid`/`unreadable`/`missing`,
  `--strict`/`--json`), `repair-header` (verified unique backup, then
  `cryptsetup repair` and a re-read), LUKS1 → LUKS2 `convert` (TUI `X`,
  `CONVERT` token), keyslot PBKDF `convert-key` (TUI `P`), and
  `token list/export/import/remove` with an inspect Tokens section
  (`Enter`/`x`/`d`/`i`). Each mutation takes a verified header backup first
  and proves the result afterwards; token removal exports the token and
  never touches its keyslot.
- Detached headers across key, label, backup/restore, wipe, repair, PBKDF,
  token and reencryption flows: a crypttab `header=/path` is probed and
  targeted while open/close still use the data device, `format --header`
  creates a private `0600` header and suggests the crypttab entry, and the
  wizard and crypttab editor accept the option.
- Reencryption safety: an interrupted reencryption (`online-reencrypt`
  requirement) raises an Error and blocks header-mutating commands and TUI
  actions until resumed; `reencrypt --resume` streams cryptsetup's progress
  and runs the exact resume command after a read-back and `RESUME` token;
  a `--dry-run` plan validates parameters and prints the backup and
  reencrypt commands (starting is not executed yet).
- systemd LUKS2 token unlock: `open` uses `systemd-cryptsetup attach` for
  token-configured crypttab entries (`tpm2-*`, `fido2-*`, `pkcs11-*`,
  `token-timeout=`), while explicit key sources and non-LUKS types keep the
  cryptsetup path. Inspect shows enrolled tokens and warns on
  crypttab/header mismatches; unlock remains CLI-only.
- `Create key` can enroll a FIDO2 token or TPM2 chip with
  `systemd-cryptenroll` (LUKS2, non-detached header): the existing key is
  verified first, PINs travel through systemd credentials (never
  argv/logs/JSON), the new token is confirmed, and one matching crypttab
  entry can be updated.
- Inspect labels crypttab keyfile sources by kind (SOPS/agenix/systemd
  credential/random/block device/keyscript/initrd) instead of treating them
  as plain paths, suppressing or rewording missing/insecure-keyfile
  warnings where POSIX mode is meaningless; JSON gains `keyfile.kind` and
  `keyfile.secret_name`.
- Findings gained an `INFO` tier: info-only devices still show `OK` in the
  volumes Warn column and keep Findings collapsed, while the inspect badge
  and JSON severity expose it. LUKS1 headers get an upgrade notice and each
  enabled PBKDF2 LUKS2 keyslot is warned individually.
- The Keys screen can restore a header backup with `R` (guarded, typed
  `RESTORE`, device read-back) and refuses while reencrypting.
- Inspect Key slots is an aligned grid: `Enter` edits the selected slot
  prefilled, `c` creates, `K` opens Keys, and `r` removes with a last-slot
  guard.
- On Volumes, `Ctrl+O` is an alias for `a` (add file container); in forms and
  Settings it still opens the path picker.

### Changed

- Keys screen: `p` change passphrase is passphrase-only (tests every enabled
  slot, changes all matches after a warning, reports partial failures),
  `e` keeps slot-targeted editing, "Modernize PBKDF" became "Re-derive
  PBKDF" on `d` showing current and target KDF, `t` explains its scope and
  shows both verdicts in a dialog, the footer splits slot and screen
  actions (destructive ones red and `!`-marked), and Create-key advanced
  options are grouped under one caption.
- Inspect was restructured: Overview keeps state/mountpoint/mapper/crypttab
  (read-only state shown), Container owns device/file identity (backing
  model, partition/GPT labels, size, file permissions, loop backing), and
  Volume header keeps encryption/header details. Capacity was renamed to
  Filesystem and carries each filesystem group's UUID/label identity (the
  separate identity list is gone); group labels are `Volume / Container /
  Encryption Volume / Storage contents`; a Hardware sources section lists
  FIDO2/TPM2/PKCS#11/keyscript sources without printing secret PINs.
- Inspect's Stack section is a merged typed device tree from the physical
  disk to the mount source (one branch per btrfs subvolume, sizes only on
  >1% capacity change, `→` branch rows, `LUKS2 · <label>`), the title strip
  leads with the volume label and complete mount state without repeating
  the type, collapsed headers show each fact once, Findings starts
  collapsed when empty, fstab rows form a `Target | Spec | Type | Options`
  grid, and the crypttab action is `e edit crypttab entry` (`c` hidden
  alias). Filesystem UUID/label metadata is sanitized in both frontends.
- Inspect shows mountpoints in context: every Stack branch ends at where it
  is mounted (`… → ▩ ext4 → /srv`, `◇ @media → /mnt/media`), and Filesystem
  lists each mountpoint on its own line under its group, including
  single-mount filesystems.
- The `df_units` setting was removed (`df` is always human-readable; an old
  `settings.json` still loads and drops the key on save), the Format target
  list probes in the background and supports `PgUp`/`PgDn`/`Home`/`End`,
  and lsblk backing details fall back to per-column queries when a build
  rejects a column.
- Inspect's Stack also renders for locked volumes: the container chain runs
  from the physical ancestor down to the container and ends at the closed
  encryption layer, without probing the filesystem, subvolumes or mapper
  inside the payload. JSON gains an additive `device.stack` companion.
- Inspect's Stack now includes file containers (`▭` layer, even without a
  loop device) and appears for opened-but-unmounted volumes, and styles each
  row by role in both frontends (layer-kind colour, muted names/details,
  cyan sizes) instead of one flat run, and leads every layer with its label
  before the technical name (`<model> · <disk>`, `<label> · <partition>`,
  `<header label> · <format>` (mapper only when unlabelled),
  `<label> · <fstype>`).
- Inspect's Stack column aligns with field labels, branch rows indent one
  step under their chain, and a labelled filesystem's type uses the same dim
  style as the LUKS format.
- Long Stack rows break before a `→` chain arrow when they wrap, so an arrow
  never dangles at the end of a line.

### Fixed

- Filesystem usage on Btrfs reads `btrfs filesystem usage` (chunk
  accounting, no tree walk) when `btrfs-progs` is installed instead of
  `df`, which can over-report shared extents and trigger false nearly-full
  warnings. When `btrfs-progs` is missing, volCrypt falls back to `df` and
  reports the value as an estimate (info) rather than a warning/error.
- Inspect Stack labels are sanitized before TUI rendering, and an
  opened-but-unmounted volume resolves its physical ancestor chain like a
  closed volume.
- Inspect's Hardware sources section reads the real crypttab option names
  (`fido2-pin`, `fido2-up`, `fido2-uv`, `tpm2-pin`) so configured
  PIN/presence settings are shown.
- Inspect polish: capacity layout fits narrow widths, folds reconcile on
  every report replacement, duplicate available fstab rows are deduplicated,
  list-path mount stacks start at the container, probe/mount/capacity edge
  cases fail closed, and Ctrl/Alt chords on the volumes list are ignored.
- A file formatted in the TUI stays in the Volumes list for the rest of the
  session as a `TMP` row when it is not added to crypttab or opened: the row
  survives refresh (even a failed one) and open→lock, duplicate rows for the
  same file collapse into it (a crypttab entry still wins, `YES`), and a
  detached header's known header is kept when refresh can only probe the
  data file.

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
