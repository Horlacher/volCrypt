# crypttab compatibility

`/etc/crypttab` is a convention, not a standard. There is no GNU, POSIX or other
formal specification, and `cryptsetup` itself never reads the file. It is parsed
independently by every boot-time consumer, and they do not agree on all details:

- systemd (`systemd-cryptsetup-generator`, `crypttab(5)`)
- Debian's `cryptdisks-*` scripts (`crypttab(5)` from the cryptsetup package)
- `initramfs-tools`, `dracut` and `mkinitcpio` in the initramfs

They agree on the four-field layout (`name device keyfile options`), but differ
on quoting, key handling, option names and what happens to unknown options.
volCrypt is not a boot-time implementation and does not try to replace any of
them.

## What volCrypt parses

- **Fields** are whitespace-separated. Word splitting follows systemd's rules:
  single and double quotes group text, and backslash escapes the next character,
  including three-digit octal escapes such as `\040` for a space. Debian's shell
  scripts split fields with shell `read`, which handles backslash escapes but
  not quotes, so a *quoted* crypttab line is systemd-style.
- **Key file** `-`, `none` or an empty field means "prompt for a passphrase".
- **Options** are separated by commas or whitespace. Mode keywords accept the
  common Debian and systemd spellings: `luks`, `plain`, `swap`, `tmp=`, `bitlk`,
  `tcrypt`, `tcrypt-hidden`, `tcrypt-system`, `tcrypt-veracrypt` and
  `veracrypt*`.
- **Comments** start with `#` as the first non-whitespace character only. A
  trailing `#` is ordinary option data, as it is for systemd and Debian.
- **Duplicate mapping names**: the first entry wins. The name is the mapping
  namespace (`/dev/mapper/<name>`); see [Volume naming](naming.md) for how a
  name is chosen and disambiguated when a volume has no crypttab entry.
- **Device specifiers**: `UUID=`, `LABEL=`, `PARTUUID=` and `PARTLABEL=` are
  resolved (the same set systemd handles). Other specifiers are passed through.
- **File containers**: the device field may be a regular file path, as
  `crypttab(5)` allows; `cryptsetup` attaches a loop device for it. They are
  probed, sized and opened like block devices. (volCrypt does not scan
  directories for container files; add them with the TUI `a` key or list them
  here, typically with `noauto`.)

When volCrypt writes crypttab, it backslash-escapes whitespace, backslashes and a
leading `#`, so entries round-trip through the parser above.

## Option handling

Options fall into three groups:

| Group | Examples | Behavior |
| ----- | -------- | -------- |
| Passed to `cryptsetup` | `discard`, `read-only`, `key-slot=`, `keyfile-size=`, `sector-size=`, plain-mode `cipher=`/`size=`/`offset=`/`hash=` | Translated to cryptsetup arguments |
| Detached header | `header=/path` | The header file is probed and targeted by header operations (`--header`); the data device is still opened/closed. Must be absolute; missing/unsafe files are reported. |
| Ignored (boot, scheduling or UI) | `luks`, `noauto`, `nofail`, `noearly`, `late`, `_netdev`, `initramfs`, `loud`, `x-systemd.*`, `password-cache*`, `headless=` | No effect; volCrypt does its own scheduling and UI |
| Token options (CLI open, MVP) | `tpm2-*`, `fido2-*`, `pkcs11-*`, `token-timeout=` | Recognized and passed to `systemd-cryptsetup attach` for `volcrypt open` when no explicit `--key-file`/`--passphrase-stdin` is used; not used by the TUI unlock flow. The TUI Create key flow can enroll FIDO2/TPM2 and suggest or add these options. |
| Reported and ignored | `keyscript=`, `check=`, `checkargs=`, `try=`, `precheck`, `keyfile-erase`, unknown options | A warning is shown; the option is not executed |

`keyscript=` is a Debian boot-script feature: volCrypt cannot execute arbitrary
keyscripts. Supply a key file or a passphrase instead.

`header=` paths are parsed like every other option (split on comma or
whitespace), so a path containing a space or comma cannot be expressed yet.
Missing, symlinked or group/other-readable header files are reported in the
device list and inspect; header actions are refused while it is missing.

Token unlock uses `systemd-cryptsetup attach` (not `cryptsetup luksOpen`) and is
available from the CLI only; the TUI shows enrolled tokens but still unlocks via
passphrase/keyfile. If `systemd-cryptsetup` is missing, `volcrypt open` reports
an actionable error and you can fall back to `--passphrase-stdin` or a keyfile.

The TUI can enroll FIDO2/TPM2 tokens from Create key and Change key dialogs
(LUKS2, non-detached header). It can authorize supported LUKS2 actions with an
existing configured FIDO2/TPM2 token for token-only test/add/crypttab keyfile
creation (`cryptsetup --token-only` with the selected token type and systemd
token handler dir), and for token/keyslot removal via
`systemd-cryptenroll --wipe-slot`. The handler plugins are named
`libcryptsetup-token-systemd-*.so`. `VOLCRYPT_CRYPTSETUP_TOKEN_PATH` is resolved
first, and the resolved directory and its ancestors must be root-owned without
group/world write (sticky directories excepted) and without POSIX ACL grants
before it is used. Hardware choices are shown disabled with a
reason when they cannot work (non-LUKS2 volumes show `Hardware keys need a
LUKS2 header.`). PKCS#11 enrollment is not offered yet
(systemd-cryptenroll token discovery was not available on the verification
host). Convert to LUKS2 is passphrase/key-file only. The TUI reads crypttab
`fido2-*`/`tpm2-*`/`pkcs11-*` options for mismatch warnings and can write
suggested token options to a single matching entry (opened dirty for explicit
save). PIN/touch prompts run in the handed-over terminal; PINs and passphrases
are never passed via argv/logs/JSON.

`swap` and `tmp=` entries normally use an ephemeral random key at boot. volCrypt
reports this and still requires a supplied key.

## Key sources (display)

Inspect labels the crypttab keyfile field by source when the path follows a
well-known convention: SOPS (`/run/secrets/<name>`), agenix (`/run/agenix/<name>`),
systemd credentials (`/run/credentials/<name>`), random sources (`/dev/urandom`,
`/dev/random`, `/dev/hwrng`), block-device keys, `keyscript=` arguments and the
NixOS initrd key (`/crypto_keyfile.bin`). This is a display heuristic only:
volCrypt does not read secret-manager configuration and does not decrypt secrets.
Custom paths outside these roots are shown as regular file paths.

## Limitations

- volCrypt does not run `keyscript=`, filesystem checks or other boot hooks.
- It does not replicate initramfs behavior; it manages volumes on a running host.
- Both `crypttab` and `fstab` are conventions. The README's "source of truth"
  means "the table volCrypt manages", not "a standardized syntax".
