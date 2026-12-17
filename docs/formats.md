# Supported formats

| Format                         | Detection                                                           | Unlock                                                 | LUKS-only actions                                            |
| ------------------------------ | ------------------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------ |
| LUKS1/LUKS2                    | `luksDump`                                                          | `luksOpen`                                             | keys, keyslot PBKDF conversion (LUKS2), tokens (LUKS2), header backup/restore, wipe, passphrase change, LUKS1→LUKS2 convert, format |
| BitLocker (`bitlk`)            | `bitlkDump` (metadata needs no key)                                 | `open --type bitlk`                                    | unavailable                                                  |
| TrueCrypt/VeraCrypt (`tcrypt`) | crypttab option or open status; the header needs a key              | `open --type tcrypt` (+ hidden/system/VeraCrypt flags) | unavailable                                                  |
| plain                          | crypttab `plain`/`swap`/`tmp=` or `--type plain`; no on-disk header | `open --type plain`                                    | unavailable                                                  |

Key-slot management, header backup/restore, wiping and passphrase changes remain
LUKS-only. The format wizard creates LUKS volumes only, because cryptsetup
cannot create BitLocker or TrueCrypt/VeraCrypt volumes.

Any format can also live in a regular file (a file container): detection,
`inspect`, open/close and all LUKS-only actions work the same way, because
`cryptsetup` attaches a loop device for the file itself. An open file
container is listed by its backing file (from the `loop:` line of
`cryptsetup status`), and its mounts are found through the open mapper,
including filesystems on stacked descendants (LVM, md, nested device
mapper), the same as for block devices.
New LUKS file containers can be created with `volcrypt format <path>
--size <size>` or from the format wizard by picking a not-yet-existing
path; existing files are formatted in place and never resized.

A LUKS volume can keep its header in a separate file (`header=` in crypttab,
`--header` on the CLI). volCrypt probes that file for header metadata while
open/close and size/mount detection stay on the data device, and header
actions target it with `cryptsetup --header`. `format --header <file>` creates
one; the file must not exist and its parent directory must be private.
