# Supported formats

| Format                         | Detection                                                           | Unlock                                                 | LUKS-only actions                                            |
| ------------------------------ | ------------------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------ |
| LUKS1/LUKS2                    | `luksDump`                                                          | `luksOpen`                                             | keys, header backup/restore, wipe, passphrase change, format |
| BitLocker (`bitlk`)            | `bitlkDump` (metadata needs no key)                                 | `open --type bitlk`                                    | unavailable                                                  |
| TrueCrypt/VeraCrypt (`tcrypt`) | crypttab option or open status; the header needs a key              | `open --type tcrypt` (+ hidden/system/VeraCrypt flags) | unavailable                                                  |
| plain                          | crypttab `plain`/`swap`/`tmp=` or `--type plain`; no on-disk header | `open --type plain`                                    | unavailable                                                  |

Key-slot management, header backup/restore, wiping and passphrase changes remain
LUKS-only. The format wizard creates LUKS volumes only, because cryptsetup
cannot create BitLocker or TrueCrypt/VeraCrypt volumes.
