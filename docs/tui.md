# TUI keys

## Main screen

| Key              | Action                      |
| ---------------- | --------------------------- |
| `↑`/`↓`, `j`/`k` | move                        |
| `Enter`          | actions menu                |
| `i`              | inspect                     |
| `o` or `u` / `l` | unlock / lock               |
| `O` or `U`       | unlock with options         |
| `K`              | key slots                   |
| `p`              | change passphrase           |
| `b`              | header backup               |
| `L` / `F2`       | edit LUKS2 label            |
| `c`              | crypttab editor             |
| `f`              | format wizard               |
| `/`              | filter                      |
| `S` / `R`        | cycle sort column / reverse |
| `r` / `F5`       | re-probe                    |
| `,`              | settings                    |
| `F2` / `Ctrl-O`  | file browser in path fields |
| `h` / `F1` / `?` | all commands                |
| `q`              | quit                        |

Unlocking a closed volume, end to end:

![Unlock walkthrough](media/story-unlock.webp)

## Keys screen (`K`)

| Key           | Action                      |
| ------------- | --------------------------- |
| `e` / `Enter` | edit keyslot                |
| `r` / `Del`   | remove key (destructive)    |
| `a`           | add key slot                |
| `t`           | test key slot               |
| `b`           | backup header               |
| `w`           | wipe all keys (destructive) |

Adding a key (`a`) uses cryptsetup's defaults unless `advanced options` is set
to `yes`. That expands optional PBKDF fields (PBKDF, time cost, memory, parallel
threads, or PBKDF2 iterations); collapsing the section drops the hidden values,
so they are never passed to `cryptsetup`.

Removing a key slot, end to end:

![Key removal walkthrough](media/story-keys.webp)

Path fields in dialogs (key files, header backup/restore, crypttab path) open a
built-in file browser with `F2` (or `Ctrl-O`) — no external file manager needed.
