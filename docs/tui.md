# TUI keys

## Tabs

Volumes, Crypttab and Format are peer tabs under one shared header that
highlights the active tab (`●` on Crypttab marks unsaved edits). The
tab keys work the same on all three tab screens; dialogs opened from a
tab (inspect, keys, forms) keep their own keys and return to the tab
below them.

| Key              | Action                      |
| ---------------- | --------------------------- |
| `Tab` / `⇧Tab`   | switch tab (cycle)          |
| `1` / `2` / `3`  | volumes / crypttab / format tab |
| `Esc` / `q`      | volumes tab (from crypttab/format) |

Switching tabs keeps your place: unsaved crypttab edits and a format
selection in progress are parked and restored, not discarded. Leaving
a dirty crypttab with `Esc`/`q` asks before discarding, and so does
quitting while unsaved crypttab edits are parked.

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
| `2`              | crypttab tab                |
| `3`              | format tab                  |
| `/`              | filter                      |
| `S` / `R`        | cycle sort column / reverse |
| `r` / `F5`       | re-probe                    |
| `,`              | settings                    |
| `F2` / `Ctrl-O`  | file browser in path fields |
| `h` / `F1` / `?` | all commands (volumes tab)  |
| `q`              | quit                        |

Unlocking a closed volume, end to end:

![Unlock walkthrough](media/story-unlock.webp)

## Keys screen (`K`)

| Key           | Action                      |
| ------------- | --------------------------- |
| `e` / `Enter` | edit keyslot                |
| `r` / `Del`   | remove key (destructive)    |
| `c`           | create key slot             |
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
