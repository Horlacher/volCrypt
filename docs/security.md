# Trust model and non-goals

- **Trusted:** the running host, root/administrator, kernel, block devices,
  `/etc/crypttab` and `/etc/fstab`, and system tools in trusted absolute `PATH`
  locations (`cryptsetup`, `lsblk`, `blkid`, `findmnt`, ...).
- **Root is trusted as the administrator, not as an attacker:** if root is
  already compromised, the tool cannot protect key material (see below).
- **When running as root:** inherited `$CRYPTTAB` is ignored (use `--crypttab`)
  and `PATH` is replaced with verified trusted tool directories before command
  execution (explicit system directories and root-owned Nix profile
  generations; arbitrary `/nix/store` entries are not trusted).
- **Refuses/guards:** ambiguous UUID prefixes, destructive operations without
  explicit confirmation, header backup into non-private directories, insecure
  keyfile modes (group/other bits; reported), missing keyfiles, invalid headers, and
  mounts still in use during lock.
- **Backups:** backup directories are created `0700` and backup files are
  written `0600` (an existing `backup_dir` root is not chmodded). That protects
  against other local users, not disk theft; point `backup_dir` at an encrypted
  mount or encrypt off-machine copies when the physical threat matters.
- **Does not protect against:** a compromised root environment, malicious system
  binaries, hostile kernel/storage, physical attacks, or secrets already exposed
  in process memory/core dumps/swap before zeroization.

See [Testing and verification](testing.md) for what the automated suite covers.
