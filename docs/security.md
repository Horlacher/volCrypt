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
- **Does not protect against:** a compromised root environment, malicious system
  binaries, hostile kernel/storage, physical attacks, or secrets already exposed
  in process memory/core dumps/swap before zeroization.

See [Testing and verification](testing.md) for what the automated suite covers.
