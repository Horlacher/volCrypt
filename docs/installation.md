# Installation

## Release packages

Download the artifact for your system from the
[release page](https://codeberg.org/horlacher/volCrypt/releases). `<version>`
is the release version without the leading `v`; `<arch>` is the architecture in
the artifact name. Run the command in the directory containing the download.
Distro packages depend on `cryptsetup`. Install `btrfs-progs` as well to get
accurate space usage for Btrfs volumes (without it volCrypt falls back to `df`
and marks the value as an estimate).

To build from source, see [Development](development.md).

### Debian, Ubuntu and derivatives

```console
$ sudo apt install ./volcrypt_<version>_<arch>.deb
```

Artifact: `volcrypt_<version>_<arch>.deb`. On 64-bit x86, `<arch>` is `amd64`;
on 64-bit ARM, it is `arm64`. A minimal system without `apt` can use
`sudo dpkg -i <file>.deb` followed by `sudo apt-get -f install`.

### Arch Linux and derivatives

```console
$ sudo pacman -U ./volcrypt-<version>-1-<arch>.pkg.tar.zst
```

Artifact: `volcrypt-<version>-1-<arch>.pkg.tar.zst`. On 64-bit x86, `<arch>`
is `x86_64`.

### Fedora and RPM-based derivatives

```console
$ sudo dnf install ./volcrypt-<version>-1.<arch>.rpm
```

Artifact: `volcrypt-<version>-1.<arch>.rpm`. On 64-bit x86, `<arch>` is
`x86_64`. Fedora uses this `.rpm`, not the plain `.tar.gz` release tarball.

The plain `volcrypt-<version>-<target>.tar.gz` release tarball contains the
binary, README, LICENSE, CHANGELOG and man pages for manual installation; it is
not a Debian, Arch or Fedora package.

### NixOS

Both snippets install `volcrypt`. The flake example uses `x86_64-linux`;
replace it with `aarch64-linux` on 64-bit ARM. Package-level `mkVolcrypt`
settings are in [Nix-defined configuration](#nix-defined-configuration).

#### With flakes

Add volCrypt as an input and include its package in `environment.systemPackages`:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.volcrypt.url = "git+https://codeberg.org/horlacher/volCrypt";

  outputs = { nixpkgs, volcrypt, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        {
          environment.systemPackages = [
            volcrypt.packages.x86_64-linux.default
          ];
        }
      ];
    };
  };
}
```

```console
$ sudo nixos-rebuild switch --flake .#myhost
```

#### Without flakes

This uses `flake-compat`, pinned to a commit, only to read volCrypt's flake;
flakes need not be enabled for your NixOS configuration. Save as `volcrypt.nix`,
add `./volcrypt.nix` to `imports`, then run `sudo nixos-rebuild switch`.

```nix
{ pkgs, ... }:
let
  flake-compat = import (builtins.fetchTarball
    "https://github.com/edolstra/flake-compat/archive/5edf11c44bc78a0d334f6334cdaf7d60d732daab.tar.gz");
  volcrypt = flake-compat {
    src = builtins.fetchGit "https://codeberg.org/horlacher/volCrypt";
  };
in
{
  environment.systemPackages = [
    volcrypt.defaultNix.packages.${pkgs.stdenv.hostPlatform.system}.default
  ];
}
```

Releases contain `volcrypt-<version>-nix-cache.tar.gz`, an optional unsigned
Nix binary cache for `packages.<system>.default`. Add it as a Nix
`extra-substituters` source for the matching release to avoid rebuilding
volCrypt; see generated `nix-cache/README.md`. It does not replace either
configuration above or add a separate NixOS package. Plain Linux `.tar.gz`
releases are not NixOS packages.

## Shell completions

Distro packages install Bash, Zsh, Fish and Elvish completions; no manual setup
is needed. Elvish users still need `use volcrypt` in `rc.elv`.

Without a package, `volcrypt completions <shell>` prints `bash`, `zsh`, `fish`,
`elvish` or `powershell` output to stdout for manual installation. volCrypt does
not modify shell configuration or install files itself.

## Nix-defined configuration

Build with package-level defaults through `mkVolcrypt`. Instead of
`volcrypt.lib.mkVolcrypt pkgs { }`, use:

```nix
volcrypt.lib.mkVolcrypt pkgs {
  settings = {
    crypttab_path = "/etc/crypttab";   # string; default /etc/crypttab
    keyfile_dir = "/etc/volume-keys";  # string; must be absolute (relative values are ignored); default /etc/volume-keys
    backup_dir = "/var/backups/volcrypt"; # string; private absolute directory; default /var/backups/volcrypt
    color = true;                       # bool; default true
    target_unlock_secs = 2.0;          # positive number; default 2
    worker_count = 4;                  # positive integer; default 4
  };
}
```

`volcrypt` here is the flake input. Any subset of `settings` may be given.
`keyfile_dir` and `backup_dir` must be absolute (and not `/`): a relative value
is silently ignored in favour of the default (`/etc/volume-keys` and
`/var/backups/volcrypt`).
Built-ins are overridden by these Nix values; per-user persisted
`settings.json` values, explicit `--crypttab` / `--no-color`, and non-root
`$CRYPTTAB` can still take precedence at runtime. `target_unlock_secs` is the
fallback target for `format --benchmark` and `benchmark`, and `worker_count`
applies to TUI and CLI scans; per-command `--target-seconds` takes precedence.
Omit `mkVolcrypt`'s argument or use `packages.<system>.default` when no
Nix-defined values are needed.
