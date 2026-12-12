# Installation

## Release packages

Download the artifact for your system from the
[release page](https://codeberg.org/horlacher/volCrypt/releases). `<version>`
is the release version without the leading `v`; `<arch>` is the architecture in
the artifact name. Run the command in the directory containing the download.
Distro packages depend on `cryptsetup`.

To build from source, see [Development](docs/development.md).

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

  outputs = { nixpkgs, volcrypt, ... }:
    let system = "x86_64-linux";
    in {
      nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          ./configuration.nix
          {
            environment.systemPackages = [
              volcrypt.packages.${system}.default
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
  flake-compat = import (builtins.fetchTarball {
    url =
      "https://github.com/edolstra/flake-compat/archive/5edf11c44bc78a0d334f6334cdaf7d60d732daab.tar.gz";
  });

  volcrypt = flake-compat {
    src = builtins.fetchGit {
      url = "https://codeberg.org/horlacher/volCrypt";
      ref = "main";
    };
  };
in
{
  environment.systemPackages = [
    volcrypt.defaultNix.packages.${pkgs.stdenv.hostPlatform.system}.default
  ];
}
```

Releases also contain `volcrypt-<version>-nix-cache.tar.gz`, an unsigned Nix
binary cache for `packages.<system>.default`, not a separate NixOS package.
Extract it and follow its generated `README.md` to add `nix-cache` as a
substituter with `require-sigs` disabled; `file://...` must point at the
extracted `nix-cache` directory.

## Shell completions

`volcrypt completions <shell>` prints a completion script for `bash`, `zsh`,
`fish`, `elvish` or `powershell`. It only writes to stdout: volCrypt does not
modify your shell configuration or install files itself.

### Nix

The Nix package installs the generated scripts into its `share/` tree:

| Shell  | Installed path                                  |
| ------ | ----------------------------------------------- |
| bash   | `share/bash-completion/completions/volcrypt`    |
| zsh    | `share/zsh/site-functions/_volcrypt`            |
| fish   | `share/fish/vendor_completions.d/volcrypt.fish` |
| elvish | `share/elvish/lib/volcrypt.elv`                 |

When the package is on the profile (NixOS, Home Manager, `nix profile install`,
...), bash-completion, zsh and fish load these automatically. Elvish users still
need `use volcrypt` in `rc.elv`. PowerShell completions are not installed by the
Nix package.

### Manual setup

Without Nix, write the script where your shell looks for completions:

| Shell      | Setup                                                                                                                                                                   |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| bash       | `volcrypt completions bash > ~/.local/share/bash-completion/completions/volcrypt` (requires bash-completion), or add `source <(volcrypt completions bash)` to `.bashrc` |
| zsh        | `volcrypt completions zsh > ~/.zfunc/_volcrypt`, then add `fpath+=~/.zfunc` to `.zshrc` before `compinit`                                                               |
| fish       | `volcrypt completions fish > ~/.config/fish/completions/volcrypt.fish`                                                                                                  |
| elvish     | `volcrypt completions elvish > ~/.config/elvish/lib/volcrypt.elv`, then add `use volcrypt` to `rc.elv`                                                                  |
| powershell | `volcrypt completions powershell >> $PROFILE` (volcrypt is Linux-only; this applies to PowerShell 7 on Linux)                                                           |

For a quick one-off test, source the output directly, for example
`source <(volcrypt completions bash)`.

### Distro packages

Release packages are listed under [Release packages](#release-packages); see
[CI](ci.md#releases-and-packages) for how they are built. Distro packages
install the generated scripts system-wide:

- `/usr/share/bash-completion/completions/volcrypt`
- `/usr/share/zsh/site-functions/_volcrypt`
- `/usr/share/fish/vendor_completions.d/volcrypt.fish`
- `/usr/share/elvish/lib/volcrypt.elv`

## Nix-defined configuration

Build with package-level defaults through `mkVolcrypt`. Instead of
`volcrypt.lib.mkVolcrypt pkgs { }`, use:

```nix
volcrypt.lib.mkVolcrypt pkgs {
  settings = {
    crypttab_path = "/etc/crypttab";   # string; default /etc/crypttab
    color = true;                       # bool; default true
    target_unlock_secs = 2.0;          # positive number; default 2
    worker_count = 4;                  # positive integer; default 4
    df_units = "human";                # "human" or "bytes"; default "human"
  };
}
```

`volcrypt` here is the flake input. Any subset of `settings` may be given.
Built-ins are overridden by these Nix values; per-user persisted
`settings.json` values, explicit `--crypttab` / `--no-color`, and non-root
`$CRYPTTAB` can still take precedence at runtime. `target_unlock_secs` is the
fallback target for `format --benchmark` and `benchmark`, and `worker_count`
applies to TUI and CLI scans; per-command `--target-seconds` takes precedence.
Omit `mkVolcrypt`'s argument or use `packages.<system>.default` when no
Nix-defined values are needed.
