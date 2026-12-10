# Advanced installation

## Shell completions

`volcrypt completions <shell>` prints a completion script for `bash`, `zsh`,
`fish`, `elvish` or `powershell`. It only writes to stdout: volCrypt does not
modify your shell configuration or install files itself.

### Nix

The Nix package installs the generated scripts into its `share/` tree:

| Shell | Installed path |
| --- | --- |
| bash | `share/bash-completion/completions/volcrypt` |
| zsh | `share/zsh/site-functions/_volcrypt` |
| fish | `share/fish/vendor_completions.d/volcrypt.fish` |
| elvish | `share/elvish/lib/volcrypt.elv` |

When the package is on the profile (NixOS, Home Manager, `nix profile install`,
...), bash-completion, zsh and fish load these automatically. Elvish users still
need `use volcrypt` in `rc.elv`. PowerShell completions are not installed by the
Nix package.

### Manual setup

Without Nix, write the script where your shell looks for completions:

| Shell | Setup |
| --- | --- |
| bash | `volcrypt completions bash > ~/.local/share/bash-completion/completions/volcrypt` (requires bash-completion), or add `source <(volcrypt completions bash)` to `.bashrc` |
| zsh | `volcrypt completions zsh > ~/.zfunc/_volcrypt`, then add `fpath+=~/.zfunc` to `.zshrc` before `compinit` |
| fish | `volcrypt completions fish > ~/.config/fish/completions/volcrypt.fish` |
| elvish | `volcrypt completions elvish > ~/.config/elvish/lib/volcrypt.elv`, then add `use volcrypt` to `rc.elv` |
| powershell | `volcrypt completions powershell >> $PROFILE` (volcrypt is Linux-only; this applies to PowerShell 7 on Linux) |

For a quick one-off test, source the output directly, for example
`source <(volcrypt completions bash)`.

### Distro packaging

CI builds Debian, Arch and Nix artifacts from a release binary (see
[CI](ci.md#releases-and-packages)):

- Debian: `sudo dpkg -i volcrypt_<version>_<arch>.deb`, then
  `sudo apt-get -f install` if a dependency is missing. The package installs
  the binary, man pages and completions under `/usr` and depends on
  `cryptsetup`.
- Arch: `sudo pacman -U volcrypt-<version>-1-<arch>.pkg.tar.zst`.
- Fedora/RPM: `sudo dnf install ./volcrypt-<version>-1.<arch>.rpm`.
- Nix: the flake stays the supported install path. The CI artifact is an
  unsigned binary cache for a no-check build of the runtime closure; extract
  `volcrypt-<version>-nix-cache.tar.gz` and follow its `README.md` to
  substitute the closure.

Distro packages install the generated scripts system-wide:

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
