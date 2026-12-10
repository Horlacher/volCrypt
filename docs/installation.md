# Advanced installation

## Shell completions

`volcrypt completions <shell>` prints a completion script for `bash`, `zsh`,
`fish`, `elvish` or `powershell`. It only writes to stdout: volcrypt does not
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

Distro packages can install the generated scripts system-wide:

- `/usr/share/bash-completion/completions/volcrypt`
- `/usr/share/zsh/site-functions/_volcrypt`
- `/usr/share/fish/vendor_completions.d/volcrypt.fish`
- `/usr/share/elvish/lib/volcrypt.elv`
