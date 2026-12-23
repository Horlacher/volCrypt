{
  description = "volcrypt - crypttab-aware encrypted-volume management (TUI + CLI)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forSystem = f: nixpkgs.lib.genAttrs systems (system:
        let pkgs = nixpkgs.legacyPackages.${system}; in f { inherit system pkgs; });

      mkVolcrypt =
        pkgs:
        {
          # Package-level defaults. Supported keys: crypttab_path, color,
          # target_unlock_secs, worker_count, keyfile_dir, backup_dir. Per-user
          # settings can override these unless the caller explicitly selects
          # another source. keyfile_dir and backup_dir must be absolute (and
          # not /): relative values are silently ignored in favour of the
          # built-in defaults.
          settings ? { },
        }:
        pkgs.rustPlatform.buildRustPackage {
          pname = "volcrypt";
          version = "0.8.0";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;

          # The cargo checks are the test gate. Re-running the suite in the
          # release+LTO build links every test target with LTO, which is slow.
          doCheck = false;

          nativeBuildInputs = [ pkgs.makeWrapper pkgs.installShellFiles ];

          env = {
            VOLCRYPT_CONFIG_JSON = builtins.toJSON settings;
          };

          postInstall = ''
            wrapProgram $out/bin/volcrypt \
              --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.cryptsetup ]}

            mkdir -p "$out/share/man/man1"
            cp man/man1/*.1 "$out/share/man/man1/"

            # Shell completions are picked up automatically by bash-completion,
            # fish and zsh when the package is on the profile.
            installShellCompletion --cmd volcrypt \
              --bash <($out/bin/volcrypt completions bash) \
              --zsh <($out/bin/volcrypt completions zsh) \
              --fish <($out/bin/volcrypt completions fish)

            # installShellCompletion has no elvish/powershell helpers.
            install -Dm644 <($out/bin/volcrypt completions elvish) \
              "$out/share/elvish/lib/volcrypt.elv"
          '';

          meta = {
            description = "TUI and CLI for crypttab-managed encrypted volumes";
            license = pkgs.lib.licenses.agpl3Plus;
            homepage = "https://codeberg.org/horlacher/volCrypt";
            platforms = pkgs.lib.platforms.linux;
            mainProgram = "volcrypt";
          };
        };
    in {
      lib = { inherit mkVolcrypt; };

      packages = forSystem ({ pkgs, ... }: {
        default = mkVolcrypt pkgs { };
      });

      apps = forSystem ({ pkgs, ... }: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.default}/bin/volcrypt";
        };
      });

      devShells = forSystem ({ pkgs, ... }: {
        default = pkgs.mkShell {
          buildInputs = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy
            cryptsetup
          ];
        };
      });
    };
}
