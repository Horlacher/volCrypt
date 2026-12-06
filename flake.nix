{
  description = "volcrypt - crypttab-aware LUKS management (TUI + CLI), plus the luks-utils scripts";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forSystem = f: nixpkgs.lib.genAttrs systems (system:
        let pkgs = nixpkgs.legacyPackages.${system}; in f { inherit system pkgs; });
    in {
      packages = forSystem ({ pkgs, ... }: {
        default = pkgs.symlinkJoin {
          name = "volcrypt";
          paths = [
            (pkgs.rustPlatform.buildRustPackage {
              pname = "volcrypt";
              version = "0.1.0";
              src = self;
              cargoLock.lockFile = ./Cargo.lock;

              meta = {
                description = "TUI and CLI for crypttab-managed encrypted volumes";
                mainProgram = "volcrypt";
              };
            })

            # The four scripts remain the stable, dependency-light automation
            # API. libluks.sh is sourced at runtime from the same bin/ dir.
            (pkgs.writeShellScriptBin "luksOpen" (builtins.readFile ./scripts/luksOpen.sh))
            (pkgs.writeShellScriptBin "luksClose" (builtins.readFile ./scripts/luksClose.sh))
            (pkgs.writeShellScriptBin "luksInspect" (builtins.readFile ./scripts/luksInspect.sh))
            (pkgs.writeShellScriptBin "luksList" (builtins.readFile ./scripts/luksList.sh))
            (pkgs.runCommand "libluks.sh" { } ''
              mkdir -p $out/bin
              cp ${./scripts/libluks.sh} $out/bin/libluks.sh
            '')

            (pkgs.runCommand "volcrypt-man" { } ''
              mkdir -p $out/share/man/man1
              cp ${./scripts/man/man1/luksOpen.1}   $out/share/man/man1/luksOpen.1
              cp ${./scripts/man/man1/luksClose.1}  $out/share/man/man1/luksClose.1
              cp ${./scripts/man/man1/luksInspect.1} $out/share/man/man1/luksInspect.1
              cp ${./scripts/man/man1/luksList.1}   $out/share/man/man1/luksList.1
            '')

            pkgs.cryptsetup
          ];
        };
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
            bats
            shellcheck
            cryptsetup
          ];
        };
      });
    };
}
