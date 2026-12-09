{
  description = "volcrypt - crypttab-aware encrypted-volume management (TUI + CLI)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forSystem = f: nixpkgs.lib.genAttrs systems (system:
        let pkgs = nixpkgs.legacyPackages.${system}; in f { inherit system pkgs; });
    in {
      packages = forSystem ({ pkgs, ... }: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "volcrypt";
          version = "0.1.0";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;

          nativeBuildInputs = [ pkgs.makeWrapper ];

          postInstall = ''
            wrapProgram $out/bin/volcrypt \
              --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.cryptsetup ]}

            mkdir -p "$out/share/man/man1"
            cp man/man1/*.1 "$out/share/man/man1/"
          '';

          meta = {
            description = "TUI and CLI for crypttab-managed encrypted volumes";
            license = pkgs.lib.licenses.gpl3Plus;
            homepage = "https://codeberg.org/horlacher/volCrypt";
            platforms = pkgs.lib.platforms.linux;
            mainProgram = "volcrypt";
          };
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
            cryptsetup
          ];
        };
      });
    };
}
