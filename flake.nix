{
  description = "Kongchi — a Rust orchestrator for OpenCode coding agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy
            pkg-config
            git
          ];
          RUST_BACKTRACE = "1";
        };
      });

      packages = forAll (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "kongchi";
          version = "0.1.0";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = with pkgs; [ pkg-config makeWrapper ];
          buildInputs = with pkgs; [ sqlite.out ];
          # The `checks` derivation runs the test suite. The installable
          # package should not run host-dependent integration tests.
          doCheck = false;
          cargoBuildFlags = [ "--workspace" ];
          preBuild = ''
            export PATH=${pkgs.lib.makeBinPath [ pkgs.cmake pkgs.ninja ]}:$PATH
            unset AWS_LC_SYS_USE_SYSTEM
          '';
          postInstall = ''
            wrapProgram $out/bin/kongchi \
              --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.nix ]} \
              --set-default KONGCHI_NIXPKGS ${nixpkgs}
            sandbox_bin="$(find target -type f -path '*/release/kongchi-sandbox' | head -n1)"
            install -Dm755 "$sandbox_bin" $out/bin/kongchi-sandbox
          '';
          meta.mainProgram = "kongchi";
        };
      });

      checks = forAll (pkgs: {
        kongchi = pkgs.rustPlatform.buildRustPackage {
          pname = "kongchi-check";
          version = "0.1.0";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = with pkgs; [ pkg-config git perl ];
          buildInputs = with pkgs; [ sqlite.out ];
          preBuild = ''
            export PATH=${pkgs.lib.makeBinPath [ pkgs.cmake pkgs.ninja ]}:$PATH
            unset AWS_LC_SYS_USE_SYSTEM
          '';
          doCheck = true;
          # Bound the check so a hung test cannot hold a Nix build slot
          # forever; a timeout is a failed check, never a silent pass.
          checkPhase = ''
            timeout --kill-after=30s 1800s cargo test --workspace
          '';
        };
      });
    };
}
