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
          meta.mainProgram = "kongchi";
        };
      });
    };
}
