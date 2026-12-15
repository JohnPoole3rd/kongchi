{
  description = "Kongchi — a Rust orchestrator for OpenCode coding agents";

  # SP-03 / V2-45: pin the flake input to a rev instead of the floating
  # `nixos-unstable` branch, so `nix flake update` (review-gated by Renovate,
  # see .github/renovate.json) cannot silently pull a moving toolchain.
  # Rev below matches the committed flake.lock entry.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/2786a2a72088ecf32aea5b3ec52099e6a7cff78f";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      # SP-06 / V2-14 (flake side): keep the Nix store copy of the source tree
      # free of transient build artifacts. Secret-file hygiene (ignore patterns
      # for keys/certs/databases) is owned by the secrets lane via .gitignore;
      # this filter only trims generated/transient noise from `src = ./.`.
      srcFiltered = pkgs:
        pkgs.lib.cleanSourceWith {
          src = ./.;
          filter = path: _type:
            let
              base = builtins.baseNameOf path;
            in
            builtins.match "\\.tmp-.*" base == null
            && builtins.match "target" base == null
            && builtins.match "result" base == null
            && builtins.match "\\.kongchi" base == null;
        };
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
            # SP-04 / V2-46: soak + supply-chain tooling resolved from the repo
            # flake (locked via flake.lock) instead of floating `nixpkgs#…`
            # refs. scripts/ui-soak.sh should consume these via
            # `nix develop` / `nix build .#devShells.<system>.default`.
            nodejs
            chromium
            playwright-driver
            cargo-deny
            cargo-audit
          ];
          RUST_BACKTRACE = "1";
        };
      });

      packages = forAll (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "kongchi";
          version = "0.1.0";
          src = srcFiltered pkgs;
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
          src = srcFiltered pkgs;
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
