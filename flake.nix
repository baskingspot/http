{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-parts.follows = "baskingspot/flake-parts";
    baskingspot = {
      url = "github:baskingspot/nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      # imports and inputsFrom below mirror each other: the Zig toolchain is
      # the 0.17 module's, so the shell and the linter agree on one std.
      imports = with inputs.baskingspot.flakeModules; [
        base
        shed
        docs
        zig."0.17"
      ];

      perSystem =
        {
          pkgs,
          config,
          ...
        }:
        let
          # Project-specific tools. Go builds `tools/hpack-interop`, which
          # regenerates the HPACK interop fixture; the shell's Go is nixpkgs',
          # and go.mod names the floor.
          project = [
            pkgs.go
            # Cargo builds the reqwest side of `bench/compare`; the versioned
            # binary keeps the comparison reproducible from the flake.
            pkgs.cargo
            pkgs.rustc
            pkgs.gopls
            pkgs.h2spec
            pkgs.nghttp2
            pkgs.openssl.dev
            pkgs.openssl.out
            pkgs.pkg-config
            # Lint and format `scripts/check-crypto-consumer.sh`.
            pkgs.shfmt
            pkgs.shellcheck
          ];
        in
        {
          devShells.default = pkgs.mkShell {
            inputsFrom = [
              config.devShells.base
              config.devShells.shed
              config.devShells.docs
              config.devShells."zig-0-17"
            ];
            packages = project;
          };
        };
    };
}
