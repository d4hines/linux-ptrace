{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };
  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        haskellPackages = pkgs.haskellPackages.override {
          overrides = hself: hsuper: {
            posix-waitpid = hself.callCabal2nix "posix-waitpid" (pkgs.fetchFromGitHub {
              owner = "nh2";
              repo = "posix-waitpid";
              rev = "d2d7e06d85965dd022705d3d4e8348940afabb5f";
              sha256 = "sha256-9YtCAyDymy6U7DwFjdj3y+VGP0+7tn3eyq4RCNpPjvw=";
            }) {};

            linux-ptrace = hself.callCabal2nix "linux-ptrace" ./. {};
          };
        };
      in
      {
        packages.default = haskellPackages.linux-ptrace;

        devShells.default = haskellPackages.shellFor {
          packages = p: [ p.linux-ptrace ];
          buildInputs = with pkgs; [
            cabal-install
            haskellPackages.ghc
          ];
        };
      }
    );
}
