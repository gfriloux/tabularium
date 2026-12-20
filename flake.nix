{
  description = "tabularium: health records of a NixOS fleet, derived from its repository";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    stc = {
      url = "github:gfriloux/stc";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    bombon = {
      url = "github:nikstur/bombon";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    sbomnix = {
      url = "github:tiiuae/sbomnix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = {
    self,
    nixpkgs,
    stc,
    bombon,
    sbomnix,
  }: let
    system = "x86_64-linux";
    pkgs = nixpkgs.legacyPackages.${system};
    tabulariumWeb = pkgs.rustPlatform.buildRustPackage {
      pname = "tabularium-web";
      version = "0.1.0";
      src = ./web;
      cargoLock.lockFile = ./web/Cargo.lock;
    };
    # bombon merges components of the same name and version and kept the first
    # one, sometimes the one without CPE (glibc); the patch keeps the richest.
    bombonPatched = pkgs.applyPatches {
      name = "bombon-patched";
      src = bombon;
      patches = [./src/bombon-dedup.patch];
    };
    tabularium = pkgs.writeShellApplication {
      name = "tabularium";
      runtimeInputs = with pkgs; [git jq nix coreutils findutils gnugrep gnused curl miller syft grype sbomnix.packages.${system}.default tabulariumWeb];
      runtimeEnv = {
        TABULARIUM_SBOM_NIX = "${./src/sbom.nix}";
        TABULARIUM_BOMBON = "${bombonPatched}";
        TABULARIUM_NIXPKGS = "${nixpkgs}";
        TABULARIUM_NIX = "${./src}";
        TABULARIUM_CVE_JQ = "${./src/cve.jq}";
        TABULARIUM_JQ = "${./src/jq}";
      };
      text = builtins.readFile ./src/tabularium.sh;
    };
  in {
    nixosModules.default = import ./src/module.nix;

    packages.${system} = {
      inherit tabularium;
      tabularium-web = tabulariumWeb;
      default = tabularium;
    };

    checks.${system} = import ./checks {
      inherit pkgs tabularium tabulariumWeb;
      seals = stc.lib.puritySeals.${system};
      src = self;
    };

    formatter.${system} = pkgs.alejandra;
  };
}
