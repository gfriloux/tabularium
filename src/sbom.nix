# SBOM of <host>'s toplevel at commit <rev> of the flake checked out at <repo>.
{
  repo,
  rev,
  host,
  nixpkgs,
  bombon,
}: let
  fleet = builtins.getFlake "git+file://${repo}?rev=${rev}";
  pkgs = import nixpkgs {system = builtins.currentSystem;};
  inherit (pkgs) lib;
  config = fleet.nixosConfigurations.${host}.config;
  b = import bombon {inherit pkgs;};

  # bombon reads `meta` (CPE, licences, pname and version) only from derivations
  # it reaches as attribute values. A NixOS toplevel names most of its packages
  # through string contexts, so they came out bare, their name and version
  # guessed from the store path. The packages the configuration names are
  # handed over as values.
  named = lib.filter lib.isDerivation (
    config.environment.systemPackages
    ++ lib.concatMap (u: u.home.packages or []) (lib.attrValues (config.home-manager.users or {}))
    ++ [config.boot.kernelPackages.kernel]
  );

  # `extraPaths` of bombon also joins the runtime closure, and would list
  # outputs that are not on the host. Here it feeds the metadata only.
  buildBom = b.callPackage (bombon + "/nix/build-bom.nix") {
    inherit (b.__internal) buildtimeDependencies;
    runtimeDependencies = drv: _: b.__internal.runtimeDependencies drv [];
  };

  # bombon walks the whole build graph once per extra path and keeps every
  # walk: with the packages of a workstation the evaluation went past 14 GB
  # (1.4 GB without them). One derivation that names them all gives one walk,
  # 2.1 GB. It is never built.
  carrier = pkgs.runCommand "tabularium-named" {inherit named;} "";
in
  buildBom config.system.build.toplevel {extraPaths = [carrier];}
