# tabularium.exposure: the owner's corrections to what a configuration
# exposes (src/exposure.nix). Options and one assertion only: importing this
# module leaves the toplevel unchanged.
{
  config,
  lib,
  ...
}: let
  inherit (lib) mkOption types;
in {
  options.tabularium.exposure = mkOption {
    default = {};
    description = "Services or packages declared exposed or not, overriding what tabularium deduces.";
    type = types.attrsOf (types.submodule {
      options = {
        package = mkOption {
          type = types.nullOr types.package;
          default = null;
          description = "Package of the entry; required unless services.<name> has a package.";
        };
        exposed = mkOption {
          type = types.bool;
          description = "Whether the entry is reachable from outside the host.";
        };
        reason = mkOption {
          type = types.strMatching ".*[^[:space:]].*";
          description = "Why; must not be blank.";
        };
      };
    });
  };

  # Reading `reason` and `exposed` makes a missing one fail the evaluation:
  # nothing else in the system reads them.
  config.assertions =
    lib.mapAttrsToList (name: e: {
      assertion = builtins.seq e.reason (builtins.seq e.exposed (e.package != null || (config.services.${name}.package or null) != null || config.virtualisation.oci-containers.containers ? ${name}));
      message = "tabularium.exposure.${name}: set `package`, services.${name} has none and no container is named ${name}";
    })
    config.tabularium.exposure;
}
