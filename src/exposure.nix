# What a NixOS system ({ config, options, … }) exposes: the services its
# configuration enables (system and home-manager), the owner's corrections
# (module.nix), the OCI containers it declares and their number. Anything that throws is dropped.
system: let
  inherit (system) config;
  options = system.options or {};
  inherit (import ./lib.nix options) try describe renamed;

  # Store paths of every output of a package, [] when they cannot be read.
  outputsOf = p: let
    paths = try (let
      l = map (o: builtins.unsafeDiscardStringContext p.${o}.outPath) p.outputs;
    in
      builtins.deepSeq l l);
  in
    if builtins.isList paths
    then paths
    else [];

  # { package, version, outputs } of a package; nulls when it is not one.
  facts = p: let
    d =
      if p == null
      then null
      else try (describe p);
  in
    if d == null
    then {
      package = null;
      version = null;
      outputs = [];
    }
    else {
      package = d.name;
      inherit (d) version;
      outputs = outputsOf p;
    };

  # NixOS enables some services itself (nscd): every definition of `enable`
  # is in the file that declares it, or there is none. Without options, no
  # evidence of that: the service counts.
  selfEnabled = n: let
    o = try (options.services.${n}.enable or null);
    defs = try (o.definitionsWithLocations or null);
    decls = map toString (try (o.declarations or []));
  in
    builtins.isList defs && builtins.all (d: builtins.elem (toString d.file) decls) defs;

  # Enabled services of an attrset of modules, with a package.
  services = modules: keep:
    if builtins.isAttrs modules
    then
      builtins.concatMap (n: let
        m = try modules.${n};
        f = facts (try (m.package or null));
      in
        if keep n && builtins.isAttrs m && try (m.enable or false) == true && f.package != null
        then [({name = n;} // f)]
        else []) (builtins.attrNames modules)
    else [];

  users = try (config.home-manager.users or {});
  homeServices =
    if builtins.isAttrs users
    then builtins.concatMap (u: services (try (users.${u}.services or {})) (_: true)) (builtins.attrNames users)
    else [];

  # Unique by name, first occurrence wins, then sorted by name.
  uniqueSorted = l:
    builtins.sort (a: b: a.name < b.name) (builtins.foldl' (acc: e:
      if builtins.any (x: x.name == e.name) acc
      then acc
      else acc ++ [e]) []
    l);

  entries = try (config.tabularium.exposure or {});
  declared = try (config.virtualisation.oci-containers.containers or {});

  # Name, image and whether the configuration builds it (a tarball or a stream).
  containers =
    if builtins.isAttrs declared
    then
      map (n: let
        c = declared.${n};
        image = try (c.image or null);
      in {
        name = n;
        image =
          if builtins.isString image
          then image
          else null;
        built = try (c.imageFile or null) != null || try (c.imageStream or null) != null;
      }) (builtins.sort (a: b: a < b) (builtins.attrNames declared))
    else [];
in {
  inherit containers;
  # Legacy hosts set `system` in nixosSystem and leave hostPlatform unset: the
  # evaluated pkgs then carry the platform.
  platform = let
    p = try (config.nixpkgs.hostPlatform.system or null);
    q = try (system.pkgs.stdenv.hostPlatform.system or null);
  in
    if builtins.isString p
    then p
    else if builtins.isString q
    then q
    else null;
  deduced = uniqueSorted (services (try (config.services or {})) (n: !renamed "services" n && !selfEnabled n) ++ homeServices);
  corrections =
    if builtins.isAttrs entries
    then
      uniqueSorted (map (n: let
        e = entries.${n};
        own = e.package or null;
        # Without its own package, the entry is services.<name> (a renamed one is never read).
        package =
          if own != null
          then own
          else if renamed "services" n
          then null
          else try (config.services.${n}.package or null);
      in
        {
          name = n;
          inherit (e) exposed reason;
        }
        // facts package) (builtins.attrNames entries))
    else [];
  images =
    if builtins.isAttrs declared
    then builtins.length (builtins.attrNames declared)
    else 0;
}
