# Safe readers of a NixOS system, shared by important.nix and exposure.nix.
# Applied to the `options` of the system ({} when unknown).
options: rec {
  try = v: let
    r = builtins.tryEval v;
  in
    if r.success
    then r.value
    else null;

  # { name, version } of a derivation-like value, or null.
  describe = p: let
    parsed = builtins.parseDrvName (p.name or "");
    name = try (p.pname or parsed.name);
    version = try (p.version or parsed.version);
  in
    if builtins.isAttrs p && builtins.isString name && builtins.isString version && name != ""
    then {inherit name version;}
    else null;

  # Renamed options abort when read, which tryEval cannot catch; they are invisible.
  # A whole renamed module is itself an invisible option, and traces when read.
  renamed = ns: n: let
    o = try (options.${ns}.${n} or {});
  in
    try (o.enable.visible or true)
    == false
    || (try (o._type or "") == "option" && try (o.visible or true) == false);
}
