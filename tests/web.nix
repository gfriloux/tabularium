# The site and `tabularium status` read the same store: same figures. Uses the
# real package (the script of lib.nix has no tabularium-web), like cli.nix.
{
  pkgs,
  tabularium,
}: let
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C deploy6 shell;
  mkWeb = name: script:
    pkgs.runCommand "tabularium-${name}" {nativeBuildInputs = [pkgs.git pkgs.jq tabularium];} ''
      export HOME=$TMPDIR TABULARIUM_STORE=$TMPDIR/store
      mkdir -p $TMPDIR/nixos && cd $TMPDIR/nixos
      git init -q -b main
      git config user.email test@example.org
      git config user.name test
      echo '{}' > flake.nix
      git add flake.nix && git commit -qm init
      ${shell}
      ${script}
      touch $out
    '';
in {
  web_matches_status = mkWeb "web-matches-status" ''
    # skitarii: a usable scan, then a later one with nothing to compare
    rec skitarii 20261107T213427Z ${C} ${S}
    fresh 20261107T215211Z "$main" "$behind"
    cvex skitarii 20261108T102706Z "$main" ${S} ${pkgs.lib.escapeShellArg deploy6}
    export states_extra='{"deployed":{"status":"skipped","reason":"needs a local build of 3 derivations"}}'
    cvex skitarii 20261109T080000Z "$main" ${S} '{"status":"unavailable"}' '{"status":"unavailable"}'
    unset states_extra
    # RogueLeader: scanned, then redeployed
    rec RogueLeader 20261107T213427Z ${C} ${S}
    cvex RogueLeader 20261108T102706Z "$main" ${S} ${pkgs.lib.escapeShellArg deploy6}
    rec RogueLeader 20261108T120000Z ${C} /nix/store/11111111111111111111111111111111-nixos-system-RogueLeader-26.11.20261105.f9a75f4
    # clochette: never scanned
    rec clochette 20261107T213427Z ${C} ${S}

    tabularium status >status
    tabularium web --out $TMPDIR/site >/dev/null
    # One <tr> per line, to read the row of a host.
    row() { tr -d '\n' <$TMPDIR/site/index.html | sed 's/<tr/\n<tr/g' | grep "host/nixos/$1.html"; }

    grep -Eq '^skitarii .* 6 \(5 triage, 1 patch\) +0 +2026-11-08 10:27$' status
    row skitarii | grep -q '>6<'
    row skitarii | grep -q '2026-11-08 10:27'
    grep -Eq '^RogueLeader .*stale \(redeployed since\)' status
    row RogueLeader | grep -q 'stale scan'
    ! row RogueLeader | grep -q '>6<'
    grep -Eq '^clochette .* never$' status
    row clochette | grep -q 'never'
  '';

  web_usage = mkWeb "web-usage" ''
    set +e
    tabularium web extra 2>err
    code=$?
    set -e
    test "$code" -eq 64
  '';

  web_default_out = mkWeb "web-default-out" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    tabularium web >stdout
    grep -qx "site: $TABULARIUM_STORE/.web/index.html" stdout
  '';
}
