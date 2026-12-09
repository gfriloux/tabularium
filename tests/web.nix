# The site and `tabularium status` read the same store: same figures. Uses the
# real package (the script of lib.nix has no tabularium-web), like cli.nix.
{
  pkgs,
  tabularium,
}: let
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C deploy6 shell;
  deployDegraded = builtins.replaceStrings [''"status":"ok"''] [''"status":"degraded"''] deploy6;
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
    # pale: a source is missing on the deploy comparison
    rec pale 20261107T213427Z ${C} ${S}
    cvex pale 20261108T102706Z "$main" ${S} ${pkgs.lib.escapeShellArg deployDegraded}
    # mute: scanned, but nothing to compare
    rec mute 20261107T213427Z ${C} ${S}
    cvex mute 20261108T102706Z "$main" ${S} '{"status":"unavailable"}' '{"status":"unavailable"}'
    # clochette: never scanned
    rec clochette 20261107T213427Z ${C} ${S}

    tabularium status >status
    tabularium web --out $TMPDIR/site >/dev/null
    # cell <host> <n>: text of the n-th cell of the host's fleet row, tags removed
    # (1 host, 2 deployed, 3 behind main, 4 CVE, 5 fixed by deploy, 6 fixed by update, 7 scanned, 8 SBOM).
    cell() {
      tr -d '\n' <$TMPDIR/site/index.html | sed 's/<tr/\n<tr/g' | grep "host/nixos/$1.html" \
        | sed 's/<\/tr>.*//' | awk -v n="$(($2 + 1))" 'BEGIN { RS = "<td" } NR == n' | sed 's/^[^>]*>//; s/<[^>]*>//g'
    }
    same() { test "$(cell "$1" "$2")" = "$3" || { echo "$1 cell $2: '$(cell "$1" "$2")', expected '$3'" >&2; exit 1; }; }

    grep -Eq '^skitarii .* 6 \(5 triage, 1 patch\) +0 +2026-11-08 10:27$' status
    grep -Eq '^skitarii +2026-11-07 +2026-10-20 +15 d, 11301 c +\? +6 ' status
    same skitarii 2 2026-11-07
    same skitarii 3 '15 d, 11301 c'
    same skitarii 5 6
    same skitarii 6 0
    case "$(cell skitarii 7)" in '2026-11-08 10:27'*) ;; *) echo "skitarii scanned: $(cell skitarii 7)" >&2; exit 1 ;; esac

    grep -Eq '^RogueLeader .*stale \(redeployed since\)' status
    same RogueLeader 5 'stale scan'
    same RogueLeader 6 -
    for n in 1 2 3 4 5 6 7 8; do
      if test "$(cell RogueLeader $n)" = 6; then echo "stale scan shown as current" >&2; exit 1; fi
    done

    grep -Eq '^pale .* 6 \(5 triage, 1 patch\) \[degraded\] +0 +2026-11-08 10:27$' status
    same pale 5 '6 [degraded]'
    same pale 6 0

    grep -Eq '^mute +2026-11-07 +2026-10-20 +\? +\? +\? +\? +2026-11-08 10:27$' status
    same mute 3 '?'
    same mute 5 '?'
    same mute 6 '?'
    same mute 4 0

    grep -Eq '^clochette .* never$' status
    same clochette 7 never
    same clochette 4 '?'
    same clochette 5 '?'
    same clochette 6 '?'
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
