# The site and `tabularium status` read the same store: same figures. Uses the
# real package (the script of lib.nix has no tabularium-web), like cli.nix.
{
  pkgs,
  tabularium,
}: let
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C deploy6 fixed shell;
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

    # keen: covered, one CVE of severity 9.8 fixed by the update (urgent)
    rec keen 20261107T213427Z ${C} ${S}
    cvex keen 20261108T102706Z "$main" ${S} "$update0" "$(jq -c '.fixed.solid += [{id: "CVE-2026-98000", package: "openssl", version: "1.0", severity: "9.8"}]' <<<"$update0")"
    # late: covered, then scanned again after the urgency export
    rec late 20261107T213427Z ${C} ${S}
    cvex late 20261108T102706Z "$main" ${S} ${pkgs.lib.escapeShellArg deploy6}

    # swift: urgent (9.8), then redeployed after the urgency export
    rec swift 20261107T213427Z ${C} ${S}
    cvex swift 20261108T102706Z "$main" ${S} "$update0" "$(jq -c '.fixed.solid += [{id: "CVE-2026-98001", package: "openssl", version: "1.0", severity: "9.8"}]' <<<"$update0")"

    # wary: covered, exposure known, 6 container images declared; the update fixes openssl 9.8
    # (exposed), zlib 9.5 and libfoo 9.1 (not exposed).
    rec wary 20261107T213427Z ${C} ${S}
    export states_extra="$(jq -nc --arg t ${S} '
      {corrections: "abc", images: 6, entries: [
        {name: "openssh", package: "openssh", version: "1", exposed: true, origin: "deduced", reason: null,
         closure: [{name: "openssl", version: "1"}]},
        {name: "nginx", package: "nginx", version: "1", exposed: false, origin: "declared", reason: "behind a proxy", closure: []}]} as $e
      | {deployed: {status: "scanned", toplevel: $t, exposure: $e}, main: {status: "scanned", exposure: $e}}')"
    cvex wary 20261108T102706Z "$main" ${S} "$update0" "$(jq -c '.fixed.solid += [${fixed "CVE-2026-1" "openssl" "9.8"}, ${fixed "CVE-2026-4" "zlib" "9.5"}, ${fixed "CVE-2026-5" "libfoo" "9.1"}]' <<<"$update0")"
    unset states_extra

    # imaged: three container images, web and cache scanned, db not; web has one severe CVE the deploy
    # fixes (urgent) and one severe CVE nobody fixes (severe, no image fix)
    # and one the distribution will not fix (counted apart).
    rec imaged 20261107T213427Z ${C} ${S}
    export states_extra="$(jq -nc --arg t ${S} '
      def img($n; $c): {name: $n, image: "example.org/\($n):1.0", digest: null, pinned: false, status: "scanned", cves: $c};
      {corrections: "abc", images: 3, entries: [
        {name: "web", kind: "container", exposed: true, origin: "deduced", reason: null},
        {name: "cache", kind: "container", exposed: true, origin: "deduced", reason: null}]} as $x
      | {deployed: {status: "scanned", toplevel: $t, exposure: $x, images: [
           img("web"; [{id: "CVE-2026-30", package: "openssl", version: "1", severity: "9.8"},
                       {id: "CVE-2026-31", package: "curl", version: "1", severity: "9.3"},
                       {id: "CVE-2026-32", package: "libw", version: "1", severity: "9.6", fix: "wont-fix"}]),
           img("cache"; []),
           {name: "db", image: "example.org/db:1.0", digest: null, pinned: false, status: "not scanned", reason: "registry unreadable", cves: null}]},
         main: {status: "scanned", exposure: $x, images: [img("web"; []), img("cache"; []),
           {name: "db", image: "example.org/db:1.0", digest: null, pinned: false, status: "not scanned", reason: "registry unreadable", cves: null}]}}')"
    cvex imaged 20261108T102706Z "$main" ${S} "$(jq -c '. + {images: {web: {status: "same", fixed: [{id: "CVE-2026-30", package: "openssl", version: "1", severity: "9.8"}], remaining: []}, cache: {status: "same", fixed: [], remaining: []}}}' <<<"$update0")" "$update0"
    unset states_extra

    # The KEV catalogue is a fresh cache: the sandbox has no network.
    mkdir -p $TABULARIUM_STORE/.kev
    echo '{"catalogVersion":"2026.12.04","vulnerabilities":[{"cveID":"CVE-2026-99999"}]}' >$TABULARIUM_STORE/.kev/catalogue.json
    TABULARIUM_NOW=20261109T120000Z tabularium urgent >urgent.txt 2>/dev/null || true
    cvex late 20261110T080000Z "$main" ${S} ${pkgs.lib.escapeShellArg deploy6}
    rec swift 20261109T130000Z ${C} /nix/store/11111111111111111111111111111111-nixos-system-swift-26.11.20261105.f9a75f4

    tabularium status >status
    tabularium web --out $TMPDIR/site >/dev/null
    # cell <host> <n>: text of the n-th cell of the host's fleet row, tags removed
    # (1 host, 2 deployed, 3 behind main, 4 urgent, 5 severe not exposed, 6 severe no image fix,
    # 7 exploited no fix, 8 CVE, 9 fixed by deploy, 10 fixed by update, 11 scanned, 12 SBOM).
    cell() {
      tr -d '\n' <$TMPDIR/site/index.html | sed 's/<tr/\n<tr/g' | grep "host/nixos/$1.html" \
        | sed 's/<\/tr>.*//' | awk -v n="$(($2 + 1))" 'BEGIN { RS = "<td" } NR == n' | sed 's/^[^>]*>//; s/<[^>]*>//g'
    }
    # urgent_col <host>: the urgent column of `tabularium status` (cells are separated by 2 spaces or more).
    urgent_col() { grep -E "^$1 " status | head -1 | awk -F ' {2,}' '{ print $5 }'; }
    # parity <host> <figure>: the site and status give the same urgent cell, and it is <figure>.
    parity() {
      test "$(urgent_col "$1")" = "$2" || { echo "$1 status urgent: '$(urgent_col "$1")', expected '$2'" >&2; exit 1; }
      same "$1" 4 "$2"
    }
    same() { test "$(cell "$1" "$2")" = "$3" || { echo "$1 cell $2: '$(cell "$1" "$2")', expected '$3'" >&2; exit 1; }; }

    grep -Eq '^skitarii .* 6 \(5 triage, 1 patch\) +0 +2026-11-08 10:27$' status
    grep -Eq '^skitarii +2026-11-07 +2026-10-20 +15 d, 11301 c +0 +6 ' status
    same skitarii 2 2026-11-07
    same skitarii 3 '15 d, 11301 c'
    same skitarii 9 6
    same skitarii 10 0
    case "$(cell skitarii 11)" in '2026-11-08 10:27'*) ;; *) echo "skitarii scanned: $(cell skitarii 11)" >&2; exit 1 ;; esac

    grep -Eq '^RogueLeader .*stale \(redeployed since\)' status
    same RogueLeader 9 'stale scan'
    same RogueLeader 10 -
    for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
      if test "$(cell RogueLeader $n)" = 6; then echo "stale scan shown as current" >&2; exit 1; fi
    done

    grep -Eq '^pale .* 6 \(5 triage, 1 patch\) \[degraded\] +0 +2026-11-08 10:27$' status
    same pale 9 '6 [degraded]'
    same pale 10 0

    grep -Eq '^mute +2026-11-07 +2026-10-20 +\? +\? +\? +\? +2026-11-08 10:27$' status
    same mute 3 '?'
    same mute 9 '?'
    same mute 10 '?'
    same mute 8 0

    grep -Eq '^clochette .* never$' status
    same clochette 11 never

    # The urgent cell of the site is the urgent column of status.
    parity keen 1
    same keen 7 0
    parity skitarii 0
    parity RogueLeader '?'
    parity clochette '?'
    parity pale '0 [degraded]'
    parity mute '?'
    parity late 'outdated (tabularium urgent)'
    same late 7 -
    parity swift '?'
    same swift 7 '?'
    # `severe, not exposed` and the images marker: the site shows what `tabularium urgent` printed.
    urgent_severe() { grep -E "^$1 " urgent.txt | head -1 | awk -F ' {2,}' '{ print $3 }'; }
    for h in wary keen skitarii; do
      test "$(urgent_severe $h)" = "$(cell $h 5)" || { echo "$h severe: urgent '$(urgent_severe $h)', site '$(cell $h 5)'" >&2; exit 1; }
    done
    same wary 5 2
    same keen 5 '?'
    grep -Eq '^wary +1 +2 +\? +0 +0 +2026-11-08 10:27 \[6 images not scanned\]$' urgent.txt
    case "$(cell wary 11)" in '2026-11-08 10:27 [6 images not scanned]') ;; *) echo "wary scanned: $(cell wary 11)" >&2; exit 1 ;; esac
    case "$(cell keen 11)" in *'images not scanned'*) echo "keen has no images marker" >&2; exit 1 ;; esac
    grep -q 'urgency computed 2026-11-09 12:00, KEV catalogue 2026.12.04' $TMPDIR/site/index.html
    if grep -q 'no urgency computed' $TMPDIR/site/index.html; then exit 1; fi
    # Images: `severe, no image fix` and the marker are the same in status, urgent and the site.
    urgent_nofix() { grep -E "^$1 " urgent.txt | head -1 | awk -F ' {2,}' '{ print $4 }'; }
    # `status <host>` prints the figure too: the same as the fleet cell and the urgent column.
    tabularium status imaged >status-imaged
    status_nofix=$(sed -nE 's/^ *severe, no image fix: (.*)$/\1/p' status-imaged)
    test -n "$status_nofix"
    test "$status_nofix" = "$(cell imaged 6)" || { echo "imaged no fix: status '$status_nofix', site '$(cell imaged 6)'" >&2; exit 1; }
    test "$status_nofix" = "$(urgent_nofix imaged)" || { echo "imaged no fix: status '$status_nofix', urgent '$(urgent_nofix imaged)'" >&2; exit 1; }
    same imaged 4 1
    same imaged 5 0
    same imaged 6 1
    same imaged 7 0
    test "$(urgent_nofix imaged)" = "$(cell imaged 6)"
    test "$(urgent_nofix wary)" = "$(cell wary 6)"
    same wary 6 '?'
    same keen 6 '?'
    grep -Eq '^imaged +1 +0 +1 +0 +0 +2026-11-08 10:27 \[1 image not scanned\]$' urgent.txt
    grep -Eq '^imaged .* 2026-11-08 10:27 \[1 image not scanned\]$' status
    same imaged 11 '2026-11-08 10:27 [1 image not scanned]'
    grep -q 'href="host/nixos/imaged.html#no-image-fix"' $TMPDIR/site/index.html
    grep -q 'severe, no image fix (1; 1 the distribution will not fix)' $TMPDIR/site/host/nixos/imaged.html
    grep -q 'web: openssl' $TMPDIR/site/host/nixos/imaged.html
    grep -q '<td>libw</td>' $TMPDIR/site/host/nixos/imaged.html
    grep -q 'containers: 3 images, 2 scanned, 1 not scanned (db: registry unreadable)' $TMPDIR/site/host/nixos/imaged.html
    same clochette 8 '?'
    same clochette 9 '?'
    same clochette 10 '?'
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
