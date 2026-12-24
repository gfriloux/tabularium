# tabularium urgent: the rule is tested alone (urgency-rule.nix); here the command, the KEV cache, the export.
{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C deploy6 shell;
  fixed = id: pkg: sev: ''{"id":"${id}","package":"${pkg}","version":"1.0","severity":"${sev}"}'';
  other = "/nix/store/00000000000000000000000000000001-nixos-system-clochette-26.11.20261020.02c087f";
  mkUrgent = name: script:
    mkTest name ''
      ${shell}
      export TABULARIUM_NOW=20261109T120000Z
      # kev <file> <id>...: a KEV catalogue holding these ids.
      kev() {
        local f=$1
        shift
        jq -n '{catalogVersion: "2026.12.04", vulnerabilities: ($ARGS.positional | map({cveID: .}))}' --args "$@" >"$f"
      }
      # withfixed <json array>: update0 with these entries fixed (solid).
      withfixed() { jq -c --argjson e "$1" '.fixed.solid += $e' <<<"$update0"; }
      # deployed_with <json array>: the deployed state of skitarii with these CVEs.
      deployed_with() {
        jq -nc --arg t ${S} --argjson c "$1" '{deployed: {status: "scanned", toplevel: $t, cves: $c}}'
      }
      # run <args>: stdout, stderr and the exit code ($rc) of tabularium.
      run() {
        rc=0
        tabularium "$@" >stdout 2>stderr || rc=$?
        cat stdout stderr
      }
      # exposed_states <images> [<reason>] [<via name>]: deployed and main states of skitarii that expose a service
      # (its closure holds openssl), hide another one, and declare <images> container images.
      exposed_states() {
        jq -nc --arg t ${S} --argjson n "$1" --arg r "''${2:-behind a proxy}" --arg v "''${3:-openssh}" '
          {corrections: "abc", images: $n, entries: [
            {name: $v, package: "openssh", version: "1", exposed: true, origin: "deduced", reason: null,
             closure: [{name: "openssl", version: "1"}]},
            {name: "nginx", package: "nginx", version: "1", exposed: false, origin: "declared", reason: $r, closure: []}]} as $e
          | {deployed: {status: "scanned", toplevel: $t, exposure: $e}, main: {status: "scanned", exposure: $e}}'
      }
      # A scan of skitarii: openssl 9.8 (exposed), zlib 9.5 and libfoo 9.1 (not exposed) fixed by the update.
      severe_scan() {
        rec skitarii 20261107T213427Z ${C} ${S}
        export states_extra="$(exposed_states "$@")"
        cvex skitarii 20261108T102706Z "$main" ${S} "$update0" \
          "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"},${fixed "CVE-2026-4" "zlib" "9.5"},${fixed "CVE-2026-5" "libfoo" "9.1"}]')"
        unset states_extra
        kev $TMPDIR/kev.json CVE-2026-999
        export FAKE_KEV=$TMPDIR/kev.json
      }
      # image_scan [<package of CVE-2026-20>]: skitarii scanned with three containers. web and cache are scanned, db is
      # not (registry unreadable), cache is not scanned on main (scan failed: its comparison is partial). CVEs of web:
      # 20 fixed by the deploy (9.8), 21 and 22 remaining and severe (22 in three packages: one with a fix upstream, one wont-fix),
      # 24 in KEV, 26 severe and `wont-fix` (libw); of cache:
      # 23 severe, 25 in KEV, both without a known fix; of old (scanned, same on main): 27 severe and `wont-fix`.
      image_scan() {
        rec skitarii 20261107T213427Z ${C} ${S}
        export states_extra="$(jq -nc --arg t ${S} --arg wp "''${1:-openssl}" '
          def e($id; $p; $s; $f): {id: $id, package: $p, version: "1", severity: $s, fix: $f};
          def img($n; $c): {name: $n, image: "example.org/\($n):1.0", digest: null, pinned: false, status: "scanned", cves: $c};
          def not($n; $r): {name: $n, image: "example.org/\($n):1.0", digest: null, pinned: false, status: "not scanned", reason: $r, cves: null};
          {corrections: "abc", images: 3, entries: [
            {name: "web", kind: "container", exposed: true, origin: "deduced", reason: null},
            {name: "cache", kind: "container", exposed: true, origin: "deduced", reason: null}]} as $x
          | {deployed: {status: "scanned", toplevel: $t, exposure: $x, images: [
               img("web"; [e("CVE-2026-20"; $wp; "9.8"; "fixed"), e("CVE-2026-21"; "zlib"; "9.2"; "fixed"),
                           e("CVE-2026-22"; "curl"; "9.3"; "not-fixed"), e("CVE-2026-22"; "libcurl"; "9.3"; "fixed"), e("CVE-2026-22"; "libv"; "9.3"; "wont-fix"),
                           e("CVE-2026-24"; "libk"; "5.0"; "not-fixed"),
                           e("CVE-2026-26"; "libw"; "9.6"; "wont-fix")]),
               img("old"; [e("CVE-2026-27"; "liby"; "9.7"; "wont-fix")]),
               img("cache"; [e("CVE-2026-23"; "libx"; "9.4"; "not-fixed"), e("CVE-2026-25"; "libm"; "4.0"; "not-fixed")]),
               not("db"; "registry unreadable")]},
             main: {status: "scanned", exposure: $x, images: [
               img("web"; []), img("old"; []), not("cache"; "scan failed"), not("db"; "registry unreadable")]}}')"
        cvex skitarii 20261108T102706Z "$main" ${S} "$(jq -c --arg wp "''${1:-openssl}" '. + {images: {
            web: {status: "same", fixed: [{id: "CVE-2026-20", package: $wp, version: "1", severity: "9.8"}], remaining: []},
            old: {status: "same", fixed: [], remaining: []},
            cache: {status: "partial", fixed: [], remaining: []}}}' <<<"$update0")" "$update0"
        unset states_extra
        kev $TMPDIR/kev.json CVE-2026-24 CVE-2026-25
        export FAKE_KEV=$TMPDIR/kev.json
      }
      # vex <host> <statements json array>: the OpenVEX document of a host; $P its product IRI.
      P=https://github.com/gfriloux/tabularium/products/host/skitarii
      vex() {
        mkdir -p $st/vex
        jq -n --argjson s "$2" '{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex", author: "t",
          timestamp: "2026-11-01T00:00:00Z", version: 1, statements: $s}' >$st/vex/$1.openvex.json
      }
      # na <cve> <product iri> <note>: a not_affected statement; later <cve> <product iri> <date> <reason>.
      na() {
        jq -nc --arg c "$1" --arg p "$2" --arg n "''${3:-}" '{vulnerability: {name: $c}, products: [{"@id": $p}], status: "not_affected",
          justification: "component_not_present"} + (if $n == "" then {} else {status_notes: $n} end)'
      }
      later() {
        jq -nc --arg c "$1" --arg p "$2" --arg d "$3" --arg r "$4" '{vulnerability: {name: $c}, products: [{"@id": $p}],
          status: "under_investigation", status_notes: "review by \($d): \($r)"}'
      }
      skitarii() {
        rec skitarii 20261107T213427Z ${C} ${S}
        cvex skitarii 20261108T102706Z "$main" ${S} "''${1:-$update0}" "''${2:-$update0}"
      }
      ${script}
    '';
in {
  urgent_usage = mkUrgent "urgent-usage" ''
    run urgent a b
    [ $rc = 64 ]
  '';

  urgent_no_record = mkUrgent "urgent-no-record" ''
    run urgent
    [ $rc = 1 ]
    grep -q 'tabularium: nothing recorded yet' stderr
  '';

  urgent_unknown_host = mkUrgent "urgent-unknown-host" ''
    skitarii
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent nope
    [ $rc = 1 ]
    grep -q 'tabularium: no deployment recorded for nope' stderr
    [ ! -d $st/urgency ]
  '';

  urgent_clear = mkUrgent "urgent-clear" ''
    skitarii ${pkgs.lib.escapeShellArg deploy6}
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    grep -Eq '^host +urgent +severe, not exposed +severe, no image fix +exploited, no fix +excepted +scanned$' stdout
    grep -Eq '^skitarii +0 +\? +\? +0 +0 +2026-11-08 10:27$' stdout
    grep -Fxq 'urgent: none' stdout
    grep -Fxq 'KEV catalogue: 2026.12.04' stdout
    grep -Eq '^export: .*/nixos/urgency/20261109T120000Z\.json$' stdout
    [ -f $st/urgency/20261109T120000Z.json ]
  '';

  urgent_found = mkUrgent "urgent-found" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    grep -Eq '^skitarii +1 +\? +\? +0 +' stdout
    grep -Fxq 'urgent: 1 host (tabularium urgent <host>)' stdout
  '';

  urgent_kev = mkUrgent "urgent-kev" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-2" "zlib" "5.0"}]')"
    kev $TMPDIR/kev.json CVE-2026-2
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    grep -Eq '^skitarii +1 +' stdout
  '';

  urgent_host_detail = mkUrgent "urgent-host-detail" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra="$(deployed_with '[${fixed "CVE-2026-2" "zlib" "5.0"},${fixed "CVE-2026-3" "libfoo" "8.8"}]')"
    cvex skitarii 20261108T102706Z "$main" ${S} "$update0" \
      "$(withfixed '[${fixed "CVE-2026-2" "zlib" "5.0"},${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    unset states_extra
    kev $TMPDIR/kev.json CVE-2026-2 CVE-2026-3
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fxq 'urgent (2):' stdout
    grep -Fxq '  9.8  CVE-2026-1  openssl 1.0  update  severity' stdout
    grep -Fxq '  5.0  CVE-2026-2  zlib 1.0  update  KEV' stdout
    first=$(grep -n 'CVE-2026-1  ' stdout | cut -d: -f1)
    second=$(grep -n 'CVE-2026-2  ' stdout | cut -d: -f1)
    [ "$first" -lt "$second" ]
    grep -Fxq 'exploited, no fix (1):' stdout
    grep -Fxq '  8.8  CVE-2026-3  libfoo 1.0  KEV' stdout
    grep -Fxq '  scanned  2026-11-08 10:27' stdout
  '';

  urgent_host_clear_fleet_urgent = mkUrgent "urgent-host-clear-fleet-urgent" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    rec clochette 20261107T213427Z ${C} ${other}
    cvex clochette 20261108T102706Z "$main" ${other} "$update0"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent clochette
    [ $rc = 0 ]
    jq -e '.predicate.hosts | keys == ["clochette", "skitarii"]' $st/urgency/20261109T120000Z.json
    jq -e '.predicate.hosts.skitarii.urgent | length == 1' $st/urgency/20261109T120000Z.json
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    [ $rc = 10 ]
  '';

  urgent_never_scanned = mkUrgent "urgent-never-scanned" ''
    rec clochette 20261107T213427Z ${C} ${other}
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Eq '^clochette +\? +\? +\? +\? +\? +never$' stdout
    grep -Fxq 'urgent: none' stdout
  '';

  urgent_stale_scan = mkUrgent "urgent-stale-scan" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    rec skitarii 20261108T120000Z ${C} /nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Eq '^skitarii +\? +\? +\? +\? +\? +stale scan$' stdout
  '';

  urgent_update_unknown = mkUrgent "urgent-update-unknown" ''
    skitarii "$update0" '{"status":"unavailable"}'
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Eq '^skitarii +0 \[update unknown\] +\? +\? +0 +' stdout
  '';

  urgent_degraded = mkUrgent "urgent-degraded" ''
    skitarii "$(jq -c '.status = "degraded"' <<<"$update0")"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    grep -Eq '^skitarii +0 \[degraded\] +\? +\? +0 +' stdout
  '';

  urgent_old_scan = mkUrgent "urgent-old-scan" ''
    rec skitarii 20261030T213427Z ${C} ${S}
    cvex skitarii 20261101T100000Z "$main" ${S} "$update0"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    TABULARIUM_NOW=20261110T120000Z run urgent
    [ $rc = 0 ]
    grep -Eq '^skitarii +0 +\? +\? +0 +0 +2026-11-01 10:00 \[9 d old\]$' stdout
  '';

  urgent_kev_offline_cached = mkUrgent "urgent-kev-offline-cached" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-2" "zlib" "5.0"}]')"
    kev $TMPDIR/kev.json CVE-2026-2
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    [ -f $TABULARIUM_STORE/.kev/catalogue.json ]
    cp stdout first
    unset FAKE_KEV
    touch -d '2 days ago' $TABULARIUM_STORE/.kev/catalogue.json
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    grep -Fq 'tabularium: KEV catalogue not refreshed, using the copy of 2026.12.04' stderr
    grep -Fxq 'KEV catalogue: 2026.12.04' stdout
    grep -Eq '^skitarii +1 +\? +\? +0 +' stdout
  '';

  urgent_kev_fresh_cache = mkUrgent "urgent-kev-fresh-cache" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-2" "zlib" "5.0"}]')"
    kev $TMPDIR/kev.json CVE-2026-2
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    unset FAKE_KEV
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    absent 'not refreshed' stderr
    absent 'unavailable' stderr
    grep -Fxq 'KEV catalogue: 2026.12.04' stdout
  '';

  urgent_kev_unavailable = mkUrgent "urgent-kev-unavailable" ''
    skitarii
    run urgent
    [ $rc = 11 ]
    grep -Fq 'tabularium: KEV catalogue unavailable' stderr
    grep -Fxq 'KEV catalogue: unavailable' stdout
    grep -Eq '^skitarii +0 +\? +\? +' stdout
    jq -e '.predicate.rule.kev == null' $st/urgency/20261109T120000Z.json
    # severity alone still makes it urgent: 10 wins over 11.
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    grep -Eq '^skitarii +1 +\? +\? +' stdout
  '';

  urgent_kev_garbage = mkUrgent "urgent-kev-garbage" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-2" "zlib" "5.0"}]')"
    kev $TMPDIR/kev.json CVE-2026-2
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    touch -d '2 days ago' $TABULARIUM_STORE/.kev/catalogue.json
    echo '<html>error</html>' >$TMPDIR/garbage.json
    export FAKE_KEV=$TMPDIR/garbage.json
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    grep -Fq 'KEV catalogue not refreshed, using the copy of 2026.12.04' stderr
    grep -Eq '^skitarii +1 +' stdout
    jq -e '.catalogVersion == "2026.12.04"' $TABULARIUM_STORE/.kev/catalogue.json
  '';

  urgent_export_shape = mkUrgent "urgent-export-shape" ''
    skitarii
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    f=$st/urgency/20261109T120000Z.json
    [ "$(jq -s length $f)" = 1 ]
    jq -e '.["_type"] == "https://in-toto.io/Statement/v1" and .subject == []
      and .predicateType == "https://github.com/gfriloux/tabularium/predicates/urgency/v0.1"
      and .predicate.rule.severity == 9
      and .predicate.rule.kev == {catalogVersion: "2026.12.04", count: 1}
      and .predicate.generatedAt == "2026-11-09T12:00:00Z"
      and .predicate.repository == "nixos"
      and .predicate.hosts.skitarii.scan == "2026-11-08T10:27:06Z"' $f
    scan=$(jq -r '.predicate.generatedAt' $st/cve/skitarii/20261108T102706Z.json)
    [ "$(jq -r '.predicate.hosts.skitarii.scan' $f)" = "$scan" ]
  '';

  urgent_large_export = mkUrgent "urgent-large-export" ''
    skitarii
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.states.deployed.cves = [range(3000) | {id: "CVE-2026-\(.)", package: "p\(.)", version: "1", severity: "5.0"}]' $f >$f.new
    mv $f.new $f
    kev $TMPDIR/kev.json CVE-2026-10 CVE-2026-2999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    grep -Eq '^skitarii +0 +\? +\? +2 +' stdout
    jq -e '.predicate.hosts.skitarii.exploitedNoFix | length == 2' $st/urgency/20261109T120000Z.json
  '';

  urgent_freshness_only = mkUrgent "urgent-freshness-only" ''
    fresh 20261107T215211Z "$main" '{"RogueLeader":{"status":"never-recorded"}}'
    run urgent
    [ $rc = 1 ]
    grep -q 'tabularium: nothing recorded yet' stderr
    [ ! -d $st/urgency ]
  '';

  status_urgent_column = mkUrgent "status-urgent-column" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    fresh 20261107T215211Z "$main" "$behind"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    cell=$(grep -E '^skitarii ' stdout | awk '{print $2}')
    [ "$cell" = 1 ]
    tabularium status >status
    grep -Eq '^host +deployed +nixpkgs +behind main +urgent +CVE fixed by deploy +by update +scanned$' status
    grep -Eq "^skitarii +2026-11-07 +2026-10-20 +15 d, 11301 c +$cell +0 +1 \(1 solid\) +2026-11-08 10:27$" status
  '';

  status_urgent_missing = mkUrgent "status-urgent-missing" ''
    skitarii
    fresh 20261107T215211Z "$main" "$behind"
    tabularium status >status
    grep -Eq '^skitarii +2026-11-07 +2026-10-20 +15 d, 11301 c +\? +0 +0 +2026-11-08 10:27$' status
  '';

  status_urgent_outdated = mkUrgent "status-urgent-outdated" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    fresh 20261107T215211Z "$main" "$behind"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    cvex skitarii 20261109T080000Z "$main" ${S} "$update0" "$update0"
    tabularium status >status
    grep -E '^skitarii ' status >row
    grep -Fq 'outdated (tabularium urgent)' row
    absent '15 d, 11301 c +1 ' row
    tabularium status skitarii >detail
    grep -Fxq '  urgent       outdated (tabularium urgent)' detail
  '';

  status_urgent_after_redeploy = mkUrgent "status-urgent-after-redeploy" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    fresh 20261107T215211Z "$main" "$behind"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    rec skitarii 20261109T130000Z ${C} /nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4
    tabularium status >status
    grep -E '^skitarii ' status >row
    grep -Fq 'stale (redeployed since)' row
    absent 'outdated' row
    cell=$(awk -F ' {2,}' '{ print $5 }' row)
    [ "$cell" = '?' ]
    tabularium status skitarii >detail
    grep -Fxq '  urgent       ?' detail
  '';

  status_urgent_host_line = mkUrgent "status-urgent-host-line" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    tabularium status skitarii >detail
    grep -Fxq '  urgent       1' detail
  '';

  status_urgent_no_record = mkUrgent "status-urgent-no-record" ''
    skitarii
    fresh 20261107T215211Z "$main" '{"RogueLeader":{"status":"never-recorded"}}'
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    tabularium status >status
    grep -Eq '^RogueLeader +never +- +- +- +\? ' status
  '';

  urgent_unreadable_record = mkUrgent "urgent-unreadable-record" ''
    skitarii
    mkdir -p $st/deployments/ghost
    echo 'not json' >$st/deployments/ghost/20261107T213427Z.json
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Eq '^ghost +\? +\? +\? +\? +\? +never$' stdout
    grep -Eq '^skitarii +0 +\? +\? +0 +' stdout
    jq -e '.predicate.hosts.ghost.coverage == "no record"' $st/urgency/20261109T120000Z.json
    run urgent ghost
    [ $rc = 1 ]
    grep -q 'tabularium: no deployment recorded for ghost' stderr
    tabularium status >status 2>/dev/null
    grep -Eq '^ghost +never +- +- +- +\? ' status
  '';

  urgent_host_order = mkUrgent "urgent-host-order" ''
    for h in alpha beta Zeta; do
      rec $h 20261107T213427Z ${C} ${S}
      cvex $h 20261108T102706Z "$main" ${S} "$update0"
    done
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    sed -n '2,4p' stdout | awk '{print $1}' >order-urgent
    tabularium status | sed -n '2,4p' | awk '{print $1}' >order-status
    printf 'Zeta\nalpha\nbeta\n' >expected
    cmp order-urgent expected
    cmp order-status expected
  '';

  urgent_not_scanned = mkUrgent "urgent-not-scanned" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra='{"deployed":{"status":"skipped","reason":"needs a local build of 3 derivations"}}'
    cvex skitarii 20261108T102706Z "$main" ${S} '{"status":"unavailable"}' '{"status":"unavailable"}'
    unset states_extra
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Eq '^skitarii +\? +\? +\? +\? +\? +2026-11-08 10:27$' stdout
    jq -e '.predicate.hosts.skitarii.coverage == "not scanned"' $st/urgency/20261109T120000Z.json
  '';

  status_urgency_line = mkUrgent "status-urgency-line" ''
    skitarii
    fresh 20261107T215211Z "$main" "$behind"
    tabularium status >status
    grep -Fxq 'urgency: not computed (tabularium urgent)' status
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    tabularium status >status
    grep -Fxq 'urgency: computed 2026-11-09 12:00, KEV catalogue 2026.12.04' status
    unset FAKE_KEV
    rm -r $TABULARIUM_STORE/.kev
    TABULARIUM_NOW=20261109T130000Z run urgent
    tabularium status >status
    grep -Fxq 'urgency: computed 2026-11-09 13:00, KEV catalogue unavailable' status
  '';

  urgent_kev_bad_entries = mkUrgent "urgent-kev-bad-entries" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-2" "zlib" "5.0"}]')"
    kev $TMPDIR/kev.json CVE-2026-2
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    touch -d '2 days ago' $TABULARIUM_STORE/.kev/catalogue.json
    echo '{"catalogVersion":"2026.12.05","vulnerabilities":["a"]}' >$TMPDIR/bad.json
    export FAKE_KEV=$TMPDIR/bad.json
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    grep -Fq 'KEV catalogue not refreshed, using the copy of 2026.12.04' stderr
    jq -e '.catalogVersion == "2026.12.04"' $TABULARIUM_STORE/.kev/catalogue.json
  '';

  urgent_kev_drops_bad_ids = mkUrgent "urgent-kev-drops-bad-ids" ''
    skitarii
    echo '{"catalogVersion":"2026.12.05","vulnerabilities":[{"cveID":"CVE-2026-2"},"x",{"cveID":"junk"},{"cveID":5}]}' >$TMPDIR/kev.json
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    jq -e '.predicate.rule.kev == {catalogVersion: "2026.12.05", count: 1}' $st/urgency/20261109T120000Z.json
  '';

  urgent_kev_empty = mkUrgent "urgent-kev-empty" ''
    skitarii
    echo '{"catalogVersion":"2026.12.05","vulnerabilities":[]}' >$TMPDIR/kev.json
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Fxq 'KEV catalogue: unavailable' stdout
    [ ! -f $TABULARIUM_STORE/.kev/catalogue.json ]
  '';

  urgent_kev_escape_in_version = mkUrgent "urgent-kev-escape-in-version" ''
    skitarii
    jq -n '{catalogVersion: "\u001b[31mX", vulnerabilities: [{cveID: "CVE-2026-2"}]}' >$TMPDIR/kev.json
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 11 ]
    grep -Fxq 'KEV catalogue: unavailable' stdout
    [ ! -f $TABULARIUM_STORE/.kev/catalogue.json ]
  '';

  urgent_kev_corrupt_cache = mkUrgent "urgent-kev-corrupt-cache" ''
    skitarii
    mkdir -p $TABULARIUM_STORE/.kev
    echo 'not json' >$TABULARIUM_STORE/.kev/catalogue.json
    run urgent
    [ $rc = 11 ]
    grep -Fq 'tabularium: KEV catalogue unavailable' stderr
    grep -Fxq 'KEV catalogue: unavailable' stdout
  '';

  urgent_clean_output = mkUrgent "urgent-clean-output" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "evil" "9.8"}]')"
    f=$(echo $st/cve/skitarii/*.json)
    jq -c --arg p "$(printf 'x\033[31my')" '.predicate.comparisons.update.fixed.solid[0].package = $p' $f >$f.new
    mv $f.new $f
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fq 'x?[31my' stdout
    n=$(grep -c "$(printf '\033')" stdout || true)
    [ "$n" = 0 ]
    tabularium status skitarii >detail
    grep -Fq 'x?[31my' detail
    n=$(grep -c "$(printf '\033')" detail || true)
    [ "$n" = 0 ]
  '';

  urgent_severe_column = mkUrgent "urgent-severe-column" ''
    severe_scan 6
    run urgent
    [ $rc = 10 ]
    grep -Eq '^host +urgent +severe, not exposed +severe, no image fix +exploited, no fix +excepted +scanned$' stdout
    grep -Eq '^skitarii +1 +2 +\? +0 +0 +2026-11-08 10:27 \[6 images not scanned\]$' stdout
    severe_scan 0
    TABULARIUM_NOW=20261109T120100Z run urgent
    absent 'images not scanned' stdout
  '';

  urgent_host_detail_exposure = mkUrgent "urgent-host-detail-exposure" ''
    severe_scan 6
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fxq 'urgent (1):' stdout
    grep -Fxq '  9.8  CVE-2026-1  openssl 1.0  update  severity  via openssh' stdout
    grep -Fxq 'severe, not exposed (2):' stdout
    grep -Fxq '  9.5  CVE-2026-4  zlib 1.0  update' stdout
    grep -Fxq '  9.1  CVE-2026-5  libfoo 1.0  update' stdout
    grep -Fxq 'exploited, no fix (0):' stdout
    grep -Fxq 'exposure:' stdout
    grep -Eq '^  openssh +exposed +deduced$' stdout
    grep -Eq '^  nginx +not exposed +"behind a proxy"$' stdout
    grep -Fxq 'containers: 6 images, 0 scanned, 6 not scanned' stdout
    # In this order.
    a=$(grep -n '^urgent (' stdout | cut -d: -f1)
    b=$(grep -n '^severe, not exposed' stdout | cut -d: -f1)
    c=$(grep -n '^exploited, no fix' stdout | cut -d: -f1)
    d=$(grep -n '^exposure:' stdout | cut -d: -f1)
    e=$(grep -n '^containers:' stdout | cut -d: -f1)
    [ "$a" -lt "$b" ] && [ "$b" -lt "$c" ] && [ "$c" -lt "$d" ] && [ "$d" -lt "$e" ]
  '';

  urgent_no_images_line = mkUrgent "urgent-no-images-line" ''
    severe_scan 0
    run urgent skitarii
    absent '^containers:' stdout
    grep -Fxq 'exposure:' stdout
  '';

  urgent_severe_only_exit = mkUrgent "urgent-severe-only-exit" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra="$(exposed_states 6)"
    cvex skitarii 20261108T102706Z "$main" ${S} "$update0" \
      "$(withfixed '[${fixed "CVE-2026-4" "zlib" "9.5"}]')"
    unset states_extra
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    grep -Eq '^skitarii +0 +1 +\? +0 +' stdout
    grep -Fxq 'urgent: none' stdout
  '';

  urgent_incomplete_exposure = mkUrgent "urgent-incomplete-exposure" ''
    severe_scan 0
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.states.main.exposure.entries[0].closure = null' $f >$f.new
    mv $f.new $f
    run urgent skitarii
    [ $rc = 10 ]
    # main's exposure is incomplete: every severe fix of the update stays urgent.
    grep -Fxq 'urgent (3):' stdout
    grep -Fxq 'severe, not exposed: ? (exposure incomplete)' stdout
    absent '^severe, not exposed (' stdout
    grep -Fxq 'exposure:' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    grep -Eq '^skitarii +3 +\? +\? +0 +' stdout
  '';

  # A deployed state exposing nothing says so, never a bare header.
  urgent_nothing_exposed = mkUrgent "urgent-nothing-exposed" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra="$(jq -nc --arg t ${S} '{corrections: "abc", images: 0, entries: []} as $e
      | {deployed: {status: "scanned", toplevel: $t, exposure: $e}, main: {status: "scanned", exposure: $e}}')"
    cvex skitarii 20261108T102706Z "$main" ${S} "$update0" "$update0"
    unset states_extra
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent skitarii
    [ $rc = 0 ]
    grep -Fxq 'exposure: nothing exposed' stdout
    absent '^exposure:$' stdout
  '';

  # An old scan has no exposure: the figure is unknown, never 0.
  urgent_old_scan_exposure = mkUrgent "urgent-old-scan-exposure" ''
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 10 ]
    grep -Eq '^skitarii +1 +\? +\? +0 +' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    [ $rc = 10 ]
    grep -Fxq 'severe, not exposed: ? (exposure unknown, rescan: tabularium cve skitarii)' stdout
    absent '^exposure:' stdout
    absent '^containers:' stdout
  '';

  urgent_control_characters = mkUrgent "urgent-control-characters" ''
    severe_scan 6 "$(printf 'why\033[31m')" "$(printf 'ssh\033[0m')"
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fq 'via ssh?[0m' stdout
    grep -Fq '"why?[31m"' stdout
    n=$(grep -c "$(printf '\033')" stdout || true)
    [ "$n" = 0 ]
  '';

  status_images_marker = mkUrgent "status-images-marker" ''
    severe_scan 6
    fresh 20261107T215211Z "$main" "$behind"
    run urgent
    [ $rc = 10 ]
    tabularium status >status
    grep -E '^skitarii ' status >row
    grep -Eq ' 2026-11-08 10:27 \[6 images not scanned\]$' row
    cvex skitarii 20261109T080000Z "$main" ${S} "$update0" "$update0"
    tabularium status >status
    grep -E '^skitarii ' status >row
    absent 'images not scanned' row
  '';

  status_host_severe = mkUrgent "status-host-severe" ''
    severe_scan 6
    run urgent
    [ $rc = 10 ]
    tabularium status skitarii >detail
    grep -Fxq '  urgent       1' detail
    grep -Fxq '  severe, not exposed: 2' detail
    # An old scan: unknown.
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    TABULARIUM_NOW=20261109T120100Z run urgent
    tabularium status skitarii >detail
    grep -Fxq '  severe, not exposed: ?' detail
    # Scanned again since: nothing, as for the other urgency figures.
    cvex skitarii 20261109T080000Z "$main" ${S} "$update0" "$update0"
    tabularium status skitarii >detail
    grep -Fxq '  urgent       outdated (tabularium urgent)' detail
    absent 'severe, not exposed' detail
  '';

  urgent_fleet_no_fix_column = mkUrgent "urgent-fleet-no-fix-column" ''
    image_scan
    run urgent
    [ $rc = 10 ]
    grep -Eq '^host +urgent +severe, not exposed +severe, no image fix +exploited, no fix +excepted +scanned$' stdout
    grep -Eq '^skitarii +1 +0 +3 +2 +0 +2026-11-08 10:27 \[1 image not scanned\]$' stdout
  '';

  urgent_host_image_lines = mkUrgent "urgent-host-image-lines" ''
    image_scan
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fxq '  9.8  CVE-2026-20  web: openssl 1  deploy  severity  via web' stdout
    grep -Fxq 'severe, no image fix (3; 2 the distribution will not fix):' stdout
    # Per container, one line per CVE: CVE-2026-22 sits in two packages of web and counts once.
    grep -Fxq '  cache: 1 (fix unknown 1)' stdout
    grep -Fxq '    9.4  CVE-2026-23  libx 1  fix unknown' stdout
    grep -Fxq '  web: 2 (fix upstream 2; 1 will not fix)' stdout
    grep -Fxq '  old: 0 (1 will not fix)' stdout
    absent 'CVE-2026-26' stdout
    absent 'CVE-2026-27' stdout
    grep -Fxq '    9.3  CVE-2026-22  curl 1 (no fix known), libcurl 1 (fix upstream), libv 1 (will not fix)' stdout
    grep -Fxq '    9.2  CVE-2026-21  zlib 1  fix upstream' stdout
    grep -Fxq 'exploited, no fix (2):' stdout
    grep -Fxq '  5.0  CVE-2026-24  web: libk 1  KEV' stdout
    grep -Fxq '  4.0  CVE-2026-25  cache: libm 1  KEV  fix unknown' stdout
    a=$(grep -n '^severe, not exposed' stdout | cut -d: -f1)
    b=$(grep -n '^severe, no image fix' stdout | cut -d: -f1)
    c=$(grep -n '^exploited, no fix' stdout | cut -d: -f1)
    [ "$a" -lt "$b" ] && [ "$b" -lt "$c" ]
    jq -e '.predicate.hosts.skitarii | (.severeNoImageFix | length) == 7 and .images.declared == 4' \
      $st/urgency/20261109T120000Z.json
  '';

  urgent_host_no_wont_fix = mkUrgent "urgent-host-no-wont-fix" ''
    image_scan
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.states.deployed.images |= map(if .cves == null then . else .cves |= map(select(.fix != "wont-fix")) end)' $f >$f.new
    mv $f.new $f
    run urgent skitarii
    grep -Fxq 'severe, no image fix (3):' stdout
    absent 'will not fix' stdout
  '';

  urgent_host_containers_line = mkUrgent "urgent-host-containers-line" ''
    image_scan
    run urgent skitarii
    grep -Fxq 'containers: 4 images, 3 scanned, 1 not scanned (db: registry unreadable)' stdout
    grep -Fxq '  main: cache: scan failed' stdout
    absent 'images declared, not scanned' stdout
  '';

  urgent_all_scanned_line = mkUrgent "urgent-all-scanned-line" ''
    image_scan
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.states.deployed.images |= map(select(.status == "scanned")) | .predicate.states.main.images |= map(select(.status == "scanned"))' $f >$f.new
    mv $f.new $f
    run urgent skitarii
    grep -Fxq 'containers: 3 images, 3 scanned' stdout
    absent '^  main:' stdout
  '';

  urgent_old_scan_images = mkUrgent "urgent-old-scan-images" ''
    severe_scan 2
    run urgent
    grep -Eq '^skitarii +1 +2 +\? +0 +0 +2026-11-08 10:27 \[2 images not scanned\]$' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    [ $rc = 10 ]
    grep -Fxq 'severe, no image fix: ? (images not scanned, rescan: tabularium cve skitarii)' stdout
    grep -Fxq 'containers: 2 images, 0 scanned, 2 not scanned' stdout
  '';

  # No image read (--no-images, every image failed): the figure is unknown, never 0.
  urgent_no_image_scanned = mkUrgent "urgent-no-image-scanned" ''
    image_scan
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.states.deployed.images |= map(.status = "not scanned" | .reason = "skipped" | .cves = null)' $f >$f.new
    mv $f.new $f
    run urgent
    grep -Eq '^skitarii +0 +0 +\? +0 +0 +2026-11-08 10:27 \[4 images not scanned\]$' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    grep -Fxq 'severe, no image fix: ? (no image scanned)' stdout
    tabularium status skitarii >detail
    grep -Fxq '  severe, no image fix: ?' detail
  '';

  urgent_no_fix_exposure_unknown = mkUrgent "urgent-no-fix-exposure-unknown" ''
    image_scan
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.states.main.exposure.entries[0].exposed = "yes"' $f >$f.new
    mv $f.new $f
    run urgent skitarii
    grep -Fxq 'severe, no image fix: ? (exposure unknown)' stdout
  '';

  urgent_image_exit_10 = mkUrgent "urgent-image-exit-10" ''
    image_scan
    run urgent
    [ $rc = 10 ]
    # The deploy no longer fixes the image CVE: severe ones without fix are listed, they do not change the exit code.
    f=$(echo $st/cve/skitarii/*.json)
    jq -c '.predicate.comparisons.deploy.images.web.fixed = []' $f >$f.new
    mv $f.new $f
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 0 ]
    grep -Eq '^skitarii +0 +0 +4 +2 ' stdout
  '';

  urgent_image_control_chars = mkUrgent "urgent-image-control-chars" ''
    image_scan "$(printf 'x\033[31my')"
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fq 'web: x?[31my 1' stdout
    n=$(grep -c "$(printf '\033')" stdout || true)
    [ "$n" = 0 ]
  '';

  status_host_no_fix_line = mkUrgent "status-host-no-fix-line" ''
    image_scan
    run urgent
    tabularium status skitarii >detail
    grep -Fxq '  severe, not exposed: 0' detail
    grep -Fxq '  severe, no image fix: 3' detail
    a=$(grep -n 'severe, not exposed' detail | cut -d: -f1)
    b=$(grep -n 'severe, no image fix' detail | cut -d: -f1)
    [ "$b" -eq $((a + 1)) ]
    # An old scan: unknown.
    skitarii "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    TABULARIUM_NOW=20261109T120100Z run urgent
    tabularium status skitarii >detail
    grep -Fxq '  severe, no image fix: ?' detail
  '';

  status_marker_from_object = mkUrgent "status-marker-from-object" ''
    image_scan
    fresh 20261107T215211Z "$main" "$behind"
    run urgent
    tabularium status >status
    grep -E '^skitarii ' status >row
    grep -Eq ' 2026-11-08 10:27 \[1 image not scanned\]$' row
  '';

  status_marker_from_old_urgency_export = mkUrgent "status-marker-from-old-urgency-export" ''
    severe_scan 3
    fresh 20261107T215211Z "$main" "$behind"
    run urgent
    f=$st/urgency/20261109T120000Z.json
    jq -c '.predicate.hosts.skitarii.images = 3 | del(.predicate.hosts.skitarii.severeNoImageFix)' $f >$f.new
    mv $f.new $f
    tabularium status >status
    grep -E '^skitarii ' status >row
    grep -Eq ' 2026-11-08 10:27 \[3 images not scanned\]$' row
    tabularium status skitarii >detail
    grep -Fxq '  severe, no image fix: ?' detail
  '';

  urgent_excepted_not_affected = mkUrgent "urgent-excepted-not-affected" ''
    image_scan
    vex skitarii "[$(na CVE-2026-23 $P/container/cache)]"
    run urgent
    [ $rc = 10 ]
    grep -Eq '^host +urgent +severe, not exposed +severe, no image fix +exploited, no fix +excepted +scanned$' stdout
    grep -Eq '^skitarii +1 +0 +2 +2 +1 +2026-11-08 10:27' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    grep -Fxq 'excepted (1):' stdout
    grep -Fxq '  9.4  CVE-2026-23  cache: libx 1  not affected (component_not_present)' stdout
    absent 'cache: 1 ' stdout
    a=$(grep -n '^exploited, no fix' stdout | cut -d: -f1)
    b=$(grep -n '^excepted (' stdout | cut -d: -f1)
    [ "$a" -lt "$b" ]
    jq -e '.predicate.hosts.skitarii | (.excepted | length) == 1 and .exceptions.file == "skitarii.openvex.json"' \
      $st/urgency/20261109T120000Z.json
  '';

  urgent_excepted_later = mkUrgent "urgent-excepted-later" ''
    image_scan
    vex skitarii "[$(later CVE-2026-23 $P/container/cache 2027-03-01 'waiting for the image')]"
    run urgent skitarii
    grep -Fxq '  9.4  CVE-2026-23  cache: libx 1  later until 2027-03-01  waiting for the image' stdout
  '';

  urgent_excepted_expired = mkUrgent "urgent-excepted-expired" ''
    image_scan
    vex skitarii "[$(later CVE-2026-20 $P/container/web 2026-11-01 'old word')]"
    run urgent
    [ $rc = 10 ]
    grep -Eq '^skitarii +1 +0 +3 +2 +0 \[1 expired\] +2026-11-08 10:27' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    [ $rc = 10 ]
    grep -Eq 'CVE-2026-20 .*  \[exception expired 2026-11-01\]$' stdout
    grep -Fxq 'excepted (0):' stdout
  '';

  urgent_excepted_two_packages = mkUrgent "urgent-excepted-two-packages" ''
    image_scan
    vex skitarii "[$(na CVE-2026-22 $P/container/web)]"
    run urgent skitarii
    grep -Fxq '  9.3  CVE-2026-22  web: curl 1, libcurl 1, libv 1  not affected (component_not_present)' stdout
    grep -Fxq 'excepted (1):' stdout
  '';

  urgent_exceptions_unreadable = mkUrgent "urgent-exceptions-unreadable" ''
    skitarii
    rec clochette 20261107T213427Z ${C} ${other}
    cvex clochette 20261108T102706Z "$main" ${other} "$update0" "$update0"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    mkdir -p $st/vex
    echo '{ not json' >$st/vex/skitarii.openvex.json
    run urgent
    [ $rc = 11 ]
    [ "$(grep -c '^tabularium: exceptions of skitarii unreadable$' stderr)" = 1 ]
    absent 'clochette unreadable' stderr
    grep -Eq '^skitarii +0 +\? +\? +0 +\? +2026-11-08 10:27$' stdout
    grep -Eq '^clochette +0 +\? +\? +0 +0 +2026-11-08 10:27$' stdout
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    [ $rc = 11 ]
    grep -Fxq 'excepted: ? (exceptions unreadable)' stdout
    # JSON, but not an OpenVEX document: the same.
    echo '{"statements": 1}' >$st/vex/skitarii.openvex.json
    TABULARIUM_NOW=20261109T120200Z run urgent
    [ $rc = 11 ]
    [ "$(grep -c '^tabularium: exceptions of skitarii unreadable$' stderr)" = 1 ]
    grep -Eq '^skitarii +0 +\? +\? +0 +\? ' stdout
  '';

  urgent_exceptions_invalid = mkUrgent "urgent-exceptions-invalid" ''
    image_scan
    vex skitarii '[{"vulnerability": {"name": "CVE-2026-23"}, "products": [{"@id": "'$P/container/cache'"}], "status": "under_investigation"}]'
    run urgent skitarii
    [ $rc = 10 ]
    grep -Fxq 'exceptions: statement 0 invalid (no review date) CVE-2026-23' stdout
    grep -Fxq 'excepted (0):' stdout
    absent 'unreadable' stderr
  '';

  urgent_excepted_control_chars = mkUrgent "urgent-excepted-control-chars" ''
    image_scan
    vex skitarii "[$(later CVE-2026-23 $P/container/cache 2027-03-01 "$(printf 'wait\033[31ming')")]"
    run urgent skitarii
    grep -Fq 'later until 2027-03-01  wait?[31ming' stdout
    n=$(grep -c "$(printf '\033')" stdout || true)
    [ "$n" = 0 ]
  '';

  status_excepted_line = mkUrgent "status-excepted-line" ''
    image_scan
    fresh 20261107T215211Z "$main" "$behind"
    vex skitarii "[$(later CVE-2026-23 $P/container/cache 2027-03-01 'waiting')]"
    run urgent
    tabularium status skitarii >detail
    grep -Fxq '  excepted: 1' detail
    a=$(grep -n 'severe, no image fix' detail | cut -d: -f1)
    b=$(grep -n '  excepted:' detail | cut -d: -f1)
    [ "$b" -eq $((a + 1)) ]
    # The review date passes after the export: the figures are outdated, as when the host was scanned again.
    TABULARIUM_NOW=20270302T120000Z tabularium status >status
    grep -E '^skitarii ' status >row
    grep -Fq 'outdated (tabularium urgent)' row
    TABULARIUM_NOW=20270302T120000Z tabularium status skitarii >detail
    grep -Fxq '  urgent       outdated (tabularium urgent)' detail
    absent 'excepted:' detail
    # The day itself is not past.
    TABULARIUM_NOW=20270301T120000Z tabularium status skitarii >detail
    grep -Fxq '  excepted: 1' detail
    # An export made before exceptions: none.
    f=$st/urgency/20261109T120000Z.json
    jq -c 'del(.predicate.hosts.skitarii.excepted, .predicate.hosts.skitarii.exceptions)' $f >$f.new
    mv $f.new $f
    tabularium status skitarii >detail
    grep -Fxq '  excepted: 0' detail
  '';

  urgent_excepted_host_two_packages = mkUrgent "urgent-excepted-host-two-packages" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra="$(exposed_states 0)"
    cvex skitarii 20261108T102706Z "$main" ${S} "$update0" \
      "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"},${fixed "CVE-2026-1" "libssl" "9.8"}]')"
    unset states_extra
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    vex skitarii "[$(na CVE-2026-1 $P)]"
    run urgent skitarii
    grep -Fxq 'excepted (2):' stdout
    [ "$(grep -c '^  9.8  CVE-2026-1  ' stdout)" = 2 ]
    grep -Fxq '  9.8  CVE-2026-1  libssl 1.0  not affected (component_not_present)' stdout
    grep -Fxq '  9.8  CVE-2026-1  openssl 1.0  not affected (component_not_present)' stdout
  '';

  urgent_expired_marker_in_lists = mkUrgent "urgent-expired-marker-in-lists" ''
    severe_scan 0
    vex skitarii "[$(later CVE-2026-4 $P 2026-11-01 'old word')]"
    run urgent skitarii
    grep -Eq '^  9.5  CVE-2026-4  zlib 1.0  update  \[exception expired 2026-11-01\]$' stdout
    rm -rf $TABULARIUM_STORE/.kev
    image_scan
    vex skitarii "[$(later CVE-2026-24 $P/container/web 2026-11-02 'old'),$(later CVE-2026-21 $P/container/web 2026-11-03 'old')]"
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii
    grep -Eq '^  5.0  CVE-2026-24  web: libk 1  KEV  \[exception expired 2026-11-02\]$' stdout
    grep -Eq '^    9.2  CVE-2026-21  zlib 1  fix upstream  \[exception expired 2026-11-03\]$' stdout
  '';
}
