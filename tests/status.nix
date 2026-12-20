# tabularium status reads exports only: the tests write them by hand.
{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C deploy6 shell;
  # A fixed CVE entry as cve.jq writes it.
  fixed = id: pkg: sev: ''{"id":"${id}","package":"${pkg}","version":"1.0","severity":"${sev}"}'';
  mkStatus = name: script:
    mkTest name ''
      ${shell}
      ${script}
    '';
  # skitarii deployed and scanned, as on 2026-11-08.
  skitarii = ''
    rec skitarii 20261107T213427Z ${C} ${S}
    fresh 20261107T215211Z "$main" "$behind"
    cvex skitarii 20261108T102706Z "$main" ${S} ${pkgs.lib.escapeShellArg deploy6}
  '';
in {
  status_overview = mkStatus "status-overview" ''
    ${skitarii}
    tabularium status >stdout
    cat stdout
    grep -Eq '^skitarii +2026-11-07 +2026-10-20 +15 d, 11301 c +\? +6 \(5 triage, 1 patch\) +0 +2026-11-08 10:27$' stdout
    grep -Eq '^nixpkgs \(main → upstream\): up-to-date \(nixos-unstable, checked 2026-11-07 21:52\)$' stdout
    grep -Eq '^skitarii, fixed by deploy:$' stdout
    grep -Eq '^  8\.1  CVE-2026-94300  bind 1\.0$' stdout
  '';

  status_never_scanned = mkStatus "status-never-scanned" ''
    rec clochette 20261107T213427Z ${C} /nix/store/00000000000000000000000000000000-nixos-system-clochette
    tabularium status >stdout
    grep -Eq '^clochette +2026-11-07 +\? +\? +\? +\? +\? +never$' stdout
  '';

  status_stale_redeployed = mkStatus "status-stale-redeployed" ''
    ${skitarii}
    rec skitarii 20261108T120000Z ${C} /nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4
    tabularium status >stdout
    grep -Eq '^skitarii .*stale \(redeployed since\)' stdout
    absent 'skitarii, fixed by deploy:' stdout
  '';

  status_main_moved = mkStatus "status-main-moved" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    cvex skitarii 20261108T102706Z ffffffffffffffffffffffffffffffffffffffff ${S} ${pkgs.lib.escapeShellArg deploy6}
    tabularium status >stdout
    grep -Eq '^skitarii .*\[main moved since scan\]$' stdout
  '';

  status_freshness_stale = mkStatus "status-freshness-stale" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    fresh 20261106T120000Z "$main" "$behind"
    tabularium status >stdout
    grep -Eq '^skitarii +2026-11-07 +2026-10-20 +stale +' stdout
  '';

  status_detail_cap = mkStatus "status-detail-cap" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    seven=$(jq -c '.fixed.triage += [${fixed "CVE-2026-1" "zlib" "2.0"}]' <<<${pkgs.lib.escapeShellArg deploy6})
    cvex skitarii 20261108T102706Z "$main" ${S} "$seven"
    tabularium status >stdout
    test "$(grep -Ec '^  [0-9.]+  CVE-' stdout)" -eq 5
    grep -qx '  … 2 more (tabularium status skitarii)' stdout
  '';

  status_unreadable_export = mkStatus "status-unreadable-export" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    mkdir -p $st/cve/skitarii && echo 'not json' >$st/cve/skitarii/20261108T102706Z.json
    tabularium status >stdout 2>err
    grep -q 'is unreadable, skipped' err
    grep -Eq '^skitarii .* \? +\? +never$' stdout
  '';

  status_overview_unavailable = mkStatus "status-overview-unavailable" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    cvex skitarii 20261108T102706Z "$main" ${S} '{"status":"unavailable"}'
    tabularium status >stdout
    grep -Eq '^skitarii +2026-11-07 +2026-10-20 +\? +\? +\? +0 +2026-11-08 10:27$' stdout
  '';

  status_old_freshness = mkStatus "status-old-freshness" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    mkdir -p $st/freshness
    jq -n --argjson h "$behind" '{predicate: {hosts: $h, inputs: {}}}' >$st/freshness/20261107T215211Z.json
    tabularium status >stdout
    grep -Eq '^skitarii +2026-11-07 ' stdout
  '';

  status_never_recorded = mkStatus "status-never-recorded" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    fresh 20261107T215211Z "$main" '{"RogueLeader":{"status":"never-recorded"}}'
    tabularium status >stdout
    grep -Eq '^RogueLeader +never +- +- ' stdout
  '';

  status_no_main = mkStatus "status-no-main" ''
    ${skitarii}
    git branch -q -m dev
    tabularium status >stdout
    absent 'main moved' stdout
  '';

  status_empty = mkStatus "status-empty" ''
    set +e
    tabularium status 2>err
    code=$?
    set -e
    test "$code" -eq 1
  '';

  status_usage = mkStatus "status-usage" ''
    set +e
    tabularium status a b 2>/dev/null
    code=$?
    set -e
    test "$code" -eq 64
  '';

  status_host = mkStatus "status-host" ''
    ${skitarii}
    tabularium status skitarii >stdout
    cat stdout
    grep -qx 'skitarii' stdout
    grep -Eq '^  deployed +2026-11-07 \(commit 653ca74, nixpkgs 2026-10-20\)$' stdout
    grep -Eq '^  behind main +15 d, 11301 c$' stdout
    grep -Eq '^deployed → main: fixed 6 \(solid 0, triage 5, patch 1\), new 0, remaining 0, kernel 193 → 193$' stdout
    grep -qx '  fixed, triage:' stdout
    test "$(grep -Ec '^    [0-9.]+  CVE-' stdout)" -eq 6
    grep -qx '  linux 6.18.57 → 6.18.60' stdout
    grep -Eq '^main → update: ' stdout
  '';

  # Images of a deploy comparison: `status <host>` prints the sums, what was not compared and the fixed CVEs.
  status_host_images = mkStatus "status-host-images" ''
    ${skitarii}
    imgs='{"web":{"status":"changed","from":"sha256:a","to":"sha256:b","new":[],"remaining":[],
             "fixed":[{"id":"CVE-2099-0001","package":"busybox","version":"1.0","type":"apk","severity":"9.8","fix":"fixed"},
                      {"id":"CVE-2099-0002","package":"musl","version":"1.0","type":"apk","severity":null,"fix":"fixed"}]},
           "db":{"status":"added","from":null,"to":"sha256:c","fixed":[],"new":[],"remaining":[]},
           "old":{"status":"removed","from":"sha256:d","to":null,"fixed":[],"new":[],"remaining":[]},
           "a":{"status":"partial","from":"sha256:e","to":null,"fixed":[],"new":[],"remaining":[]},
           "b":{"status":"not scanned","from":null,"to":null,"fixed":[],"new":[],"remaining":[]}}'
    cvex skitarii 20261108T102706Z "$main" ${S} "$(jq -c --argjson i "$imgs" '. + {images: $i, status: "degraded"}' <<<${pkgs.lib.escapeShellArg deploy6})"
    tabularium status skitarii >stdout
    cat stdout
    grep -qx '  images: fixed 2, new 0, remaining 0, added: db, removed: old, not compared: a, b' stdout
    grep -qx '  fixed, image web:' stdout
    grep -qx '    9.8  CVE-2099-0001  busybox 1.0' stdout
    grep -qx '    -  CVE-2099-0002  musl 1.0' stdout
    absent 'null' stdout
    grep -Eq '^deployed → main: .*\[degraded: image a\]$' stdout
  '';

  status_host_images_missing_source = mkStatus "status-host-images-missing-source" ''
    ${skitarii}
    imgs='{"a":{"status":"partial","from":"sha256:e","to":null,"fixed":[],"new":[],"remaining":[]}}'
    cvex skitarii 20261108T102706Z "$main" ${S} "$(jq -c --argjson i "$imgs" '. + {images: $i, status: "degraded", missingSources: ["osv"]}' <<<${pkgs.lib.escapeShellArg deploy6})"
    tabularium status skitarii >stdout
    grep -Eq '^deployed → main: .*\[degraded: osv, image a\]$' stdout
  '';

  # Warnings alone: the bracket stays as it was.
  status_host_degraded_warnings_only = mkStatus "status-host-degraded-warnings-only" ''
    ${skitarii}
    cvex skitarii 20261108T102706Z "$main" ${S} "$(jq -c '. + {status: "degraded"}' <<<${pkgs.lib.escapeShellArg deploy6})"
    tabularium status skitarii >stdout
    grep -Eq '^deployed → main: .*\[degraded: \]$' stdout
  '';

  # No container: no line about images.
  status_host_images_none = mkStatus "status-host-images-none" ''
    ${skitarii}
    cvex skitarii 20261108T102706Z "$main" ${S} "$(jq -c '. + {images: {}}' <<<${pkgs.lib.escapeShellArg deploy6})"
    tabularium status skitarii >stdout
    absent 'images:' stdout
  '';

  status_host_unavailable = mkStatus "status-host-unavailable" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra='{"update":{"status":"skipped","reason":"upstream unavailable"}}'
    cvex skitarii 20261108T102706Z "$main" ${S} ${pkgs.lib.escapeShellArg deploy6} '{"status":"unavailable"}'
    tabularium status skitarii >stdout
    grep -qx 'main → update: unavailable (update: upstream unavailable)' stdout
  '';

  status_host_not_scanned = mkStatus "status-host-not-scanned" ''
    rec clochette 20261107T213427Z ${C} /nix/store/00000000000000000000000000000000-nixos-system-clochette
    tabularium status clochette >stdout
    grep -qx 'no CVE scan (tabularium cve clochette)' stdout
  '';

  status_host_unknown = mkStatus "status-host-unknown" ''
    ${skitarii}
    set +e
    tabularium status nope 2>err
    code=$?
    set -e
    test "$code" -eq 1
    grep -q 'no deployment recorded for nope' err
  '';

  # Real exports exceed the 128 KiB a single argument may hold.
  status_large_export = mkStatus "status-large-export" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    mkdir -p $st/cve/skitarii
    jq -n --arg m "$main" --arg t ${S} '[range(4000) | {id: "CVE-2026-\(.)", package: "pkg\(.)", version: "1.0", severity: "5.0"}] as $many
      | {predicate: {host: "skitarii", generatedAt: "2026-11-08T10:27:06Z", mainCommit: $m,
          states: {deployed: {status: "scanned", toplevel: $t}, main: {status: "scanned"}, update: {status: "scanned"}},
          comparisons: {deploy: {status: "ok", missingSources: [], fixed: {solid: [], triage: $many, patch: []},
            new: {solid: [], triage: []}, remaining: {solid: [], triage: $many}, uncertain: [], kernel: {from: 0, to: 0}, bumps: []}}}}' \
      >$st/cve/skitarii/20261108T102706Z.json
    tabularium status >stdout
    grep -Eq '^skitarii .* 4000 \(4000 triage\) ' stdout
  '';

  # A deployed state skipped by `cve --no-build` is unavailable, not stale.
  status_deployed_skipped = mkStatus "status-deployed-skipped" ''
    rec skitarii 20261107T213427Z ${C} ${S}
    export states_extra='{"deployed":{"status":"skipped","reason":"needs a local build of 3 derivations"}}'
    cvex skitarii 20261108T102706Z "$main" ${S} '{"status":"unavailable"}'
    tabularium status >stdout
    absent 'stale' stdout
    grep -Eq '^skitarii .* \? +0 +2026-11-08 10:27$' stdout
    tabularium status skitarii >detail
    grep -qx 'deployed → main: unavailable (deployed: needs a local build of 3 derivations)' detail
  '';

  # A later scan with nothing to compare does not hide the last usable one.
  status_usable_scan_kept = mkStatus "status-usable-scan-kept" ''
    ${skitarii}
    export states_extra='{"deployed":{"status":"skipped","reason":"needs a local build of 3 derivations"}}'
    cvex skitarii 20261109T080000Z "$main" ${S} '{"status":"unavailable"}' '{"status":"unavailable"}'
    tabularium status >stdout
    grep -Eq '^skitarii .* 6 \(5 triage, 1 patch\) +0 +2026-11-08 10:27$' stdout
    tabularium status skitarii >detail
    grep -q 'scanned      2026-11-08 10:27' detail
  '';

  # … unless the host was redeployed since: that scan is of another toplevel.
  status_usable_scan_redeployed = mkStatus "status-usable-scan-redeployed" ''
    ${skitarii}
    rec skitarii 20261108T120000Z ${C} /nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4
    export states_extra='{"deployed":{"status":"skipped","reason":"needs a local build of 3 derivations"}}'
    cvex skitarii 20261109T080000Z "$main" ${S} '{"status":"unavailable"}' '{"status":"unavailable"}'
    tabularium status >stdout
    grep -Eq '^skitarii .* \? +\? +2026-11-09 08:00$' stdout
  '';

  # Odd files in the store: each is skipped with a warning, the rest is shown.
  status_odd_exports = mkStatus "status-odd-exports" ''
    ${skitarii}
    rec clochette 20261107T213427Z ${C} /nix/store/00000000000000000000000000000000-nixos-system-clochette
    mkdir -p $st/cve/clochette
    echo null >$st/cve/clochette/20261108T100000Z.json
    rec RogueLeader 20261107T213427Z ${C} ${S}
    mkdir -p $st/cve/RogueLeader
    printf '{}\n{}\n' >$st/cve/RogueLeader/20261108T100000Z.json
    tabularium status >stdout 2>err
    test "$(grep -c 'is unreadable, skipped' err)" -eq 2
    grep -Eq '^skitarii .* 6 \(5 triage, 1 patch\) ' stdout
    grep -Eq '^clochette .* never$' stdout
  '';
}
