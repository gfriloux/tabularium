{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  # Toplevel basenames: deployed (the fake's default) and main.
  D = "00000000000000000000000000000000-nixos-system-clochette";
  M = "22222222222222222222222222222222-nixos-system-clochette";
  U = "33333333333333333333333333333333-nixos-system-clochette";
  # Store paths of the exposure fixtures.
  ssh = "/nix/store/44444444444444444444444444444444-openssh-10.6p1";
  ssl = "/nix/store/55555555555555555555555555555555-openssl-3.5.9";
  libc = "/nix/store/66666666666666666666666666666666-glibc-2.44-57";
  nginx = "/nix/store/77777777777777777777777777777777-nginx-1.29.0";
  nginxBuilt = "/nix/store/88888888888888888888888888888888-nginx-1.29.0";
  pg = "/nix/store/99999999999999999999999999999999-postgresql-17.6";
  searx = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-python3.14-searxng-1.0";
  pcre = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pcre2-10.46";
  # A deduced entry: name, version, output.
  deduced = name: version: output: ''{"name":"${name}","package":"${name}","version":"${version}","outputs":["${output}"]}'';
  # A repository with a flake.lock on main, fixtures under $TMPDIR, then `script`.
  mkCve = name: script:
    mkTest name ''
      export FAKE_VULNX=$TMPDIR/vulnx FAKE_NIX_TOPLEVELS=$TMPDIR/top FAKE_NIX_IMPORTANT=$TMPDIR/imp
      export FAKE_NIX_EXPOSURE=$TMPDIR/exposure FAKE_NIX_CLOSURE=$TMPDIR/closure
      export TABULARIUM_NOW=20261108T120000Z
      mkdir -p $FAKE_VULNX $FAKE_NIX_TOPLEVELS $FAKE_NIX_IMPORTANT $FAKE_NIX_EXPOSURE $FAKE_NIX_CLOSURE
      export_file=$TABULARIUM_STORE/nixos/cve/clochette/20261108T120000Z.json
      # vulnx <basename> <csv rows…>: what vulnxscan reports for that toplevel.
      vulnx() {
        local b=$1
        shift
        echo '"vuln_id","url","package","version_local","severity","grype","osv","vulnix","sum"' >$FAKE_VULNX/$b.csv
        for row in "$@"; do echo "$row" >>$FAKE_VULNX/$b.csv; done
        touch $FAKE_VULNX/$b.log
      }
      # patched <basename> <cve> <package>: a log line of vulnxscan's patch detection.
      patched() { echo "INFO     $2 for '$3' is patched with: ['/nix/store/x-$2.patch']" >>$FAKE_VULNX/$1.log; }
      important() { echo "$2" >$FAKE_NIX_IMPORTANT/$1.json; }
      # exposure <basename> <deduced JSON list> [corrections JSON list] [images] [containers JSON list]: what exposure.nix returns.
      exposure() {
        printf '{"deduced":%s,"corrections":%s,"images":%s,"containers":%s,"platform":"x86_64-linux"}' \
          "$2" "''${3:-[]}" "''${4:-0}" "''${5:-[]}" >$FAKE_NIX_EXPOSURE/$1.json
      }
      # closure <basename> <paths…>: what `nix path-info -r` prints for that path.
      closure() {
        local b=$1
        shift
        printf '%s\n' "$@" >$FAKE_NIX_CLOSURE/$b
      }
      main_at() { echo "/nix/store/$2" >$FAKE_NIX_TOPLEVELS/$1; }
      # upstream <sha>: head of nixos-unstable on (fake) GitHub.
      upstream() {
        export FAKE_GH=$TMPDIR/gh
        mkdir -p $FAKE_GH/repos/NixOS/nixpkgs/git/matching-refs/heads
        printf '[{"ref":"refs/heads/nixos-unstable","object":{"sha":"%s","type":"commit"}}]' "$1" \
          >$FAKE_GH/repos/NixOS/nixpkgs/git/matching-refs/heads/nixos-unstable
      }
      lock nixpkgs ${A} 1000000 nixos-unstable
      git add flake.lock && git commit -qm lock
      ${script}
    '';
  # clochette deployed at the lock commit, main one commit ahead with its own toplevel.
  deployedThenMain = ''
    tabularium record clochette -- true
    git commit -q --allow-empty -m next
    main_at "$(git rev-parse main)" ${M}
  '';
in {
  cve_deploy_diff = mkCve "cve-deploy-diff" ''
    ${deployedThenMain}
    vulnx ${D} '"CVE-2026-1","u","bind","9.20.29",8.1,1,0,1,2' '"CVE-2026-2","u","curl","8.16.0",5.3,1,0,0,1'
    vulnx ${M} '"CVE-2026-2","u","curl","8.17.0",5.3,1,0,0,1'
    tabularium cve clochette >stdout
    jq -e '
      .predicateType == "https://github.com/gfriloux/tabularium/predicates/cve/v0.1"
      and .predicate.host == "clochette"
      and .predicate.states.deployed.status == "scanned"
      and .predicate.comparisons.deploy.fixed.solid[0].package == "bind"
      and (.subject | map(.name) | index("/nix/store/${M}")) != null
    ' $export_file
    grep -qx 'deployed → main: fixed 1 (solid 1, triage 0, patch 0), new 0, remaining 1, kernel 0 → 0' stdout
    grep -qx "export: $export_file" stdout
  '';

  cve_source_warning = mkCve "cve-source-warning" ''
    ${deployedThenMain}
    vulnx ${D} '"CVE-2026-1","u","bind","9.20.29",8.1,1,0,1,2'
    vulnx ${M}
    echo "WARNING  vulnix: database download failed" >>$FAKE_VULNX/${M}.log
    tabularium cve clochette >stdout
    jq -e '.predicate.states.main.sources == ["grype"]' $export_file
    grep -q '\[degraded: vulnix\]' stdout
  '';

  cve_patched = mkCve "cve-patched" ''
    ${deployedThenMain}
    vulnx ${D} '"CVE-2026-3","u","openssl","3.5.9",7.5,1,0,0,1'
    vulnx ${M}
    patched ${M} CVE-2026-3 openssl
    tabularium cve clochette >stdout
    jq -e '.predicate.comparisons.deploy.fixed.patch[0].id == "CVE-2026-3"' $export_file
    grep -q 'fixed 1 (solid 0, triage 0, patch 1)' stdout
  '';

  cve_bumps = mkCve "cve-bumps" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    important ${D} '[{"name":"bind","version":"9.20.29"}]'
    important ${M} '[{"name":"bind","version":"9.20.31"}]'
    tabularium cve clochette >stdout
    grep -qx 'bumps deployed → main:' stdout
    grep -qx '  bind 9.20.29 → 9.20.31' stdout
  '';

  cve_no_build_skips = mkCve "cve-no-build-skips" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    FAKE_NIX_TO_BUILD=12 tabularium cve clochette --no-build >stdout
    jq -e '.predicate.states.main.status == "skipped" and .predicate.comparisons.deploy == {status: "unavailable"}' $export_file
    grep -q 'deployed → main: unavailable (main: needs a local build of 12 derivations)' stdout
    test ! -e $TMPDIR/nix-realise.log
  '';

  cve_builds_by_default = mkCve "cve-builds-by-default" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    FAKE_NIX_TO_BUILD=12 tabularium cve clochette >stdout 2>err
    grep -q 'main: 12 derivations to build' err
    grep -q '${M}' $TMPDIR/nix-realise.log
  '';

  cve_dirty_absent_skipped = mkCve "cve-dirty-absent-skipped" ''
    echo changed > flake.nix
    tabularium record clochette --allow-dirty -- true
    git checkout -q flake.nix
    vulnx ${D}
    FAKE_NIX_MISSING=1 tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.status == "skipped" and (.predicate.states.deployed.reason | test("dirty"))' $export_file
  '';

  cve_clean_absent_no_build = mkCve "cve-clean-absent-no-build" ''
    tabularium record clochette -- true
    FAKE_NIX_MISSING=1 FAKE_NIX_TO_BUILD=12 tabularium cve clochette --no-build >stdout 2>err
    grep -q 'deployed: 12 derivations to build' err
    jq -e '.predicate.states.deployed == {status: "skipped", reason: "needs a local build of 12 derivations"}' $export_file
    test ! -e $TMPDIR/vulnxscan.log
  '';

  cve_no_record = mkCve "cve-no-record" ''
    tabularium record RogueLeader -- true
    set +e
    tabularium cve rogueleader 2>err
    code=$?
    set -e
    test "$code" -eq 1
    grep -q 'no deployment recorded for rogueleader' err
  '';

  cve_usage = mkCve "cve-usage" ''
    set +e
    tabularium cve 2>/dev/null
    a=$?
    tabularium cve clochette --nope 2>/dev/null
    b=$?
    set -e
    test "$a" -eq 64
    test "$b" -eq 64
  '';

  cve_update_diff = mkCve "cve-update-diff" ''
    ${deployedThenMain}
    upstream ${B}
    echo /nix/store/${U} >$FAKE_NIX_TOPLEVELS/update
    vulnx ${D}
    vulnx ${M} '"CVE-2026-1","u","bind","9.20.29",8.1,1,0,1,2'
    vulnx ${U}
    tabularium cve clochette >stdout
    jq -e '
      .predicate.comparisons.update.fixed.solid[0].package == "bind"
      and .predicate.states.update.nixpkgs == {branch: "nixos-unstable", from: "${A}", to: "${B}"}
    ' $export_file
    grep -q '^main → update: fixed 1 ' stdout
  '';

  cve_update_up_to_date = mkCve "cve-update-up-to-date" ''
    ${deployedThenMain}
    upstream ${A}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.toplevel == .predicate.states.main.toplevel' $export_file
    test "$(wc -l <$TMPDIR/vulnxscan.log)" -eq 2
  '';

  cve_offline = mkCve "cve-offline" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    jq -e '
      .predicate.states.update.status == "skipped"
      and .predicate.states.update.reason == "upstream unavailable"
      and .predicate.comparisons.deploy.status != "unavailable"
    ' $export_file
  '';

  cve_scan_fails = mkCve "cve-scan-fails" ''
    ${deployedThenMain}
    upstream ${A}
    vulnx ${D}
    tabularium cve clochette >stdout 2>err
    grep -q '^main: fake vulnxscan: no fixture for ' err
    absent 'no fixture' $export_file
    jq -e '
      .predicate.states.main.status == "failed"
      and .predicate.comparisons.deploy == {status: "unavailable"}
      and .predicate.comparisons.update == {status: "unavailable"}
    ' $export_file
  '';

  # A dirty record leaves the deployed config unknown: bumps are unknown, not "none".
  cve_bumps_unknown = mkCve "cve-bumps-unknown" ''
    echo changed > flake.nix
    tabularium record clochette --allow-dirty -- true
    git checkout -q flake.nix
    git commit -q --allow-empty -m next
    main_at "$(git rev-parse main)" ${M}
    vulnx ${D}
    vulnx ${M}
    important ${M} '[{"name":"bind","version":"9.20.31"}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.comparisons.deploy.bumps == null' $export_file
    grep -qx 'bumps deployed → main: unknown' stdout
  '';

  # An unreadable vulnxscan report fails that state; the export is still written.
  cve_unreadable_report = mkCve "cve-unreadable-report" ''
    ${deployedThenMain}
    vulnx ${D}
    printf '"vuln_id","package"\n"a","b","c"\n' >$FAKE_VULNX/${M}.csv
    tabularium cve clochette >stdout
    jq -e '.predicate.states.main.status == "failed"' $export_file
  '';

  # OSV receives the host's component list: off unless asked for.
  cve_osv_off_by_default = mkCve "cve-osv-off-by-default" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    test "$(grep -c -- '--skip-osv' $TMPDIR/vulnxscan.log)" -eq 2
    jq -e '.predicate.states.main.sources == ["grype", "vulnix"] and .predicate.comparisons.deploy.status == "ok"' $export_file
  '';

  cve_osv_flag = mkCve "cve-osv-flag" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette --osv --no-build >stdout
    absent '--skip-osv' $TMPDIR/vulnxscan.log
    jq -e '.predicate.states.main.sources == ["grype", "osv", "vulnix"]' $export_file
  '';

  # A large closure: thousands of findings must not go through a command-line argument.
  cve_large_report = mkCve "cve-large-report" ''
    ${deployedThenMain}
    vulnx ${D}
    for i in $(seq 4000); do echo "\"CVE-2026-$i\",\"u\",\"pkg$i\",\"1.0\",5.0,1,0,0,1"; done >>$FAKE_VULNX/${D}.csv
    vulnx ${M}
    tabularium cve clochette >stdout
    grep -q 'deployed → main: fixed 4000 ' stdout
  '';

  cve_exposure = mkCve "cve-exposure" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "openssh" "10.6p1" ssh}]' '[]' 6
    closure ${D} /nix/store/${D} ${ssh}
    closure ${baseNameOf ssh} ${ssh} ${ssl} ${libc}
    tabularium cve clochette >stdout
    jq -e --arg main "$(git rev-parse main)" '.predicate.states.deployed.exposure
      | .corrections == $main
        and .images == 6
        and .entries[0].closure == [{name: "glibc", version: "2.44-57"}, {name: "openssh", version: "10.6p1"},
                                    {name: "openssl", version: "3.5.9"}]
        and (.entries[0] | .origin == "deduced" and .exposed == true and (has("outputs") | not))
    ' $export_file
    grep -qE '^  openssh +exposed +deduced$' stdout
  '';

  cve_container_entries = mkCve "cve-container-entries" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[{"name":"web","image":"example.org/web:1.0","built":true}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.exposure.entries
      == [{name: "web", kind: "container", exposed: true, origin: "deduced", reason: null}]' $export_file
    grep -qE '^  web +exposed +deduced +container$' stdout
  '';

  # Corrections come from main, for every state.
  cve_exposure_correction = mkCve "cve-exposure-correction" ''
    ${deployedThenMain}
    upstream ${B}
    echo /nix/store/${U} >$FAKE_NIX_TOPLEVELS/update
    vulnx ${D}
    vulnx ${M}
    vulnx ${U}
    exposure ${D} '[${deduced "openssh" "10.6p1" ssh}]'
    exposure ${U} '[${deduced "openssh" "10.7p1" ssh}]'
    exposure ${M} '[${deduced "openssh" "10.6p1" ssh}]' \
      '[{"name":"openssh","package":null,"version":null,"outputs":[],"exposed":false,"reason":"tailscale only"}]'
    tabularium cve clochette >stdout
    jq -e --arg main "$(git rev-parse main)" '[.predicate.states[] | .exposure]
      | length == 3
        and all(.corrections == $main
                and .entries == [{name: "openssh", package: "openssh", version: .entries[0].version,
                                  exposed: false, origin: "declared", reason: "tailscale only", closure: []}])
    ' $export_file
    grep -qE '^  openssh +not exposed +"tailscale only"$' stdout
  '';

  cve_exposure_absent_package = mkCve "cve-exposure-absent-package" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${M} '[]' '[{"name":"pg","package":"postgresql","version":"17.6","outputs":["${pg}"],"exposed":true,"reason":"r"}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.exposure.entries == [{name: "pg", package: "postgresql", version: "17.6",
              exposed: true, origin: "declared", reason: "r", closure: null}]
      and (.predicate.states.deployed.warnings | index("exposure: no closure for pg")) != null
      and .predicate.comparisons.deploy.status == "degraded"
    ' $export_file
  '';

  # Outputs not in the closure: the closure's path of the same package name stands in.
  cve_exposure_by_name = mkCve "cve-exposure-by-name" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "nginx" "1.29.0" nginx}]'
    closure ${D} /nix/store/${D} ${nginxBuilt}
    closure ${baseNameOf nginxBuilt} ${nginxBuilt} ${ssl}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed
      | .exposure.entries[0].closure == [{name: "nginx", version: "1.29.0"}, {name: "openssl", version: "3.5.9"}]
        and .warnings == []
    ' $export_file
  '';

  # Roots: the outputs found in the closure and the paths named as the package, both.
  cve_exposure_roots_union = mkCve "cve-exposure-roots-union" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "nginx" "1.29.0" nginx}]'
    closure ${D} /nix/store/${D} ${nginx} ${nginxBuilt}
    closure ${baseNameOf nginx} ${nginx} ${ssl}
    closure ${baseNameOf nginxBuilt} ${nginxBuilt} ${pcre}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.exposure.entries[0].closure
      == [{name: "nginx", version: "1.29.0"}, {name: "openssl", version: "3.5.9"}, {name: "pcre2", version: "10.46"}]
    ' $export_file
  '';

  # A root whose store name is not the package name stays in the closure.
  cve_exposure_root_name = mkCve "cve-exposure-root-name" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "searxng" "1.0" searx}]'
    closure ${D} /nix/store/${D} ${searx}
    closure ${baseNameOf searx} ${searx} ${ssl}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.exposure.entries[0].closure
      == [{name: "openssl", version: "3.5.9"}, {name: "python3.14-searxng", version: "1.0"}]
    ' $export_file
  '';

  # nix path-info failing on an entry's roots: no closure, a warning.
  cve_exposure_roots_unreadable = mkCve "cve-exposure-roots-unreadable" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "openssh" "10.6p1" ssh}]'
    closure ${D} /nix/store/${D} ${ssh}
    FAKE_NIX_PATH_INFO_FAIL=${baseNameOf ssh} tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed
      | .exposure.entries[0].closure == null
        and (.warnings | index("exposure: no closure for openssh")) != null
    ' $export_file
  '';

  # nix path-info failing on the toplevel: no exposed entry has a closure.
  cve_exposure_toplevel_unreadable = mkCve "cve-exposure-toplevel-unreadable" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "openssh" "10.6p1" ssh},${deduced "nginx" "1.29.0" nginx}]'
    closure ${D} /nix/store/${D} ${ssh} ${nginx}
    FAKE_NIX_PATH_INFO_FAIL=${D} tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed
      | (.exposure.entries | length) == 2 and all(.exposure.entries[]; .closure == null)
        and (.warnings | index("exposure: no closure for openssh")) != null
        and (.warnings | index("exposure: no closure for nginx")) != null
    ' $export_file
  '';

  # A deployed state exposing nothing says so.
  cve_exposure_nothing = mkCve "cve-exposure-nothing" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.exposure.entries == []' $export_file
    grep -Fxq 'exposure: nothing exposed' stdout
    absent '^exposure:$' stdout
  '';

  cve_exposure_eval_fails = mkCve "cve-exposure-eval-fails" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "openssh" "10.6p1" ssh}]'
    FAKE_NIX_EXPOSURE_FAIL=1 tabularium cve clochette >stdout
    jq -e '.predicate.states | [.deployed, .main]
      | all(.status == "scanned" and has("exposure") and .exposure == null)
    ' $export_file
    absent 'exposure:' stdout
  '';

  cve_exposure_no_main_corrections = mkCve "cve-exposure-no-main-corrections" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[${deduced "openssh" "10.6p1" ssh}]'
    FAKE_NIX_EXPOSURE_FAIL=main tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.exposure
      | .corrections == null and .entries[0].name == "openssh" and .entries[0].origin == "deduced"
    ' $export_file
    jq -e '.predicate
      | all(.states.deployed, .states.main; (.warnings | index("exposure: corrections of main unreadable")) != null)
        and .comparisons.deploy.status == "degraded"
    ' $export_file
    grep -Fxq 'tabularium: corrections of main unreadable' err
    grep -Fxq 'fake nix: exposure eval failed' err
  '';
}
