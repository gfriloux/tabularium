# Fixtures shared by the status and web tests: a store written by hand.
{pkgs}: let
  S = "/nix/store/ddb38n9z26qmkh78my9sacgnaxd7cwi8-nixos-system-skitarii-26.11.20261020.02c087f";
  C = "653ca74b06a375f755a4dfb5a57822bcac494941";
  # A fixed CVE entry as cve.jq writes it.
  fixed = id: pkg: sev: ''{"id":"${id}","package":"${pkg}","version":"1.0","severity":"${sev}"}'';
  triage5 = builtins.concatStringsSep "," [
    (fixed "CVE-2026-94300" "bind" "8.1")
    (fixed "CVE-2026-19630" "bind" "7.5")
    (fixed "CVE-2026-96888" "bind" "7.5")
    (fixed "CVE-2026-97313" "bind" "7.5")
    (fixed "CVE-2026-111272" "libraw" "6.8")
  ];
  deploy6 = ''{"status":"ok","missingSources":[],"fixed":{"solid":[],"triage":[${triage5}],"patch":[${fixed "CVE-2025-46394" "busybox" "3.2"}]},"new":{"solid":[],"triage":[]},"remaining":{"solid":[],"triage":[]},"uncertain":[],"kernel":{"from":193,"to":193},"bumps":[{"name":"linux","from":"6.18.57","to":"6.18.60"}]}'';
  update0 = ''{"status":"ok","missingSources":[],"fixed":{"solid":[],"triage":[],"patch":[]},"new":{"solid":[],"triage":[]},"remaining":{"solid":[],"triage":[]},"uncertain":[],"kernel":{"from":193,"to":193},"bumps":[]}'';
in {
  inherit S C deploy6 update0 fixed;
  # Shell functions and variables, to put at the head of a test script.
  shell = ''
    st=$TABULARIUM_STORE/nixos
    iso() { local t=$1; echo "''${t:0:4}-''${t:4:2}-''${t:6:2}T''${t:9:2}:''${t:11:2}:''${t:13:2}Z"; }
    # rec <host> <ts> <commit> <subject>: a deployment record.
    rec() {
      mkdir -p $st/deployments/$1
      jq -n --arg h "$1" --arg at "$(iso $2)" --arg c "$3" --arg s "$4" '{
        "_type": "https://in-toto.io/Statement/v1", subject: [{name: $s, digest: {}}],
        predicateType: "https://github.com/gfriloux/tabularium/predicates/deployment/v0.1",
        predicate: {host: $h, repository: "nixos", gitCommit: $c, dirty: false, deployedAt: $at, command: ["true"]}}' \
        >$st/deployments/$1/$2.json
    }
    # fresh <ts> <main> <hosts json> [<inputs json>]: a freshness export.
    fresh() {
      mkdir -p $st/freshness
      jq -n --arg at "$(iso $1)" --arg m "$2" --argjson h "$3" --argjson i "''${4:-$inputs0}" \
        '{predicate: {repository: "nixos", generatedAt: $at, mainCommit: $m, inputs: $i, hosts: $h}}' >$st/freshness/$1.json
    }
    # cvex <host> <ts> <main> <deployed toplevel> <deploy comparison> [<update comparison>]: a cve export;
    # $states_extra is merged into its states.
    cvex() {
      mkdir -p $st/cve/$1
      jq -n --arg h "$1" --arg at "$(iso $2)" --arg m "$3" --arg t "$4" --argjson d "$5" --argjson u "''${6:-$update0}" '{
        predicateType: "https://github.com/gfriloux/tabularium/predicates/cve/v0.1",
        predicate: {host: $h, generatedAt: $at, mainCommit: $m,
          states: ({deployed: {status: "scanned", toplevel: $t}, main: {status: "scanned"}, update: {status: "scanned"}}
            + ($ENV.states_extra // "{}" | fromjson)),
          comparisons: {deploy: $d, update: $u}}}' >$st/cve/$1/$2.json
    }
    inputs0='{"nixpkgs":{"branch":"nixos-unstable","upstream":{"status":"up-to-date","days":0,"commits":0}}}'
    update0=${pkgs.lib.escapeShellArg update0}
    behind='{"skitarii":{"status":"recorded","inputs":{"nixpkgs":{"status":"behind","days":15,"commits":11301}}}}'
    main=$(git rev-parse main)
  '';
}
