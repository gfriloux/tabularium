# Shell helpers of the urgent and except tests: the store of store-helpers.nix plus scans, KEV and OpenVEX fixtures.
{pkgs}: let
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C shell fixed;
in ''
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
''
