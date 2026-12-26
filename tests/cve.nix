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
  # A pinned image of the image fixtures, and one CVE grype reports in it.
  hx = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
  hy = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
  img = "example.org/web:1.0@sha256:${hx}";
  img2 = "example.org/web:2.0@sha256:${hy}";
  match = ''{"vulnerability":{"id":"CVE-2099-0001","cvss":[{"metrics":{"baseScore":9.8}}],"fix":{"state":"fixed"}},"relatedVulnerabilities":[],"artifact":{"name":"busybox","version":"1.0","type":"apk"}}'';
  scannedCve = ''{id: "CVE-2099-0001", package: "busybox", version: "1.0", type: "apk", severity: "9.8", fix: "fixed"}'';
  # A declared container: name, image, built.
  ctr = name: image: built: ''{"name":"${name}","image":"${image}","built":${built}}'';
  # A deduced entry: name, version, output.
  deduced = name: version: output: ''{"name":"${name}","package":"${name}","version":"${version}","outputs":["${output}"]}'';
  # A repository with a flake.lock on main, fixtures under $TMPDIR, then `script`.
  mkCve = name: script:
    mkTest name ''
      export FAKE_VULNX=$TMPDIR/vulnx FAKE_NIX_TOPLEVELS=$TMPDIR/top FAKE_NIX_IMPORTANT=$TMPDIR/imp
      export FAKE_NIX_EXPOSURE=$TMPDIR/exposure FAKE_NIX_CLOSURE=$TMPDIR/closure
      # Fixtures of the fake syft and grype (they run without the caller's environment).
      FAKE_SYFT=$TMPDIR/syft FAKE_GRYPE=$TMPDIR/grype
      export TABULARIUM_NOW=20261108T120000Z
      mkdir -p $FAKE_VULNX $FAKE_NIX_TOPLEVELS $FAKE_NIX_IMPORTANT $FAKE_NIX_EXPOSURE $FAKE_NIX_CLOSURE $FAKE_SYFT $FAKE_GRYPE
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
      # exposure <basename> <deduced JSON list> [corrections JSON list] [images] [containers JSON list]
      # [platform JSON]: what exposure.nix returns.
      exposure() {
        printf '{"deduced":%s,"corrections":%s,"images":%s,"containers":%s,"platform":%s}' \
          "$2" "''${3:-[]}" "''${4:-0}" "''${5:-[]}" "''${6:-\"x86_64-linux\"}" >$FAKE_NIX_EXPOSURE/$1.json
      }
      # closure <basename> <paths…>: what `nix path-info -r` prints for that path.
      closure() {
        local b=$1
        shift
        printf '%s\n' "$@" >$FAKE_NIX_CLOSURE/$b
      }
      main_at() { echo "/nix/store/$2" >$FAKE_NIX_TOPLEVELS/$1; }
      # syft_fixture <image> <component> [manifest digest]: what syft reads of that image.
      syft_fixture() {
        local key
        key=$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_')
        printf '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"%s"}},"components":[]}' "$2" >$FAKE_SYFT/$key.cdx.json
        [ -z "''${3:-}" ] || printf '{"source":{"metadata":{"manifestDigest":"%s"}}}' "$3" >$FAKE_SYFT/$key.syft.json
      }
      # grype_fixture <component> <matches JSON list>: what grype finds in that inventory.
      grype_fixture() {
        printf '{"matches":%s,"descriptor":{"db":{"status":{"built":"2099-01-01T00:00:00Z"}}}}' "$2" >$FAKE_GRYPE/$1.json
      }
      # head_of <owner> <repo> <ref or HEAD> <sha>: head of that ref on (fake) GitHub.
      head_of() {
        export FAKE_GH=$TMPDIR/gh
        mkdir -p "$FAKE_GH/repos/$1/$2/commits/$(dirname "$3")"
        printf '{"sha":"%s"}' "$4" >"$FAKE_GH/repos/$1/$2/commits/$3"
      }
      # upstream <sha>: head of nixos-unstable on (fake) GitHub.
      upstream() { head_of NixOS nixpkgs nixos-unstable "$1"; }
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
  # Root inputs of the update tests: alpha (ref stable), beta (no ref), delta (type git), echo (follows
  # nixpkgs), all locked at A; `extra` (shell) runs before the commit, then a deploy and a main after it.
  inputsLock = extra: ''
    lock_inputs alpha o alpha ${A} stable
    lock_inputs beta o beta ${A}
    lock_inputs delta o delta ${A} "" git
    lock_follows echo nixpkgs
    ${extra}
    git add flake.lock && git commit -qm inputs
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    vulnx ${U}
    echo /nix/store/${U} >$FAKE_NIX_TOPLEVELS/update
  '';
in {
  cve_update_inputs = mkCve "cve-update-inputs" ''
    ${inputsLock ""}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    upstream ${B}
    tabularium cve clochette >stdout
    grep -qx 'build alpha=github:o/alpha/${B} nixpkgs=github:NixOS/nixpkgs/${B}' <(sort -u $TMPDIR/nix-overrides.log | grep '^build')
    absent 'beta=' $TMPDIR/nix-overrides.log
    absent 'echo=' $TMPDIR/nix-overrides.log
    absent 'delta=' $TMPDIR/nix-overrides.log
    jq -e '.predicate.states.update
      | (.inputs | map([.name, .status])) == [["alpha","moved"],["beta","current"],["nixpkgs","moved"]]
        and (.inputs[0] == {name: "alpha", owner: "o", repo: "alpha", ref: "stable", from: "${A}", to: "${B}", status: "moved"})
        and .inputsSkipped == [{name: "delta", reason: "not github"}]
        and .fallback == null
        and .nixpkgs == {branch: "nixos-unstable", from: "${A}", to: "${B}"}' $export_file
    grep -qx 'update: 3 inputs, 2 moved (alpha, nixpkgs)' stdout
    grep -qx 'update: not moved: delta (not github)' stdout
    jq -e '.predicate.comparisons.update.status == "ok"' $export_file
  '';

  # nix prints its lock block on every call with an override: shown once, by the build.
  cve_update_lock_warning_once = mkCve "cve-update-lock-warning-once" ''
    ${inputsLock ""}
    head_of o alpha stable ${B}
    upstream ${B}
    tabularium cve clochette >stdout 2>stderr
    [ "$(grep -c '^warning: not writing modified lock file' stderr)" = 1 ]
    [ "$(grep -c "^• Updated input" stderr)" = 1 ]
    [ "$(grep -c "^  → " stderr)" = 1 ]
    [ "$(grep -c '^fake nix: after the lock block' stderr)" = 3 ]
  '';

  cve_update_input_unavailable = mkCve "cve-update-input-unavailable" ''
    ${inputsLock ""}
    head_of o alpha stable ${B}
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | (.inputs | map([.name, .status, .to])) == [["alpha","moved","${B}"],["beta","unavailable",null],["nixpkgs","moved","${B}"]]
        and (.warnings | index("input beta: upstream unavailable") != null)' $export_file
    jq -e '.predicate.states.main.warnings | index("input beta: upstream unavailable") == null' $export_file
    jq -e '.predicate.comparisons.update.status == "degraded"' $export_file
    grep -qx 'update: 3 inputs, 2 moved (alpha, nixpkgs)' stdout
    grep -qx 'update: not moved: beta (upstream unavailable), delta (not github)' stdout
    absent 'beta=' $TMPDIR/nix-overrides.log
  '';

  cve_update_inputs_current = mkCve "cve-update-inputs-current" ''
    ${inputsLock ""}
    head_of o alpha stable ${A}
    head_of o beta HEAD ${A}
    upstream ${A}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.toplevel == .predicate.states.main.toplevel' $export_file
    if [ -e $TMPDIR/nix-overrides.log ]; then exit 1; fi
    jq -e '.predicate.states.update.inputs | map(.status) == ["current","current","current"]' $export_file
    grep -qx 'update: 3 inputs, none moved' stdout
  '';

  cve_update_no_ref = mkCve "cve-update-no-ref" ''
    ${inputsLock ""}
    head_of o alpha stable ${A}
    head_of o beta HEAD ${B}
    upstream ${A}
    tabularium cve clochette >stdout
    grep -q 'repos/o/beta/commits/HEAD' $TMPDIR/gh.log
    jq -e '.predicate.states.update.inputs | map(select(.name == "beta")) == [{name: "beta", owner: "o", repo: "beta", ref: "", from: "${A}", to: "${B}", status: "moved"}]' $export_file
    grep -qx 'build beta=github:o/beta/${B}' <(sort -u $TMPDIR/nix-overrides.log | grep '^build')
  '';

  # A repository renamed upstream: the API answers 301 to another api.github.com path, followed once.
  cve_update_input_redirect = mkCve "cve-update-input-redirect" ''
    ${inputsLock ""}
    head_of o beta HEAD ${A}
    upstream ${A}
    mkdir -p $FAKE_GH/repositories/42/commits $FAKE_GH/repos/o/alpha/commits
    printf '{"sha":"%s"}' ${B} >$FAKE_GH/repositories/42/commits/stable
    echo https://api.github.com/repositories/42/commits/stable >$FAKE_GH/repos/o/alpha/commits/stable.redirect
    tabularium cve clochette >stdout
    grep -qx 'repositories/42/commits/stable' $TMPDIR/gh.log
    jq -e '.predicate.states.update.inputs | map(select(.name == "alpha") | [.to, .status]) == [["${B}", "moved"]]' $export_file
    grep -qx 'build alpha=github:o/alpha/${B}' <(sort -u $TMPDIR/nix-overrides.log | grep '^build')
  '';

  # A redirect that leaves api.github.com is not followed: nothing is asked of another host.
  cve_update_input_redirect_elsewhere = mkCve "cve-update-input-redirect-elsewhere" ''
    ${inputsLock ""}
    head_of o beta HEAD ${B}
    upstream ${A}
    mkdir -p $FAKE_GH/repos/o/alpha/commits
    echo https://example.org/repos/o/alpha/commits/stable >$FAKE_GH/repos/o/alpha/commits/stable.redirect
    tabularium cve clochette >stdout 2>err
    absent 'example.org' $TMPDIR/gh.log
    absent 'URL in argv' err
    jq -e '.predicate.states.update.inputs | map(select(.name == "alpha") | [.to, .status]) == [[null, "unavailable"]]' $export_file
  '';

  cve_update_no_nixpkgs = mkCve "cve-update-no-nixpkgs" ''
    ${inputsLock "jq 'del(.nodes.nixpkgs) | del(.nodes.root.inputs.nixpkgs) | del(.nodes.root.inputs.echo)' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update | .status == "scanned" and .nixpkgs == {branch: "", from: "", to: null}
      and (.inputs | map(.name)) == ["alpha","beta"]' $export_file
    grep -qx 'update: 2 inputs, 1 moved (alpha)' stdout
  '';

  cve_update_no_input = mkCve "cve-update-no-input" ''
    lock_inputs delta o delta ${A} "" git
    jq 'del(.nodes.nixpkgs) | del(.nodes.root.inputs.nixpkgs)' flake.lock >flake.lock.new && mv flake.lock.new flake.lock
    git add flake.lock && git commit -qm inputs
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | .status == "skipped" and .reason == "no root input to update" and .inputs == []
        and .inputsSkipped == [{name: "delta", reason: "not github"}] and .fallback == null' $export_file
    grep -qx 'update: not moved: delta (not github)' stdout
    absent '^update: 0 inputs' stdout
  '';

  cve_update_bad_lock_names = mkCve "cve-update-bad-lock-names" ''
    lock_inputs alpha o "a b" ${A} stable
    git add flake.lock && git commit -qm inputs
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    vulnx ${U}
    echo /nix/store/${U} >$FAKE_NIX_TOPLEVELS/update
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.inputs | map([.name, .status, .to]) == [["alpha","unavailable",null],["nixpkgs","moved","${B}"]]' $export_file
    absent 'a b' $TMPDIR/gh.log
    absent 'a%20b' $TMPDIR/gh.log
    grep -qx 'update: not moved: alpha (upstream unavailable)' stdout
  '';

  # A control character in a lock string: one input, unavailable, no request, no override.
  cve_update_lock_newline = mkCve "cve-update-lock-newline" ''
    lock_inputs alpha o alpha ${A} stable
    jq '.nodes.alpha.locked.owner = "x\nfoo" | .nodes.alpha.locked.repo = "stable" | .nodes.alpha.original.ref = "main"' flake.lock >flake.lock.new && mv flake.lock.new flake.lock
    lock_inputs beta o beta ${A}
    jq '.nodes.root.inputs["be\nta"] = "beta" | del(.nodes.root.inputs.beta)' flake.lock >flake.lock.new && mv flake.lock.new flake.lock
    git add flake.lock && git commit -qm inputs
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    vulnx ${U}
    echo /nix/store/${U} >$FAKE_NIX_TOPLEVELS/update
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.inputs | map([.name, .status, .to]) == [["alpha","unavailable",null],["be\nta","unavailable",null],["nixpkgs","moved","${B}"]]' $export_file
    absent 'repos/stable' $TMPDIR/gh.log
    absent 'foo' $TMPDIR/gh.log
    absent 'repos/o/beta' $TMPDIR/gh.log
    grep -qx 'build nixpkgs=github:NixOS/nixpkgs/${B}' <(sort -u $TMPDIR/nix-overrides.log | grep '^build')
    grep -qx 'update: not moved: alpha (upstream unavailable), be?ta (upstream unavailable)' stdout
  '';

  cve_update_slash_in_names = mkCve "cve-update-slash-in-names" ''
    lock_inputs alpha "o/x" alpha ${A} stable
    lock_inputs beta o "b/c" ${A}
    git add flake.lock && git commit -qm inputs
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    upstream ${A}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.inputs | map(select(.name != "nixpkgs") | .status) == ["unavailable","unavailable"]' $export_file
    absent 'o/x' $TMPDIR/gh.log
    absent 'b/c' $TMPDIR/gh.log
    absent 'repos/o/b' $TMPDIR/gh.log
  '';

  # An input `nix flake update` does not move (pinned by rev), one another reference follows (indirect), one of
  # another host: skipped with a reason, no request, no override; the others still move.
  cve_update_input_pinned = mkCve "cve-update-input-pinned" ''
    ${inputsLock "jq '.nodes.alpha.original.rev = \"${B}\"' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${B}
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | (.inputs | map(.name)) == ["beta","nixpkgs"]
        and .inputsSkipped == [{name: "alpha", reason: "pinned"}, {name: "delta", reason: "not github"}]' $export_file
    absent 'repos/o/alpha' $TMPDIR/gh.log
    absent 'alpha=' $TMPDIR/nix-overrides.log
    grep -qx 'update: not moved: alpha (pinned), delta (not github)' stdout
  '';

  cve_update_input_indirect = mkCve "cve-update-input-indirect" ''
    ${inputsLock "jq '.nodes.alpha.original = {type: \"indirect\", id: \"alpha\", ref: \"stable\"}' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o alpha stable ${B}
    head_of o alpha HEAD ${B}
    head_of o beta HEAD ${B}
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | (.inputs | map(.name)) == ["beta","nixpkgs"]
        and .inputsSkipped == [{name: "alpha", reason: "not github"}, {name: "delta", reason: "not github"}]' $export_file
    absent 'repos/o/alpha' $TMPDIR/gh.log
    absent 'alpha=' $TMPDIR/nix-overrides.log
    grep -qx 'update: not moved: alpha (not github), delta (not github)' stdout
  '';

  # nixpkgs itself follows the registry: skipped, the state is still computed from the other input.
  cve_update_input_indirect_nixpkgs = mkCve "cve-update-input-indirect-nixpkgs" ''
    ${inputsLock "jq '.nodes.nixpkgs.original = {type: \"indirect\", id: \"nixpkgs\"}' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    head_of NixOS nixpkgs HEAD ${B}
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | .status == "scanned" and .nixpkgs == {branch: "", from: "", to: null}
        and (.inputs | map([.name, .status])) == [["alpha","moved"],["beta","current"]]
        and (.inputsSkipped | map(.name)) == ["delta","nixpkgs"]' $export_file
    absent 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log
    absent 'nixpkgs=' $TMPDIR/nix-overrides.log
    grep -qx 'update: not moved: delta (not github), nixpkgs (not github)' stdout
  '';

  cve_update_input_other_host = mkCve "cve-update-input-other-host" ''
    ${inputsLock "jq '.nodes.alpha.original.host = \"ghe.corp\" | .nodes.beta.locked.host = \"ghe.corp\"' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${B}
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | (.inputs | map(.name)) == ["nixpkgs"]
        and .inputsSkipped == [{name: "alpha", reason: "other host"}, {name: "beta", reason: "other host"}, {name: "delta", reason: "not github"}]' $export_file
    absent 'repos/o/' $TMPDIR/gh.log
    absent 'alpha=' $TMPDIR/nix-overrides.log
    absent 'beta=' $TMPDIR/nix-overrides.log
    grep -qx 'update: not moved: alpha (other host), beta (other host), delta (not github)' stdout
  '';

  # A host written github.com is the default host: the input is taken.
  cve_update_input_host_github = mkCve "cve-update-input-host-github" ''
    ${inputsLock "jq '.nodes.alpha.original.host = \"github.com\"' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    upstream ${A}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.inputs | map([.name, .status]) == [["alpha","moved"],["beta","current"],["nixpkgs","current"]]' $export_file
  '';

  # A number where the lock has a string: an input of its own, never an abort of cve.
  cve_update_lock_non_string = mkCve "cve-update-lock-non-string" ''
    ${inputsLock "jq '.nodes.alpha.locked.owner = 5 | .nodes.beta.original.ref = 7' flake.lock >flake.lock.new && mv flake.lock.new flake.lock"}
    head_of o beta HEAD ${B}
    upstream ${B}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update
      | .status == "scanned" and (.inputs | map(.name)) == ["nixpkgs"]
        and .inputsSkipped == [{name: "alpha", reason: "not github"}, {name: "beta", reason: "not github"}, {name: "delta", reason: "not github"}]' $export_file
    absent 'repos/5' $TMPDIR/gh.log
  '';

  # A flake.lock on main that is not JSON, or has no root: no input to update, never an abort.
  cve_update_lock_unreadable = mkCve "cve-update-lock-unreadable" ''
    echo 'not json' >flake.lock
    git add flake.lock && git commit -qm inputs
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update | .status == "skipped" and .reason == "no root input to update" and .inputs == [] and .inputsSkipped == []' $export_file
    echo '{"nodes":{}}' >flake.lock
    git add flake.lock && git commit -qm noroot
    main_at "$(git rev-parse main)" ${M}
    TABULARIUM_NOW=20261108T130000Z tabularium cve clochette >stdout
    jq -e '.predicate.states.update | .status == "skipped" and .reason == "no root input to update"' $TABULARIUM_STORE/nixos/cve/clochette/20261108T130000Z.json
  '';

  # alpha and nixpkgs moved, a build overriding alpha fails: nixpkgs alone is built, alpha is kept.
  cve_update_fallback = mkCve "cve-update-fallback" ''
    ${inputsLock ""}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    upstream ${B}
    FAKE_NIX_FAIL_INPUT=alpha tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.update
      | .status == "scanned" and .fallback == "nixpkgs"
        and (.inputs | map([.name, .status, .to])) == [["alpha","kept","${B}"],["beta","current","${A}"],["nixpkgs","moved","${B}"]]
        and (.warnings | index("every input: build failed, nixpkgs only") != null)' $export_file
    jq -e '.predicate.comparisons.update.status == "degraded"' $export_file
    sort -u $TMPDIR/nix-overrides.log | grep '^build' >builds
    grep -qx 'build alpha=github:o/alpha/${B} nixpkgs=github:NixOS/nixpkgs/${B}' builds
    grep -qx 'build nixpkgs=github:NixOS/nixpkgs/${B}' builds
    grep -qx 'update: 3 inputs, 1 moved (nixpkgs)' stdout
    grep -qx 'update: not moved: alpha (kept), delta (not github)' stdout
    grep -qx 'update: all inputs failed (build), nixpkgs only' stdout
  '';

  # The fallback fails too: the failed state of that run is kept.
  cve_update_fallback_none = mkCve "cve-update-fallback-none" ''
    ${inputsLock ""}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    upstream ${B}
    FAKE_NIX_FAIL_INPUT=nixpkgs tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.update
      | .status == "failed" and .reason == "build failed" and .fallback == "nixpkgs"
        and (.inputs | map([.name, .status])) == [["alpha","kept"],["beta","current"],["nixpkgs","moved"]]
        and (.warnings | index("every input: build failed, nixpkgs only") != null)' $export_file
    jq -e '.predicate.comparisons.update == {status: "unavailable"}' $export_file
    grep -qx 'update: all inputs failed (build), nixpkgs only' stdout
  '';

  # nixpkgs is the only input moved and its build fails: one attempt, no fallback.
  cve_update_fail_nixpkgs_only = mkCve "cve-update-fail-nixpkgs-only" ''
    ${inputsLock ""}
    head_of o alpha stable ${A}
    head_of o beta HEAD ${A}
    upstream ${B}
    FAKE_NIX_FAIL_INPUT=nixpkgs tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.update
      | .status == "failed" and .fallback == null and (.inputs | map(.status)) == ["current","current","moved"]' $export_file
    [ "$(grep -c '^build' $TMPDIR/nix-overrides.log)" -eq 2 ]
    absent 'all inputs failed' stdout
  '';

  # A vulnxscan failure is not a build failure: no second run.
  cve_update_fail_scan_no_fallback = mkCve "cve-update-fail-scan-no-fallback" ''
    ${inputsLock ""}
    rm $FAKE_VULNX/${U}.csv
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    upstream ${B}
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.update
      | .status == "failed" and .fallback == null and (.inputs | map(.status)) == ["moved","current","moved"]' $export_file
    [ "$(grep -c '^build' $TMPDIR/nix-overrides.log)" -eq 2 ]
    absent 'all inputs failed' stdout
  '';

  cve_update_no_build = mkCve "cve-update-no-build" ''
    ${inputsLock ""}
    head_of o alpha stable ${B}
    head_of o beta HEAD ${A}
    upstream ${A}
    FAKE_NIX_TO_BUILD=3 tabularium cve clochette --no-build >stdout 2>/dev/null
    jq -e '.predicate.states.update
      | .status == "skipped" and (.inputs | map(.status)) == ["moved","current","current"] and .fallback == null
        and .inputsSkipped == [{name: "delta", reason: "not github"}]' $export_file
    grep -qx 'update: 3 inputs, 1 moved (alpha)' stdout
  '';

  cve_heads_cache = mkCve "cve-heads-cache" ''
    ${deployedThenMain}
    upstream ${A}
    vulnx ${D}
    vulnx ${M}
    TABULARIUM_NOW=20270101T000000Z tabularium cve clochette >stdout
    test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 1
    TABULARIUM_NOW=20270101T003000Z tabularium cve clochette >stdout
    test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 1
    TABULARIUM_NOW=20270101T013001Z tabularium cve clochette >stdout
    test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 2
  '';

  cve_heads_cache_broken = mkCve "cve-heads-cache-broken" ''
    ${deployedThenMain}
    upstream ${A}
    vulnx ${D}
    vulnx ${M}
    mkdir -p $TABULARIUM_STORE && echo 'not json' >$TABULARIUM_STORE/.heads.json
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.status == "scanned"' $export_file
    jq -e 'type == "object"' $TABULARIUM_STORE/.heads.json
  '';

  # A cache holding an object then garbage is rewritten whole, then served.
  cve_heads_cache_trailing_garbage = mkCve "cve-heads-cache-trailing-garbage" ''
    ${deployedThenMain}
    upstream ${A}
    vulnx ${D}
    vulnx ${M}
    mkdir -p $TABULARIUM_STORE
    printf '{"x":1}\ngarbage\n' >$TABULARIUM_STORE/.heads.json
    tabularium cve clochette >stdout
    jq -se 'length == 1 and (.[0] | type) == "object"' $TABULARIUM_STORE/.heads.json
    test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 1
    TABULARIUM_NOW=20261108T123000Z tabularium cve clochette >stdout
    test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 1
  '';

  cve_head_not_a_sha = mkCve "cve-head-not-a-sha" ''
    ${deployedThenMain}
    upstream 'not a sha'
    vulnx ${D}
    vulnx ${M}
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update | .status == "skipped" and .reason == "upstream unavailable"' $export_file
    if [ -e $TABULARIUM_STORE/.heads.json ] && jq -e 'length > 0' $TABULARIUM_STORE/.heads.json; then exit 1; fi
  '';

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
    exposure ${M} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.update.toplevel == .predicate.states.main.toplevel' $export_file
    test "$(wc -l <$TMPDIR/vulnxscan.log)" -eq 2
    # The update state has no images, whether it is a copy of main or a scan of its own.
    jq -e '.predicate.states | (.main.images | length) == 1
      and .update.images == null and .update.imagesDb == null' $export_file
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

  cve_images_scanned = mkCve "cve-images-scanned" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed
      | .images == [{name: "web", image: "${img}", digest: "sha256:${hx}", pinned: true,
                     status: "scanned", cves: [${scannedCve}]}]
        and .imagesDb == "2099-01-01T00:00:00Z"
        and .warnings == []
    ' $export_file
    jq -e '.predicate.states.main | .images == [] and .imagesDb == null' $export_file
    # Keyed by digest and platform: a digest may be a multi-arch index.
    test -f $TABULARIUM_STORE/.images/${hx}.linux_amd64.cdx.json
  '';

  # The inventory of a pinned image is read once, then cached by digest.
  cve_images_cached = mkCve "cve-images-cached" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    tabularium cve clochette >stdout
    TABULARIUM_NOW=20261108T130000Z tabularium cve clochette >stdout
    test "$(wc -l <$TMPDIR/syft.log)" -eq 1
    test "$(grep -c 'sbom:' $TMPDIR/grype.log)" -eq 2
    jq -e '.predicate.states.deployed.images[0].cves == [${scannedCve}]' \
      $TABULARIUM_STORE/nixos/cve/clochette/20261108T130000Z.json
  '';

  # One digest, two containers of deployed and one of main: one grype run.
  cve_images_shared_digest = mkCve "cve-images-shared-digest" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 2 '[${ctr "web" img "false"},${ctr "web2" img "false"}]'
    exposure ${M} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    tabularium cve clochette >stdout
    test "$(grep -c 'sbom:' $TMPDIR/grype.log)" -eq 1
    test "$(wc -l <$TMPDIR/syft.log)" -eq 1
    # main finds every result in the run: no second database update.
    test "$(grep -cx 'db update' $TMPDIR/grype.log)" -eq 1
    jq -e '[.predicate.states.deployed.images[], .predicate.states.main.images[]]
      | length == 3 and all(.status == "scanned" and .cves == [${scannedCve}])
    ' $export_file
    jq -e '.predicate.states.main.imagesDb == "2099-01-01T00:00:00Z"' $export_file
  '';

  cve_images_built = mkCve "cve-images-built" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" "local/web" "true"}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.images == [{name: "web", image: "local/web", digest: null, pinned: false,
             status: "not scanned", reason: "built by Nix", cves: null}]' $export_file
    test ! -e $TMPDIR/syft.log
  '';

  cve_images_registry_unreadable = mkCve "cve-images-registry-unreadable" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0]
      | .status == "not scanned" and .reason == "registry unreadable" and .cves == null
        and .digest == "sha256:${hx}"' $export_file
    grep -q '^deployed: web: fake syft: no fixture' err
    absent 'fake syft' $export_file
    test ! -e $TMPDIR/grype.log
  '';

  cve_images_scan_failed = mkCve "cve-images-scan-failed" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0]
      | .status == "not scanned" and .reason == "scan failed" and .cves == null' $export_file
    grep -q '^deployed: web: fake grype: no fixture' err
    absent 'fake grype' $export_file
  '';

  # A tag only: scanned at the digest the registry gives today, never cached; the deploy comparison
  # is degraded. The update state scans no image: main → update is not degraded by it.
  cve_images_unpinned = mkCve "cve-images-unpinned" ''
    ${deployedThenMain}
    upstream ${B}
    echo /nix/store/${U} >$FAKE_NIX_TOPLEVELS/update
    vulnx ${D}
    vulnx ${M}
    vulnx ${U}
    for t in ${D} ${M} ${U}; do
      exposure $t '[]' '[]' 1 '[${ctr "web" "example.org/web:1.0" "false"}]'
    done
    syft_fixture example.org/web:1.0 webimg sha256:${hx}
    grype_fixture webimg '[${match}]'
    tabularium cve clochette >stdout
    jq -e '.predicate
      | .states.deployed.images == [{name: "web", image: "example.org/web:1.0", digest: "sha256:${hx}",
                                     pinned: false, status: "scanned", cves: [${scannedCve}]}]
        and ([.states[].warnings // [] | .[] | select(test("pinned"))] == [])
        and .comparisons.deploy.status == "degraded"
        and .comparisons.update.status == "ok"
        and .states.update.status == "scanned"
        and .states.update.images == null and .states.update.imagesDb == null
    ' $export_file
    grep -q '^deployed → main: .* \[degraded: image web not pinned\]$' stdout
    absent 'main → update: .*degraded' stdout
    test -z "$(ls -A $TABULARIUM_STORE/.images 2>/dev/null)"
    # deployed and main only: the update state calls neither syft nor grype.
    test "$(wc -l <$TMPDIR/syft.log)" -eq 2
    test "$(grep -c 'sbom:' $TMPDIR/grype.log)" -eq 1
  '';

  # A grype report without a list of matches says nothing: not 0 CVEs.
  cve_images_grype_no_matches = mkCve "cve-images-grype-no-matches" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    echo '{}' >$FAKE_GRYPE/webimg.json
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0]
      | .status == "not scanned" and .reason == "scan failed" and .cves == null' $export_file
  '';

  cve_no_images = mkCve "cve-no-images" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    tabularium cve clochette --no-images >stdout
    jq -e '.predicate.states.deployed.images == [{name: "web", image: "${img}", digest: "sha256:${hx}", pinned: true,
             status: "not scanned", reason: "skipped", cves: null}]
      and .predicate.states.deployed.imagesDb == null' $export_file
    test ! -e $TMPDIR/syft.log
    test ! -e $TMPDIR/grype.log
  '';

  # The registry is asked for the host's platform.
  cve_images_platform = mkCve "cve-images-platform" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[]'
    tabularium cve clochette >stdout
    grep -q -- '--platform linux/amd64' $TMPDIR/syft.log
    jq -e '.predicate.states.deployed.images[0] | .status == "scanned" and .cves == []' $export_file
  '';

  # Deployed and main declare different digests; main's image no longer has the CVE.
  cve_image_fixed_by_deploy = mkCve "cve-image-fixed-by-deploy" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    exposure ${M} '[]' '[]' 1 '[${ctr "web" img2 "false"}]'
    syft_fixture ${img} webimg
    syft_fixture ${img2} webimg2
    grype_fixture webimg '[${match}]'
    grype_fixture webimg2 '[]'
    tabularium cve clochette >stdout
    jq -e '.predicate.comparisons.deploy.images.web
      | .status == "changed" and (.fixed | length) == 1 and .fixed[0].id == "CVE-2099-0001"
        and .new == [] and .remaining == []' $export_file
    jq -e '.predicate.comparisons.update | has("images") | not' $export_file
    grep -Fxq '  images: fixed 1, new 0, remaining 0' stdout
  '';

  # From the scan to the verdict: an image CVE of severity 9.8 that the deploy fixes is urgent.
  cve_image_then_urgent = mkCve "cve-image-then-urgent" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    exposure ${M} '[]' '[]' 1 '[${ctr "web" img2 "false"}]'
    syft_fixture ${img} webimg
    syft_fixture ${img2} webimg2
    grype_fixture webimg '[${match}]'
    grype_fixture webimg2 '[]'
    jq -n '{catalogVersion: "2099.01.01", vulnerabilities: [{cveID: "CVE-2099-9999"}]}' >$TMPDIR/kev.json
    export FAKE_KEV=$TMPDIR/kev.json
    tabularium cve clochette >stdout
    rc=0
    tabularium urgent clochette >urgent 2>&1 || rc=$?
    cat urgent
    [ $rc = 10 ]
    grep -Fq 'CVE-2099-0001  web: busybox 1.0  deploy  severity' urgent
  '';

  cve_image_not_scanned_line = mkCve "cve-image-not-scanned-line" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    tabularium cve clochette >stdout 2>err
    grep -Fxq 'deployed: image web not scanned (registry unreadable)' stdout
    absent 'main: image' stdout
  '';

  cve_image_not_scanned_both_states = mkCve "cve-image-not-scanned-both-states" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    exposure ${M} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    tabularium cve clochette >stdout 2>err
    grep -Fxq 'deployed: image web not scanned (registry unreadable)' stdout
    grep -Fxq 'main: image web not scanned (registry unreadable)' stdout
    test "$(grep -n 'image web not scanned' stdout | cut -d: -f1 | head -1)" -lt "$(grep -n '^main: image' stdout | cut -d: -f1)"
    grep -Fxq '  images: fixed 0, new 0, remaining 0, not compared: web' stdout
  '';

  cve_images_null_when_eval_fails = mkCve "cve-images-null-when-eval-fails" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    FAKE_NIX_EXPOSURE_FAIL=1 tabularium cve clochette >stdout
    jq -e '.predicate.states | [.deployed, .main] | all(has("images") and .images == null)' $export_file
    test ! -e $TMPDIR/syft.log
  '';

  # A container name never names a file.
  cve_images_odd_name = mkCve "cve-images-odd-name" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "a/b c" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.images[0] | .name == "a/b c" and .status == "scanned"' $export_file
    if find $TMPDIR -name '*b c*' | grep -q .; then exit 1; fi
    test ! -e $TMPDIR/a
    test ! -e $TABULARIUM_STORE/.images/a
  '';

  # One database update per run: both sides of a comparison are matched against the same database.
  cve_images_db_update_once = mkCve "cve-images-db-update-once" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    # Six distinct images in deployed: more than the four grype jobs at a time.
    exposure ${D} '[]' '[]' 6 '[${ctr "a" "example.org/a:1" "false"},${ctr "b" "example.org/b:1" "false"},${ctr "c" "example.org/c:1" "false"},${ctr "f" "example.org/f:1" "false"},${ctr "g" "example.org/g:1" "false"},${ctr "h" "example.org/h:1" "false"}]'
    exposure ${M} '[]' '[]' 2 '[${ctr "d" "example.org/d:1" "false"},${ctr "e" "example.org/e:1" "false"}]'
    for x in a b c d e f g h; do
      syft_fixture example.org/$x:1 img$x
      grype_fixture img$x '[${match}]'
    done
    tabularium cve clochette >stdout
    test "$(grep -c 'sbom:' $TMPDIR/grype.log)" -eq 8
    test "$(grep -cx 'db update' $TMPDIR/grype.log)" -eq 1
    jq -e '[.predicate.states.deployed.images[], .predicate.states.main.images[]]
      | length == 8 and all(.status == "scanned" and .cves == [${scannedCve}])' $export_file
    rm $TMPDIR/grype.log
    TABULARIUM_NOW=20261108T130000Z tabularium cve clochette --no-images >stdout
    test ! -e $TMPDIR/grype.log
  '';

  # A failed database update is not fatal: grype scans with the database it has.
  cve_images_db_update_fails = mkCve "cve-images-db-update-fails" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    touch $TMPDIR/grype-db-fail
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0] | .status == "scanned" and .cves == [${scannedCve}]' $export_file
    grep -q '^deployed: grype db update: fake grype: database download failed' err
  '';

  # The caller's registry credentials never reach syft nor grype.
  cve_images_no_caller_credentials = mkCve "cve-images-no-caller-credentials" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    export SYFT_REGISTRY_AUTH_TOKEN=x GRYPE_REGISTRY_AUTH_TOKEN=x
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.images[0].status == "scanned"' $export_file
  '';

  # A host whose platform does not evaluate: scanned without --platform, cached as "any".
  cve_images_platform_null = mkCve "cve-images-platform-null" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]' null
    exposure ${M} '[]' '[]' 0 '[]' null
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    tabularium cve clochette >stdout
    jq -e '.predicate.states.deployed.images[0].status == "scanned"' $export_file
    absent '--platform' $TMPDIR/syft.log
    test -f $TABULARIUM_STORE/.images/${hx}.any.cdx.json
  '';

  # What syft wrote is not an inventory: not scanned, nothing cached.
  cve_images_not_cyclonedx = mkCve "cve-images-not-cyclonedx" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    echo '{}' >$FAKE_SYFT/$(printf '%s' '${img}' | tr -c 'A-Za-z0-9._-' '_').cdx.json
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0] | .status == "not scanned" and .reason == "registry unreadable"' $export_file
    grep -q '^deployed: web: syft: not a CycloneDX inventory' err
    test -z "$(ls -A $TABULARIUM_STORE/.images)"
  '';

  # The cache cannot be written (here a directory holds its name): scanned all the same, and said.
  cve_images_cache_unwritable = mkCve "cve-images-cache-unwritable" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr "web" img "false"}]'
    syft_fixture ${img} webimg
    grype_fixture webimg '[${match}]'
    mkdir -p $TABULARIUM_STORE/.images/${hx}.linux_amd64.cdx.json
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0] | .status == "scanned" and .cves == [${scannedCve}]' $export_file
    grep -q '^tabularium: inventory not cached: ' err
    test -z "$(find $TABULARIUM_STORE/.images -name '.new.*')"
  '';

  # Container names and tool output are printed without their control characters.
  cve_images_control_characters = mkCve "cve-images-control-characters" ''
    ${deployedThenMain}
    vulnx ${D}
    vulnx ${M}
    exposure ${D} '[]' '[]' 1 '[${ctr ''w\u001beb'' ''example.org/w\u001b:1'' "false"}]'
    tabularium cve clochette >stdout 2>err
    jq -e '.predicate.states.deployed.images[0].reason == "registry unreadable"' $export_file
    grep -qF 'deployed: w?eb: fake syft: no fixture for example.org/w?:1' err
    if grep -q $'\x1b' err; then exit 1; fi
  '';
}
