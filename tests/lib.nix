# Test harness: the real script, built against a fake `nix` so that no test
# evaluates or builds a NixOS system.
{pkgs}: let
  # What exposure.nix returns for a configuration that exposes nothing.
  noExposure = pkgs.writeText "exposure.json" (builtins.toJSON {
    deduced = [];
    corrections = [];
    images = 0;
    containers = [];
    platform = "x86_64-linux";
  });
  fakeNix = pkgs.writeShellScriptBin "nix" ''
    # The flake reference (first argument with a '#') and whether an input is overridden.
    ref="" override=false
    # One line per call that overrides inputs: the subcommand, then each name=ref pair.
    ovr="" prev="" prevprev=""
    for a in "$@"; do
      [ "$prevprev" != --override-input ] || ovr="$ovr $prev=$a"
      prevprev=$prev prev=$a
    done
    [ -z "$ovr" ] || echo "$1$ovr" >>"$TMPDIR/nix-overrides.log"
    # As nix does on every call that overrides an input of a locked flake.
    if [ -n "$ovr" ]; then
      {
        echo "warning: not writing modified lock file of flake 'git+file:///fake?rev=0':"
        echo "• Updated input 'nixpkgs':"
        echo "    'github:o/r/old' (2026-01-01)"
        echo "  → 'github:o/r/new' (2026-01-02)"
        echo "fake nix: after the lock block"
      } >&2
    fi
    for a in "$@"; do
      case "$a" in
        --override-input) override=true ;;
        *'#'*) [ -n "$ref" ] || ref=$a ;;
      esac
    done
    host=''${ref#*#nixosConfigurations.}
    host=''${host%%.*}
    # Toplevel the reference evaluates to: $FAKE_NIX_TOPLEVELS/update when nixpkgs is
    # overridden, $FAKE_NIX_TOPLEVELS/<rev> when it exists, else a fixed path per host.
    toplevel() {
      local rev=""
      case "$ref" in *'?rev='*) rev=''${ref#*\?rev=}; rev=''${rev%%#*} ;; esac
      if [ -n "''${FAKE_NIX_TOPLEVEL:-}" ]; then
        printf '%s' "$FAKE_NIX_TOPLEVEL"
      elif [ "$override" = true ]; then
        printf '%s' "$(cat "$FAKE_NIX_TOPLEVELS/update")"
      elif [ -n "$rev" ] && [ -f "''${FAKE_NIX_TOPLEVELS:-/nonexistent}/$rev" ]; then
        printf '%s' "$(cat "$FAKE_NIX_TOPLEVELS/$rev")"
      else
        printf '/nix/store/00000000000000000000000000000000-nixos-system-%s' "$host"
      fi
    }
    known_host() {
      case "$host" in
        clochette | RogueLeader | skitarii | exampleHost) ;;
        *) echo "fake nix: attribute '$host' missing" >&2; exit 1 ;;
      esac
    }
    case "$1" in
      eval)
        case "$ref" in
          *'#nixosConfigurations')
            [ -z "''${FAKE_NIX_EVAL_FAIL:-}" ] || { echo "fake nix: eval failed" >&2; exit 1; }
            # nix eval --json <ref>#nixosConfigurations --apply builtins.attrNames
            echo '["RogueLeader","clochette","exampleHost","skitarii"]'
            ;;
          *.outPath)
            # nix eval --raw <ref>#nixosConfigurations.<host>.config.system.build.toplevel.outPath
            known_host
            toplevel
            ;;
          *)
            known_host
            case "$*" in
              *exposure.nix*)
                # nix eval --json <ref> --apply <exposure.nix>: $FAKE_NIX_EXPOSURE/<toplevel>.json;
                # the corrections call (main) takes its .corrections.
                corrections=false
                case "$*" in *.corrections*) corrections=true ;; esac
                fail=''${FAKE_NIX_EXPOSURE_FAIL:-}
                if [ "$fail" = 1 ] || { [ "$fail" = main ] && [ "$corrections" = true ]; }; then
                  echo "fake nix: exposure eval failed" >&2
                  exit 1
                fi
                f=''${FAKE_NIX_EXPOSURE:-/nonexistent}/$(basename "$(toplevel)").json
                [ -f "$f" ] || f=${noExposure}
                if [ "$corrections" = true ]; then ${pkgs.jq}/bin/jq .corrections "$f"; else cat "$f"; fi
                exit
                ;;
            esac
            # nix eval --json <ref>#nixosConfigurations.<host> --apply <important.nix>
            f=''${FAKE_NIX_IMPORTANT:-/nonexistent}/$(basename "$(toplevel)").json
            if [ -f "$f" ]; then cat "$f"; else echo '[]'; fi
            ;;
        esac
        ;;
      path-info)
        if [ "$2" = -r ]; then
          # nix path-info -r <paths…>: $FAKE_NIX_CLOSURE/<basename> when it exists, else the path;
          # fails when one path has the basename $FAKE_NIX_PATH_INFO_FAIL.
          shift 2
          for p in "$@"; do
            if [ "$(basename "$p")" = "''${FAKE_NIX_PATH_INFO_FAIL:-}" ]; then
              echo "fake nix: path-info failed on $p" >&2
              exit 1
            fi
          done
          for p in "$@"; do
            f=''${FAKE_NIX_CLOSURE:-/nonexistent}/$(basename "$p")
            if [ -f "$f" ]; then cat "$f"; else echo "$p"; fi
          done
          exit
        fi
        # Mimics nix 2.34: plain --json is deprecated, format 2 keys by base name under .info.
        [ "$2 $3 $4" = "--json --json-format 2" ] || { echo "fake nix: expected --json --json-format 2" >&2; exit 98; }
        # A path missing from the store is not an error: exit 0 and a null entry.
        [ -z "''${FAKE_NIX_MISSING:-}" ] || { printf '{"info":{"%s":null}}' "''${5#/nix/store/}"; exit 0; }
        printf '{"info":{"%s":{"narHash":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}}}' "''${5#/nix/store/}"
        ;;
      build)
        case " $* " in
          *' --file '*)
            # nix build --file sbom.nix --argstr …: logs its arguments, serves a 3-component BOM.
            echo "$*" >>"$TMPDIR/nix-build.log"
            cat >"$TMPDIR/bom.cdx.json" <<'BOM'
    {"bomFormat":"CycloneDX","specVersion":"1.7","components":[
     {"name":"libidn2","version":"2.3.8","purl":"pkg:nix/libidn2@2.3.8","cpe":"cpe:2.3:a:gnu:libidn2:2.3.8:*:*:*:*:*:*:*","licenses":[{"license":{"id":"LGPL-3.0-or-later"}}]},
     {"name":"openssl","version":"3.5.9","purl":"pkg:nix/openssl@3.5.9"},
     {"name":"blob","version":""}]}
    BOM
            echo "$TMPDIR/bom.cdx.json"
            ;;
          *' --dry-run '*)
            # nix build --dry-run <installable>: $FAKE_NIX_TO_BUILD derivations to build.
            known_host
            n=''${FAKE_NIX_TO_BUILD:-0}
            [ "$n" -eq 0 ] || echo "these $n derivations will be built:" >&2
            ;;
          *)
            # nix build --no-link --print-out-paths <installable>: realises the toplevel.
            known_host
            # FAKE_NIX_FAIL_INPUT=<name>: the build fails when that input is overridden.
            case "$ovr " in *" ''${FAKE_NIX_FAIL_INPUT:-@}="*) echo "fake nix: build failed" >&2; exit 1 ;; esac
            echo "$(toplevel)" | tee -a "$TMPDIR/nix-realise.log"
            ;;
        esac
        ;;
      *) echo "fake nix: unexpected $*" >&2; exit 99 ;;
    esac
  '';
  # vulnxscan <path> --out <csv>: serves $FAKE_VULNX/<basename>.csv and its .log, logs the call.
  fakeVulnxscan = pkgs.writeShellScriptBin "vulnxscan" ''
    echo "$*" >>"$TMPDIR/vulnxscan.log"
    b=''${FAKE_VULNX:-/nonexistent}/$(basename "$1")
    [ -f "$b.csv" ] || { echo "fake vulnxscan: no fixture for $1" >&2; exit 1; }
    cp "$b.csv" "$3"
    [ ! -f "$b.log" ] || cat "$b.log" >&2
  '';
  # syft and grype run under `env -i` (TMPDIR kept, FAKE_* not): fixtures are in fixed places.
  # Both exit 97 on what tabularium must never pass: an update check, a caller's credential.
  fakeImageEnv = ''
    if env | grep -qE '^(SYFT|GRYPE)_REGISTRY_'; then echo "fake $0: caller credential" >&2; exit 97; fi
  '';
  # syft registry:<image> -o cyclonedx-json=<f> [-o syft-json=<g>]: serves $TMPDIR/syft/<key>.cdx.json
  # (and <key>.syft.json, else {}), <key> being the image with [^A-Za-z0-9._-] as _; logs the call.
  fakeSyft = pkgs.writeShellScriptBin "syft" ''
    ${fakeImageEnv}
    [ "''${SYFT_CHECK_FOR_APP_UPDATE:-}" = false ] || { echo "fake syft: update check on" >&2; exit 97; }
    echo "$*" >>"$TMPDIR/syft.log"
    image="" cdx="" sj=""
    for a in "$@"; do
      case "$a" in
        registry:*) image=''${a#registry:} ;;
        cyclonedx-json=*) cdx=''${a#cyclonedx-json=} ;;
        syft-json=*) sj=''${a#syft-json=} ;;
      esac
    done
    key=$(printf '%s' "$image" | tr -c 'A-Za-z0-9._-' '_')
    f=$TMPDIR/syft/$key
    [ -f "$f.cdx.json" ] || { echo "fake syft: no fixture for $image" >&2; exit 1; }
    cp "$f.cdx.json" "$cdx"
    if [ -n "$sj" ]; then
      if [ -f "$f.syft.json" ]; then cp "$f.syft.json" "$sj"; else echo '{}' >"$sj"; fi
    fi
  '';
  # grype db update: logs "db update", fails when $TMPDIR/grype-db-fail exists.
  # grype sbom:<inventory> -o json: serves $TMPDIR/grype/<metadata.component.name of the inventory>.json.
  fakeGrype = pkgs.writeShellScriptBin "grype" ''
    ${fakeImageEnv}
    [ "''${GRYPE_CHECK_FOR_APP_UPDATE:-}" = false ] || { echo "fake grype: update check on" >&2; exit 97; }
    case "''${GRYPE_DB_CACHE_DIR:-}" in
      "$TMPDIR"/store/*) ;;
      *) echo "fake grype: database outside the store" >&2; exit 97 ;;
    esac
    if [ "$1 $2" = "db update" ]; then
      echo "db update" >>"$TMPDIR/grype.log"
      [ ! -e "$TMPDIR/grype-db-fail" ] || { echo "fake grype: database download failed" >&2; exit 1; }
      exit 0
    fi
    [ "''${GRYPE_DB_AUTO_UPDATE:-}" = false ] || { echo "fake grype: scan would update the database" >&2; exit 97; }
    echo "$*" >>"$TMPDIR/grype.log"
    inventory=""
    for a in "$@"; do
      case "$a" in sbom:*) inventory=''${a#sbom:} ;; esac
    done
    name=$(${pkgs.jq}/bin/jq -r '.metadata.component.name' "$inventory")
    f=$TMPDIR/grype/$name.json
    [ -f "$f" ] || { echo "fake grype: no fixture for $name" >&2; exit 1; }
    cat "$f"
  '';
  # CISA KEV answered from $FAKE_KEV; GitHub API answered from files: $FAKE_GH/<path after https://api.github.com/>.
  fakeCurl = pkgs.writeShellScriptBin "curl" ''
    # A webhook gets its URL from a config on stdin (-K -); a URL in argv is a failure.
    url=''${!#} config=""
    for a in "$@"; do
      if [ "$config" = next ]; then config=$a; fi
      case "$a" in -K | --config) config=next ;; esac
    done
    if [ "$config" = - ]; then
      # -q first (no ~/.curlrc) and --globoff (braces and brackets of a URL are not patterns), else a failure
      globoff=false
      for a in "$@"; do
        if [ "$a" = --globoff ]; then globoff=true; fi
      done
      if [ "''${1:-}" != -q ] || [ "$globoff" != true ]; then
        echo "fake curl: webhook without -q first or --globoff" >&2
        exit 97
      fi
      url=$(${pkgs.gnused}/bin/sed -n 's/^url = "\(.*\)"$/\1/p')
      is_webhook=true
    fi
    case $url in
      https://www.cisa.gov/*)
        [ -n "''${FAKE_KEV:-}" ] && [ -f "$FAKE_KEV" ] || exit 22
        cat "$FAKE_KEV"
        exit
        ;;
    esac
    case $url in
      https://api.github.com/*) ;;
      *)
        if [ "''${is_webhook:-}" != true ]; then
          echo "fake curl: URL in argv" >&2
          exit 97
        fi
        # A webhook: records the URL and the body, answers the status of $TMPDIR/webhook.status (default 200).
        [ ! -e "$TMPDIR/webhook.fail" ] || exit 7
        echo "$url" >>"$TMPDIR/webhook.urls"
        body=""
        while [ "$#" -gt 0 ]; do
          case "$1" in --data-binary) body=$2; shift ;; esac
          shift
        done
        case "$body" in
          @-) cat >"$TMPDIR/webhook.body" ;;
          @*) cp "''${body#@}" "$TMPDIR/webhook.body" ;;
        esac
        if [ -f "$TMPDIR/webhook.status" ]; then printf '%s' "$(cat "$TMPDIR/webhook.status")"; else printf 200; fi
        exit 0
        ;;
    esac
    echo "''${url#https://api.github.com/}" >>"$TMPDIR/gh.log"
    f=''${FAKE_GH:-}/''${url#https://api.github.com/}
    # Offline: no answer at all.
    [ -n "''${FAKE_GH:-}" ] || exit 7
    # As curl -w '\n%{http_code}\t%{redirect_url}': the body, then the status and where a redirect leads.
    # <path>.redirect holds the Location of a 301; no file: 404.
    if [ -f "$f.redirect" ]; then
      printf 'moved\n301\t%s' "$(cat "$f.redirect")"
    elif [ -f "$f" ]; then
      cat "$f"
      printf '\n200\t'
    else
      printf 'not found\n404\t'
    fi
  '';
  # sendmail -t: writes its arguments and stdin to $TMPDIR/sendmail.log; exits 75 when $TMPDIR/sendmail.fail exists.
  # Not a runtime input of the script: the real one is looked up on the caller's PATH.
  fakeSendmail = pkgs.writeShellScriptBin "sendmail" ''
    { echo "args: $*"; cat; } >"$TMPDIR/sendmail.log"
    [ ! -e "$TMPDIR/sendmail.fail" ] || exit 75
  '';
  tabularium = pkgs.writeShellApplication {
    name = "tabularium";
    runtimeInputs = with pkgs; [git jq coreutils findutils gnugrep gnused miller fakeNix fakeCurl fakeVulnxscan fakeSyft fakeGrype];
    runtimeEnv = {
      TABULARIUM_SBOM_NIX = "/fake/sbom.nix";
      TABULARIUM_BOMBON = "/fake/bombon";
      TABULARIUM_NIXPKGS = "/fake/nixpkgs";
      TABULARIUM_NIX = "${../src}";
      TABULARIUM_CVE_JQ = "${../src/cve.jq}";
      TABULARIUM_JQ = "${../src/jq}";
    };
    text = builtins.readFile ../src/tabularium.sh;
  };
in {
  inherit tabularium fakeSendmail;

  # A fresh git repository named `nixos` (branch main) with one committed flake.nix, then `script`.
  mkTest = name: script:
    pkgs.runCommand "tabularium-${name}" {nativeBuildInputs = with pkgs; [git jq tabularium fakeSendmail];} ''
      export HOME=$TMPDIR TABULARIUM_STORE=$TMPDIR/store
      mkdir -p $TMPDIR/nixos && cd $TMPDIR/nixos
      git init -q -b main
      git config user.email test@example.org
      git config user.name test
      echo '{}' > flake.nix
      git add flake.nix && git commit -qm init
      records() { find "$TABULARIUM_STORE" -path '*/deployments/*' -name '*.json' 2>/dev/null | wc -l; }
      # absent <pattern> <file>: fails when the file has the pattern. A bare
      # `! grep` cannot fail a script under errexit.
      absent() {
        if grep -q -- "$1" "$2"; then
          echo "unexpected '$1' in $2" >&2
          exit 1
        fi
      }
      # lock <name> <rev> <lastModified> [ref]: root nixpkgs input in flake.lock.
      lock() {
        [ -f flake.lock ] || echo '{"nodes":{"root":{"inputs":{}}},"root":"root","version":7}' >flake.lock
        jq --arg n "$1" --arg rev "$2" --argjson lm "$3" --arg ref "''${4:-}" '
          .nodes.root.inputs[$n] = $n
          | .nodes[$n] = {
              locked: {type: "github", owner: "NixOS", repo: "nixpkgs", rev: $rev, lastModified: $lm},
              original: ({type: "github", owner: "nixos", repo: "nixpkgs"} + (if $ref == "" then {} else {ref: $ref} end))
            }' flake.lock >flake.lock.new
        mv flake.lock.new flake.lock
      }
      # lock_inputs <name> <owner> <repo> <rev> [ref] [type]: root input of another repository in flake.lock
      # (a type other than github is locked by url).
      lock_inputs() {
        [ -f flake.lock ] || echo '{"nodes":{"root":{"inputs":{}}},"root":"root","version":7}' >flake.lock
        jq --arg n "$1" --arg o "$2" --arg r "$3" --arg rev "$4" --arg ref "''${5:-}" --arg t "''${6:-github}" '
          .nodes.root.inputs[$n] = $n
          | .nodes[$n] = {
              locked: (if $t == "github" then {type: "github", owner: $o, repo: $r, rev: $rev, lastModified: 1000000}
                       else {type: $t, url: "https://example.org/\($r).git", rev: $rev} end),
              original: ((if $t == "github" then {type: "github", owner: $o, repo: $r} else {type: $t, url: "https://example.org/\($r).git"} end)
                         + (if $ref == "" then {} else {ref: $ref} end))
            }' flake.lock >flake.lock.new
        mv flake.lock.new flake.lock
      }
      # lock_follows <name> <target>: root input that follows another (its lock value is a list).
      lock_follows() {
        jq --arg n "$1" --arg t "$2" '.nodes.root.inputs[$n] = [$t]' flake.lock >flake.lock.new
        mv flake.lock.new flake.lock
      }
      ${script}
      touch $out
    '';
}
