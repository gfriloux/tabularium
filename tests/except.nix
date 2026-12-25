# tabularium except: the command that writes OpenVEX statements and lists them. The rule that reads them is tested in urgent.nix.
{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  inherit (import ./store-helpers.nix {inherit pkgs;}) C;
  prelude = import ./urgent-prelude.nix {inherit pkgs;};
  mkExcept = name: script:
    mkTest name ''
      ${prelude}
      D=$st/vex/skitarii.openvex.json
      # scanned: skitarii with the images of image_scan, then urgent run once (the export `except` compares with).
      scanned() {
        image_scan
        run urgent
        [ $rc = 10 ]
      }
      # snap: the store's paths and file contents, to show a refusal left it untouched.
      snap() { (cd $st && find . | sort && find . -type f -exec sha256sum {} + | sort); }
      # refuse <args>: tabularium except must exit 64 and write nothing (not even the directory).
      refuse() {
        run except "$@"
        [ $rc = 64 ]
        [ ! -e $st/vex ]
      }
      ${script}
    '';
in {
  except_not_affected = mkExcept "except-not-affected" ''
    scanned
    TABULARIUM_NOW=20261109T120100Z run except skitarii CVE-2026-23 --container cache --not-affected component_not_present --reason 'not used'
    [ $rc = 0 ]
    grep -Fxq 'CVE-2026-23  cache  any package  not affected (component_not_present)' stdout
    grep -Fxq 'rerun: tabularium urgent skitarii' stdout
    [ ! -s stderr ] || { echo "unexpected stderr" >&2; cat stderr >&2; exit 1; }
    jq -e -L ${../src/jq} 'include "vex"; vex_readable' $D >/dev/null
    jq -e -L ${../src/jq} 'include "vex"; vex_statements("skitarii"; "2026-11-09") | .invalid == [] and (.statements | length) == 1' $D >/dev/null
    jq -e '. == {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://github.com/gfriloux/tabularium/vex/nixos/skitarii",
      author: "test", timestamp: "2026-11-09T12:01:00Z", version: 1, statements: [{
        vulnerability: {name: "CVE-2026-23"},
        products: [{"@id": "https://github.com/gfriloux/tabularium/products/host/skitarii/container/cache"}],
        status: "not_affected", justification: "component_not_present", status_notes: "not used", timestamp: "2026-11-09T12:01:00Z"}]}' $D >/dev/null
    # The directory holds the document only: nothing written aside is left.
    [ "$(ls -A $st/vex)" = skitarii.openvex.json ]
  '';

  except_package_without_reason = mkExcept "except-package-without-reason" ''
    scanned
    run except skitarii CVE-2026-1 --package openssl --not-affected vulnerable_code_not_present
    [ $rc = 0 ]
    grep -Fxq 'CVE-2026-1  skitarii  openssl  not affected (vulnerable_code_not_present)' stdout
    jq -e '.statements[0] | .products == [{"@id": "https://github.com/gfriloux/tabularium/products/host/skitarii",
      subcomponents: [{"@id": "pkg:generic/openssl"}]}] and (has("status_notes") | not)' $D >/dev/null
  '';

  except_later_excepts = mkExcept "except-later" ''
    scanned
    TABULARIUM_NOW=20261109T120100Z run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason 'waiting for "the" image'
    [ $rc = 0 ]
    grep -Fxq 'CVE-2026-23  cache  any package  later until 2027-03-01' stdout
    jq -e '.statements[0] | .status == "under_investigation" and .status_notes == "review by 2027-03-01: waiting for \"the\" image"
      and (has("justification") | not)' $D >/dev/null
    TABULARIUM_NOW=20261109T120200Z run urgent skitarii
    grep -Fxq '  9.4  CVE-2026-23  cache: libx 1  later until 2027-03-01  waiting for "the" image' stdout
  '';

  except_twice = mkExcept "except-twice" ''
    scanned
    TABULARIUM_NOW=20261109T120100Z run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason r
    TABULARIUM_NOW=20261109T120200Z run urgent skitarii
    grep -Fxq 'since 2026-11-09 12:00: no change' stdout
    grep -v '^\(export\|since\)' stdout >once
    TABULARIUM_NOW=20261109T120300Z run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason r
    [ $rc = 0 ]
    jq -e '.version == 2 and (.statements | length) == 2 and .timestamp == "2026-11-09T12:01:00Z"
      and .last_updated == "2026-11-09T12:03:00Z" and .author == "test"' $D >/dev/null
    TABULARIUM_NOW=20261109T120400Z run urgent skitarii
    # `urgent <host>` leaves generatedAt of the terminal's state as it was
    grep -Fxq 'since 2026-11-09 12:00: no change' stdout
    grep -v '^\(export\|since\)' stdout >twice
    diff once twice
  '';

  except_keeps_foreign_fields = mkExcept "except-keeps-foreign-fields" ''
    scanned
    mkdir -p $st/vex
    jq -n '{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/mine", author: "me", role: "owner",
      timestamp: "2026-01-01T00:00:00Z", version: 7, statements: []}' >$D
    run except skitarii CVE-2026-23 --container cache --not-affected component_not_present
    jq -e '."@id" == "https://example.org/mine" and .author == "me" and .role == "owner" and .version == 8
      and .timestamp == "2026-01-01T00:00:00Z" and (.statements | length) == 1' $D >/dev/null
  '';

  except_two_containers = mkExcept "except-two-containers" ''
    scanned
    run except skitarii CVE-2026-22 --container web --container cache --not-affected component_not_present
    [ $rc = 0 ]
    grep -Fxq 'CVE-2026-22  web, cache  any package  not affected (component_not_present)' stdout
    jq -e '(.statements | length) == 1 and (.statements[0].products | map(."@id" | sub(".*/"; "")) == ["web", "cache"])' $D >/dev/null
  '';

  # Refused before anything is written; the host has a record, so the reader's verdict is reached.
  except_refused = mkExcept "except-refused" ''
    scanned
    refuse skitarii
    refuse skitarii CVE-2026-23
    refuse skitarii CVE-2026-23 --bogus
    refuse skitarii CVE-2026-23 --not-affected
    refuse skitarii CVE-2026-23 --container
    refuse skitarii CVE-2026-23 --not-affected nonsense
    refuse skitarii CVE-2026-23 --not-affected component_not_present --later 2027-01-01 --reason r
    refuse skitarii CVE-2026-23 --later 2027-01-01
    refuse skitarii CVE-2026-23 --later 2027-02-30 --reason r
    refuse skitarii CVE-2026-23 --later tomorrow --reason r
    refuse skitarii CVE-2026-23 --later 2026-11-08 --reason r
    refuse skitarii cve-2026-23 --not-affected component_not_present
    refuse skitarii 'CVE-2026-23 ' --not-affected component_not_present
    refuse skitarii CVE-2026-x --not-affected component_not_present
    refuse skitarii CVE-2026-23 --container "" --not-affected component_not_present
    refuse skitarii CVE-2026-23 --package "" --not-affected component_not_present
    refuse skitarii CVE-2026-23 --later 2027-01-01 --reason "$(printf 'a\nb')"
    refuse skitarii CVE-2026-23 --not-affected component_not_present --reason "$(printf 'a\nb')"
    refuse skitarii --list CVE-2026-23
    refuse skitarii --list --reason r
    refuse skitarii --not-affected component_not_present
    refuse
  '';

  except_later_today = mkExcept "except-later-today" ''
    scanned
    run except skitarii CVE-2026-23 --container cache --later 2026-11-09 --reason today
    [ $rc = 0 ]
    jq -e '.statements[0].status_notes == "review by 2026-11-09: today"' $D >/dev/null
  '';

  except_no_record = mkExcept "except-no-record" ''
    scanned
    run except nope CVE-2026-23 --not-affected component_not_present
    [ $rc = 1 ]
    [ ! -e $st/vex/nope.openvex.json ]
    run except nope --list
    [ $rc = 1 ]
  '';

  except_unreadable_document = mkExcept "except-unreadable-document" ''
    scanned
    mkdir -p $st/vex
    for body in 'not json' '{"@context": "x", "statements": []}' '[]'; do
      printf '%s\n' "$body" >$D
      sum=$(sha256sum <$D)
      run except skitarii CVE-2026-23 --container cache --not-affected component_not_present
      [ $rc = 1 ]
      grep -Fq 'tabularium: exceptions of skitarii unreadable' stderr
      [ "$(sha256sum <$D)" = "$sum" ]
      [ "$(ls -A $st/vex)" = skitarii.openvex.json ]
    done
  '';

  except_matches_nothing_warns = mkExcept "except-matches-nothing-warns" ''
    scanned
    run except skitarii CVE-2026-23 --container nope --container cache --not-affected component_not_present
    [ $rc = 0 ]
    grep -Fxq 'tabularium: nothing matches CVE-2026-23 on nope in the last urgent export' stderr
    [ "$(grep -c 'nothing matches' stderr)" = 1 ]
    grep -Fxq 'rerun: tabularium urgent skitarii' stdout
    jq -e '.statements | length == 1' $D >/dev/null
    run except skitarii CVE-2026-999 --not-affected component_not_present
    grep -Fxq 'tabularium: nothing matches CVE-2026-999 on skitarii in the last urgent export' stderr
    run except skitarii CVE-2026-23 --container cache --package nothere --not-affected component_not_present
    grep -Fxq 'tabularium: nothing matches CVE-2026-23 on cache in the last urgent export' stderr
    # An entry already excepted still counts as a match.
    TABULARIUM_NOW=20261109T130000Z run urgent
    run except skitarii CVE-2026-23 --container cache --not-affected component_not_present
    absent 'nothing matches' stderr
  '';

  except_no_export_no_warning = mkExcept "except-no-export-no-warning" ''
    image_scan
    run except skitarii CVE-2026-999 --not-affected component_not_present
    [ $rc = 0 ]
    [ ! -s stderr ]
    # A host the export does not cover: no warning either.
    rec clochette 20261107T213427Z ${C} /nix/store/00000000000000000000000000000001-nixos-system-clochette-26.11
    run urgent
    run except clochette CVE-2026-999 --not-affected component_not_present
    [ $rc = 0 ]
    absent 'nothing matches' stderr
  '';

  except_list = mkExcept "except-list" ''
    scanned
    run except skitarii --list
    [ $rc = 0 ]
    [ "$(cat stdout)" = 'no exception' ]
    mkdir -p $st/vex
    jq -n --arg p "$P" '{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", author: "t", timestamp: "2026-11-01T00:00:00Z", version: 1,
      statements: [
        {vulnerability: {name: "CVE-2026-23"}, products: [{"@id": ($p + "/container/cache")}], status: "not_affected",
         justification: "component_not_present", status_notes: "not used", timestamp: "2026-11-01T00:00:00Z"},
        {vulnerability: {name: "CVE-2026-20"}, products: [{"@id": ($p + "/container/web"), subcomponents: [{"@id": "pkg:generic/openssl"}]}],
         status: "under_investigation", status_notes: "review by 2026-11-01: old word", timestamp: "2026-11-01T00:00:00Z"},
        {vulnerability: {name: "CVE-2026-21"}, products: [{"@id": ($p + "/container/web")}], status: "not_affected", justification: "bogus"},
        {vulnerability: {name: "CVE-2026-999"}, products: [{"@id": $p}], status: "under_investigation", status_notes: "review by 2027-05-01: later"},
        {vulnerability: {name: "CVE-2026-24"}, products: [{"@id": ($p + "/container/web")}], status: "fixed"},
        {vulnerability: {name: "CVE-2026-22"}, products: [{"@id": ($p + "/container/web")}, {"@id": ($p + "/container/cache")}],
         status: "not_affected", justification: "inline_mitigations_already_exist"}]}' >$D
    run except skitarii --list
    [ $rc = 0 ]
    [ "$(wc -l <stdout)" = 5 ]
    grep -Eq '^0 +CVE-2026-23 +cache +any package +not affected \(component_not_present\) +not used +- +active$' stdout
    grep -Eq '^1 +CVE-2026-20 +web +openssl +later +old word +2026-11-01 +expired$' stdout
    grep -Eq '^2 +CVE-2026-21 +- +- +- +- +- +invalid \(unknown justification\)$' stdout
    grep -Eq '^3 +CVE-2026-999 +skitarii +any package +later +later +2027-05-01 +matches nothing$' stdout
    grep -Eq '^5 +CVE-2026-22 +cache, web +any package +not affected \(inline_mitigations_already_exist\) +- +- +active$' stdout
  '';

  except_list_active = mkExcept "except-list-active" ''
    scanned
    run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason 'wait'
    TABULARIUM_NOW=20261109T130000Z run urgent
    run except skitarii --list
    grep -Eq '^0 +CVE-2026-23 +cache +any package +later +wait +2027-03-01 +active$' stdout
    # Without any export the state of a valid statement cannot be judged: active.
    rm -r $st/urgency
    run except skitarii --list
    grep -Eq '^0 +CVE-2026-23 .* active$' stdout
  '';

  except_list_clean = mkExcept "except-list-clean" ''
    scanned
    run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason "$(printf 'bad\033[31mred')"
    run except skitarii --list
    n=$(grep -c "$(printf '\033')" stdout || true)
    [ "$n" = 0 ]
    grep -Fq 'bad?[31mred' stdout
  '';

  except_list_unreadable = mkExcept "except-list-unreadable" ''
    scanned
    mkdir -p $st/vex
    echo 'not json' >$D
    run except skitarii --list
    [ $rc = 1 ]
    grep -Fq 'tabularium: exceptions of skitarii unreadable' stderr
  '';

  # A --later reason the reader would refuse, or without a visible character: refused, nothing written.
  except_reason_invisible = mkExcept "except-reason-invisible" ''
    scanned
    snap >before
    for r in '\xc2\xa0' '\xe2\x80\x8b' '\xc2\x85' '\xe3\x80\x80' ' \xe2\x80\x8b\t'; do
      run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason "$(printf "$r")"
      [ $rc = 64 ]
      snap >after
      diff before after
    done
    # With a document already there, the same.
    run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason r
    [ $rc = 0 ]
    snap >before
    run except skitarii CVE-2026-23 --container cache --later 2027-03-01 --reason "$(printf '\xc2\xa0')"
    [ $rc = 64 ]
    snap >after
    diff before after
  '';

  # A host that is not a plain name: refused, nothing written, even with a document in the store.
  except_bad_host = mkExcept "except-bad-host" ''
    scanned
    run except skitarii CVE-2026-23 --container cache --not-affected component_not_present
    [ $rc = 0 ]
    snap >before
    for h in ../vex skitarii/../skitarii .. . -x ""; do
      run except "$h" CVE-2026-23 --not-affected component_not_present
      [ $rc = 64 ]
      snap >after
      diff before after
    done
    run except ../vex --list
    [ $rc = 64 ]
  '';

  # The newest urgency export does not read: as without export (active, no warning, no jq error).
  except_unreadable_export = mkExcept "except-unreadable-export" ''
    scanned
    run except skitarii CVE-2026-23 --container cache --not-affected component_not_present
    for body in 'not json' '{"predicate": "x"}' '{"predicate": {"hosts": {"skitarii": 3}}}'; do
      printf '%s\n' "$body" >$st/urgency/20261109T130000Z.json
      run except skitarii --list
      [ $rc = 0 ]
      grep -Eq '^0 +CVE-2026-23 .* active$' stdout
      [ ! -s stderr ]
      run except skitarii CVE-2026-999 --not-affected component_not_present
      [ $rc = 0 ]
      [ ! -s stderr ]
    done
  '';
}
