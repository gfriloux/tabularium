# src/jq/vex.jq alone: reading the OpenVEX statements of one host.
{pkgs}: let
  prod = "https://github.com/gfriloux/tabularium/products/host/skitarii";
  # Runs `filter` (with vex.jq included) on `json`, a JSON text; it must print true.
  check = name: json: filter:
    pkgs.runCommand "tabularium-${name}" {
      nativeBuildInputs = [pkgs.jq];
      inherit json filter;
    } ''
      printf '%s\n' "$json" >input.json
      jq -L ${../src/jq} "include \"vex\"; $filter" input.json >result
      jq -e . result >/dev/null || { cat result >&2; exit 1; }
      touch $out
    '';
  doc = statements: ''{"@context": "https://openvex.dev/ns/v0.2.0", "timestamp": "2026-12-01T00:00:00Z", "statements": ${statements}}'';
  stmt = fields: ''{"vulnerability": {"name": "CVE-2026-10"}, "products": [{"@id": "${prod}"}], ${fields}}'';
  one = fields: doc "[${stmt fields}]";
  # The first (only) statement of the document is invalid for `why`, with `vuln` as its vulnerability.
  invalidOf = why: ''vex_statements("skitarii"; "2027-01-01") | .statements == [] and .invalid == [{index: 0, vulnerability: "CVE-2026-10", why: "${why}"}]'';
in {
  product_host = check "vex-product-host" "null" ''vex_product("skitarii"; null) == "${prod}"'';
  product_container = check "vex-product-container" "null" ''vex_product("skitarii"; "web") == "${prod}/container/web"'';
  package_name = check "vex-package-name" "null" ''vex_package("tar") == "pkg:generic/tar"'';

  readable_false = check "vex-readable-false" ''[[], {}, {"@context": "x", "statements": []}, {"@context": "https://openvex.dev/ns/v0.2.0"}, "x", null]'' ''map(vex_readable) == [false, false, false, false, false, false]'';
  readable_true = check "vex-readable-true" (doc "[]") ''vex_readable'';

  ignored =
    check "vex-ignored" (doc ''[${stmt ''"status": "affected"''}, ${stmt ''"status": "fixed"''}, {"status": "fixed"}]'')
    ''vex_statements("skitarii"; "2027-01-01") == {statements: [], invalid: []}'';

  no_name =
    check "vex-no-name" (doc ''[{"vulnerability": {"name": 3}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}"}]}]'')
    ''vex_statements("skitarii"; "2027-01-01") | .statements == [] and .invalid == [{index: 0, vulnerability: null, why: "no vulnerability name"}]'';

  bad_justification = check "vex-bad-justification" (one ''"status": "not_affected", "justification": "because"'') (invalidOf "unknown justification");
  no_justification = check "vex-no-justification" (one ''"status": "not_affected"'') (invalidOf "unknown justification");

  later_no_notes = check "vex-later-no-notes" (one ''"status": "under_investigation"'') (invalidOf "no review date");
  later_bad_notes = check "vex-later-bad-notes" (one ''"status": "under_investigation", "status_notes": "soon: waiting"'') (invalidOf "no review date");
  later_not_start = check "vex-later-not-start" (one ''"status": "under_investigation", "status_notes": "x\nreview by 2027-03-01: waiting"'') (invalidOf "no review date");
  later_empty_reason = check "vex-later-empty-reason" (one ''"status": "under_investigation", "status_notes": "review by 2027-03-01:   "'') (invalidOf "no review date");
  later_not_a_date = check "vex-later-not-a-date" (one ''"status": "under_investigation", "status_notes": "review by 2027-02-30: x"'') (invalidOf "no review date");
  later_not_string = check "vex-later-not-string" (one ''"status": "under_investigation", "status_notes": 4'') (invalidOf "no review date");

  array_justification = check "vex-array-justification" (one ''"status": "not_affected", "justification": ["component_not_present", "vulnerable_code_not_present"]'') (invalidOf "unknown justification");
  array_justification_single = check "vex-array-justification-single" (one ''"status": "not_affected", "justification": ["component_not_present"]'') (invalidOf "unknown justification");
  timestamp_empty =
    check "vex-timestamp-empty" (one ''"status": "not_affected", "justification": "component_not_present", "timestamp": ""'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0].timestamp == "2026-12-01T00:00:00Z"'';
  timestamp_not_string =
    check "vex-timestamp-not-string" (one ''"status": "not_affected", "justification": "component_not_present", "timestamp": 5'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0].timestamp == "2026-12-01T00:00:00Z"'';
  timestamp_document_empty =
    check "vex-timestamp-document-empty" ''{"@context": "https://openvex.dev/ns/v0.2.0", "timestamp": "", "statements": [${stmt ''"status": "not_affected", "justification": "component_not_present", "timestamp": 5''}]}''
    ''vex_statements("skitarii"; "2027-01-01").statements[0].timestamp == ""'';

  unknown_status = check "vex-unknown-status" (one ''"status": "maybe"'') (invalidOf "unknown status");
  no_status = check "vex-no-status" (one ''"note": 1'') (invalidOf "unknown status");

  product_missing = check "vex-product-missing" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present"}]'') (invalidOf "unknown product");
  product_empty = check "vex-product-empty" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": []}]'') (invalidOf "unknown product");
  product_other_host = check "vex-product-other-host" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "https://github.com/gfriloux/tabularium/products/host/other"}]}]'') (invalidOf "unknown product");
  product_prefix_host = check "vex-product-prefix-host" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}x"}]}]'') (invalidOf "unknown product");
  product_empty_container = check "vex-product-empty-container" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/"}]}]'') (invalidOf "unknown product");
  product_mixed = check "vex-product-mixed" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}"}, {"@id": "https://example.org/x"}]}]'') (invalidOf "unknown product");

  package_bad = check "vex-package-bad" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}", "subcomponents": [{"@id": "pkg:npm/tar"}]}]}]'') (invalidOf "unknown package");
  package_empty = check "vex-package-empty" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}", "subcomponents": [{"@id": "pkg:generic/"}]}]}]'') (invalidOf "unknown package");

  # Order of the table: an unknown justification wins over an unknown product.
  order = check "vex-order" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "x", "products": []}]'') (invalidOf "unknown justification");

  valid_not_affected = check "vex-valid-not-affected" (doc ''      [{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "vulnerable_code_not_present", "status_notes": "built without it", "timestamp": "2026-12-10T00:00:00Z",
            "products": [{"@id": "${prod}/container/a", "subcomponents": [{"@id": "pkg:generic/tar"}]}, {"@id": "${prod}/container/b", "subcomponents": [{"@id": "pkg:generic/tar"}]}]}]'')
  ''vex_statements("skitarii"; "2027-01-01") | .invalid == [] and .statements == [{index: 0, id: "CVE-2026-10", kind: "not_affected", justification: "vulnerable_code_not_present", reason: "built without it", reviewBy: null, expired: false, timestamp: "2026-12-10T00:00:00Z", places: ["a", "b"], targets: [{place: "a", packages: ["tar"]}, {place: "b", packages: ["tar"]}]}]'';

  all_labels =
    check "vex-all-labels" (doc ''[${builtins.concatStringsSep ", " (map (l: stmt ''"status": "not_affected", "justification": "${l}"'') ["component_not_present" "vulnerable_code_not_present" "vulnerable_code_not_in_execute_path" "vulnerable_code_cannot_be_controlled_by_adversary" "inline_mitigations_already_exist"])}]'')
    ''vex_statements("skitarii"; "2027-01-01") | .invalid == [] and (.statements | length == 5) and all(.statements[]; .places == [null] and .targets == [{place: null, packages: []}] and .reason == null)'';

  # No timestamp on the statement: the document's.
  timestamp_document =
    check "vex-timestamp-document" (one ''"status": "not_affected", "justification": "component_not_present"'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0].timestamp == "2026-12-01T00:00:00Z"'';
  timestamp_none =
    check "vex-timestamp-none" ''{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [${stmt ''"status": "not_affected", "justification": "component_not_present"''}]}''
    ''vex_statements("skitarii"; "2027-01-01").statements[0].timestamp == ""'';

  later_valid =
    check "vex-later-valid" (one ''"status": "under_investigation", "status_notes": "review by 2027-03-01:  waiting for the image \nmore"'')
    ''vex_statements("skitarii"; "2027-03-01") | .invalid == [] and .statements == [{index: 0, id: "CVE-2026-10", kind: "later", justification: null, reason: "waiting for the image", reviewBy: "2027-03-01", expired: false, timestamp: "2026-12-01T00:00:00Z", places: [null], targets: [{place: null, packages: []}]}]'';
  later_expired =
    check "vex-later-expired" (one ''"status": "under_investigation", "status_notes": "review by 2027-03-01: waiting for the image"'')
    ''vex_statements("skitarii"; "2027-03-02").statements[0].expired == true'';

  # Each product keeps its own subcomponents: one target per product, packages de-duplicated.
  packages_merged =
    check "vex-packages-merged" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/a", "subcomponents": [{"@id": "pkg:generic/tar"}]}, {"@id": "${prod}/container/b", "subcomponents": [{"@id": "pkg:generic/zlib"}, {"@id": "pkg:generic/tar"}, {"@id": "pkg:generic/zlib"}]}]}]'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0] | .places == ["a", "b"] and .targets == [{place: "a", packages: ["tar"]}, {place: "b", packages: ["tar", "zlib"]}]'';
  # A product without subcomponents: every package of that product only.
  packages_all =
    check "vex-packages-all" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/a", "subcomponents": [{"@id": "pkg:generic/tar"}]}, {"@id": "${prod}/container/b"}]}]'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0].targets == [{place: "a", packages: ["tar"]}, {place: "b", packages: []}]'';

  # Names are taken literally.
  literal_names =
    check "vex-literal-names" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/a%20b", "subcomponents": [{"@id": "pkg:generic/c%2B%2B"}]}]}]'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0] | .places == ["a%20b"] and .targets == [{place: "a%20b", packages: ["c%2B%2B"]}]'';

  # Review Focus 1: junk never throws.
  junk =
    check "vex-junk" (doc ''["x", 3, null, [], {"vulnerability": "CVE-2026-1", "status": "not_affected"}, {"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected", "justification": "component_not_present", "products": ["x"]}, {"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": 3}]}, {"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}", "subcomponents": "x"}]}, {"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}", "subcomponents": [3, null]}]}, {"status": ["x"], "vulnerability": {"name": 1}}]'')
    ''vex_statements("skitarii"; "2027-01-01") | .statements == [] and (.invalid | map(.why)) == ["unknown status", "unknown status", "unknown status", "unknown status", "no vulnerability name", "unknown product", "unknown product", "unknown package", "unknown package", "no vulnerability name"] and (.invalid | map(.vulnerability)) == [null, null, null, null, null, "CVE-2026-1", "CVE-2026-1", "CVE-2026-1", "CVE-2026-1", null] and (.invalid | map(.index)) == [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]'';

  match_host =
    check "vex-match-host" (one ''"status": "not_affected", "justification": "component_not_present"'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0] as $s | ({id: "CVE-2026-10", package: "tar"} | vex_match($s)) and (({id: "CVE-2026-10", package: "tar", image: "web"} | vex_match($s)) | not) and (({id: "CVE-2026-11", package: "tar"} | vex_match($s)) | not)'';
  match_container =
    check "vex-match-container" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/web", "subcomponents": [{"@id": "pkg:generic/tar"}]}]}]'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0] as $s | ({id: "CVE-2026-10", package: "tar", image: "web"} | vex_match($s)) and (({id: "CVE-2026-10", package: "tar"} | vex_match($s)) | not) and (({id: "CVE-2026-10", package: "tar", image: "cache"} | vex_match($s)) | not) and (({id: "CVE-2026-10", package: "zlib", image: "web"} | vex_match($s)) | not)'';

  # Several products, each with its packages: a package of one product is not excepted in another.
  match_per_product =
    check "vex-match-per-product" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/web", "subcomponents": [{"@id": "pkg:generic/curl"}]}, {"@id": "${prod}/container/db", "subcomponents": [{"@id": "pkg:generic/openssl"}]}]}]'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0] as $s | [{package: "curl", image: "web"}, {package: "openssl", image: "web"}, {package: "openssl", image: "db"}, {package: "curl", image: "db"}] | map({id: "CVE-2026-10"} + . | vex_match($s)) == [true, false, true, false]'';
  # A bare product next to one with packages: every package of the bare one, the named packages of the other.
  match_per_product_bare =
    check "vex-match-per-product-bare" (doc ''[{"vulnerability": {"name": "CVE-2026-10"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": "${prod}/container/web", "subcomponents": [{"@id": "pkg:generic/curl"}]}, {"@id": "${prod}/container/db"}]}]'')
    ''vex_statements("skitarii"; "2027-01-01").statements[0] as $s | [{package: "curl", image: "web"}, {package: "openssl", image: "web"}, {package: "openssl", image: "db"}, {package: "zlib", image: "db"}, {package: "curl"}] | map({id: "CVE-2026-10"} + . | vex_match($s)) == [true, false, true, true, false]'';
}
