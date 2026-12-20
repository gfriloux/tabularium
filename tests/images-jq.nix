# src/jq/images.jq alone: image references, platforms, and the reduction of
# grype's report.
{pkgs}: let
  a64 = builtins.concatStringsSep "" (builtins.genList (_: "a") 64);
  # Runs `filter` (with images.jq included) on `json`, a JSON text; it must print true.
  # Text rather than Nix values: scores such as 9.8 stay as written.
  check = name: json: filter:
    pkgs.runCommand "tabularium-${name}" {
      nativeBuildInputs = [pkgs.jq];
      inherit json filter;
    } ''
      printf '%s\n' "$json" >input.json
      jq -L ${../src/jq} "include \"images\"; $filter" input.json >result
      jq -e . result >/dev/null || { cat result >&2; exit 1; }
      touch $out
    '';
  str = s: builtins.toJSON s;
  artifact = ''"artifact": {"name": "busybox", "version": "1.38.0-r9", "type": "apk"}'';
in {
  ref_pinned = check "ref-pinned" (str "traefik:v3@sha256:${a64}") ''image_ref == {digest: "sha256:${a64}", pinned: true}'';
  ref_tag_only = check "ref-tag-only" (str "example.org/app:1.0") ''image_ref == {digest: null, pinned: false}'';
  ref_port_no_tag = check "ref-port-no-tag" (str "registry.example.org:5000/app") ''image_ref == {digest: null, pinned: false}'';
  ref_short_digest = check "ref-short-digest" (str "app@sha256:abc") ''image_ref == {digest: null, pinned: false}'';

  platform_known = check "platform-known" (str ["x86_64-linux" "aarch64-linux"]) ''map(oci_platform) == ["linux/amd64", "linux/arm64"]'';
  platform_other = check "platform-other" (str "riscv64-linux") ''oci_platform == null'';
  # A host whose platform does not evaluate: null, never an error that stops `cve`.
  platform_null = check "platform-null" "null" ''oci_platform == null'';
  platform_not_string = check "platform-not-string" (str [3 {system = "x86_64-linux";} true]) ''map(oci_platform) == [null, null, null]'';

  # Two matches of one CVE on one artifact: one entry, the highest score of both.
  grype_reduced =
    check "grype-reduced" ''
      {"matches": [
        {"vulnerability": {"id": "CVE-2099-0001", "cvss": [{"metrics": {"baseScore": 7.5}}], "fix": {"state": "fixed"}},
         "relatedVulnerabilities": [], ${artifact}},
        {"vulnerability": {"id": "CVE-2099-0001", "cvss": [], "fix": {"state": "fixed"}},
         "relatedVulnerabilities": [{"id": "CVE-2099-0001", "cvss": [{"metrics": {"baseScore": 9.8}}]}], ${artifact}}]}
    '' ''
      grype_cves == [{id: "CVE-2099-0001", package: "busybox", version: "1.38.0-r9", type: "apk",
                      severity: "9.8", fix: "fixed"}]
    '';

  grype_ghsa = check "grype-ghsa" ''
    {"matches": [
      {"vulnerability": {"id": "GHSA-xxxx", "cvss": [{"metrics": {"baseScore": 5.3}}], "fix": {"state": "not-fixed"}},
       "relatedVulnerabilities": [{"id": "GHSA-yyyy"}, {"id": "CVE-2099-0001", "cvss": []}], ${artifact}}]}
  '' ''grype_cves | length == 1 and .[0].id == "CVE-2099-0001" and .[0].fix == "not-fixed" and .[0].severity == "5.3"'';

  grype_no_score = check "grype-no-score" ''
    {"matches": [{"vulnerability": {"id": "CVE-2099-0001", "cvss": [], "fix": {"state": "fixed"}}, ${artifact}}]}
  '' ''grype_cves[0].severity == null'';

  grype_no_fix = check "grype-no-fix" ''
    {"matches": [{"vulnerability": {"id": "CVE-2099-0001", "cvss": [{"metrics": {"baseScore": 4.2}}]}, ${artifact}}]}
  '' ''grype_cves[0] | .fix == "unknown" and .severity == "4.2"'';

  # grype 0.122 writes "state": "" for some advisories (seen on alpine:3.20).
  grype_fix_empty = check "grype-fix-empty" ''
    {"matches": [{"vulnerability": {"id": "CVE-2099-0001", "cvss": [], "fix": {"versions": [], "state": ""}}, ${artifact}}]}
  '' ''grype_cves[0].fix == "unknown"'';

  # Matches without a string id or a string artifact name are dropped.
  grype_malformed = check "grype-malformed" ''
    {"matches": [{"vulnerability": {"id": 1}, ${artifact}},
                 {"vulnerability": {"id": "CVE-2099-0002"}, "artifact": {}}]}
  '' ''grype_cves == []'';

  grype_db_date = check "grype-db-date" ''
    [{"descriptor": {"db": {"status": {"built": "2099-01-01T00:00:00Z"}}}}, {"descriptor": {}}]
  '' ''map(grype_db) == ["2099-01-01T00:00:00Z", null]'';
}
