# Container images of a state: their references, the platform asked from the
# registry, and grype's report reduced to the entries of the cve export.

# Input: an image string. Pinned only by a full sha256 digest at its end: a tag
# can name another image tomorrow.
def image_ref:
  (capture("@(?<d>sha256:[0-9a-f]{64})\\z") // null) as $c
  | {digest: ($c.d // null), pinned: ($c != null)};

# Nix system → OCI platform; null when there is no obvious one.
def oci_platform:
  {"x86_64-linux": "linux/amd64", "aarch64-linux": "linux/arm64"}[.] // null;

# Input: grype's JSON report. One entry per (id, package, version); the id is the
# CVE when grype names a GHSA or a distribution advisory, the score the highest
# any of its sources gives.
def grype_cves:
  def cve_id: select(type == "string" and startswith("CVE-"));
  def scores: [.cvss[]?.metrics.baseScore? | numbers];
  [(.matches // [])[]
   | select((.vulnerability.id | type) == "string" and (.artifact.name | type) == "string")
   | {id: first((.vulnerability.id | cve_id), (.relatedVulnerabilities[]?.id | cve_id), .vulnerability.id),
      package: .artifact.name, version: .artifact.version, type: .artifact.type,
      score: ((.vulnerability | scores) + [.relatedVulnerabilities[]? | scores[]] | max),
      # grype also writes an empty state: anything else than its four values is unknown.
      fix: (.vulnerability.fix.state | if IN("fixed", "not-fixed", "wont-fix", "unknown") then . else "unknown" end)}]
  | group_by([.id, .package, .version])
  | map({id: .[0].id, package: .[0].package, version: .[0].version, type: .[0].type,
         severity: (map(.score | numbers) | max | if . == null then null else tostring end),
         # A fix found by one match of the CVE is a fix.
         fix: (if any(.fix == "fixed") then "fixed" else .[0].fix end)});

# Input: the same report. Date of the vulnerability database it was matched against.
def grype_db: first(.descriptor?.db?.status?.built? | strings) // null;
