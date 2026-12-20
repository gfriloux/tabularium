# Container images of a state: their references, the platform asked from the
# registry, and grype's report reduced to the entries of the cve export.

# Input: an image string. Pinned only by a full sha256 digest at its end: a tag
# can name another image tomorrow.
def image_ref:
  (capture("@(?<d>sha256:[0-9a-f]{64})\\z") // null) as $c
  | {digest: ($c.d // null), pinned: ($c != null)};

# Nix system → OCI platform; null when there is no obvious one (an unknown system,
# or no string at all: a host whose platform does not evaluate).
def oci_platform:
  if type == "string" then {"x86_64-linux": "linux/amd64", "aarch64-linux": "linux/arm64"}[.] // null
  else null end;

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

# Comparison of the images of two states, by container name. Input: none.
# Null when either side has no `images` (a scan made before images existed).
def image_comparison($from; $to):
  def scanned: .status == "scanned";
  def entries: [(.cves // [])[] | {id, package, version, type, severity, fix}]
               | sort_by([-(.severity | tonumber? // 0), .id]);
  def k: [.id, .package];
  def lists($f; $t):
    ($f | map(k)) as $fk | ($t | map(k)) as $tk
    | {fixed: ($f | map(select(k as $x | $tk | index([$x]) | not))),
       new: ($t | map(select(k as $x | $fk | index([$x]) | not))),
       remaining: ($t | map(select(k as $x | $fk | index([$x]))))};
  def none: {fixed: [], new: [], remaining: []};
  if $from == null or $to == null then null
  else
    (($from | map({key: .name, value: .}) | from_entries)) as $f
    | (($to | map({key: .name, value: .}) | from_entries)) as $t
    | ([$f, $t] | map(keys[]) | unique) as $names
    | [$names[] as $n
       | ($f[$n]) as $a | ($t[$n]) as $b
       | {key: $n,
          value: (
            if $a == null then
              {status: "added", from: null, to: $b.digest} + none
              + {new: (if $b | scanned then $b | entries else [] end)}
            elif $b == null then
              {status: "removed", from: $a.digest, to: null} + none
            else
              {from: $a.digest, to: $b.digest} as $d
              | if ($a | scanned) and ($b | scanned) then
                  if $a.digest != null and $a.digest == $b.digest
                  then {status: "same"} + $d + none + {remaining: ($b | entries)}
                  else {status: "changed"} + $d + lists($a | entries; $b | entries)
                  end
                elif ($a | scanned) or ($b | scanned) then {status: "partial"} + $d + none
                else {status: "not scanned"} + $d + none
                end
            end)}]
    | from_entries
  end;
