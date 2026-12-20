# Urgency rule. Input: status_input's document {main, freshness, hosts: {<h>: {record, cve}}}.
# Use as: include "urgency"; urgency($kev; $now; $repo)   (jq -L <src/jq>)
# $kev is null or {catalogVersion, ids}; $now an ISO 8601 UTC timestamp.

# Severity from which a fixed CVE is urgent.
def threshold: 9.0;
# Severity as a number, null when it is not one ("", "high", null).
def sev: if type == "number" then . else (tonumber? // null) end;
# The usable entries of a list: objects with a string id and a string package. Anything else is ignored.
def entries: [(. // [])[]? | select(type == "object" and (.id | type) == "string" and (.package | type) == "string")];
# Identity of an entry.
def key: "\(.id)\u0001\(.package)";
# A lookup object from a list of strings (membership in O(1)).
def lookup: map(select(type == "string") | {(.): true}) | add // {};
# Is the entry's id in the KEV set? Only exact CVE ids match.
def in_kev($set): .id | type == "string" and startswith("CVE-") and $set[.] == true;
# Severity high first, unknown last, then id and package.
def by_severity: sort_by([-((.severity | sev) // -1), .id, .package]);
# What an exposure object exposes: {<package>: [entry names]} (own package, then closure), null when unusable.
# A package that an entry declares not exposed is not exposed as a dependency: the owner's word, with
# its reason, wins over the closure. It stays exposed as the own package of another exposed entry.
def exposed_map:
  if type == "object" and (.entries | type) == "array" then
    ([.entries[] | select(type == "object" and .exposed == false) | .package | strings]) as $hidden
    | reduce (.entries[] | select(type == "object" and .exposed == true
                                  and (.name | type) == "string" and (.package | type) == "string")) as $e
        ({}; reduce (([$e.package] + ([(if ($e.closure | type) == "array" then $e.closure else [] end)[]
                                       | select(type == "object") | .name | strings] - $hidden))[]) as $p
               (.; .[$p] = ((.[$p] // []) + [$e.name] | unique)))
  else null end;
# Is an exposure object incomplete: an entry that is not an object with a string name and a boolean
# exposed, or an exposed service entry without a string package or whose closure is not an array (its
# dependencies are unknown; a container has neither)?
def exposure_incomplete:
  type == "object" and (.entries | type) == "array"
  and any(.entries[]; type != "object" or (.name | type) != "string" or (.exposed | type) != "boolean"
                      or (.exposed and .kind != "container"
                          and ((.package | type) != "string" or (.closure | type) != "array")));
# The usable entries of an exposure object, reduced to what the site shows; null when unusable.
def exposure_entries:
  if type == "object" and (.entries | type) == "array" then
    [.entries[] | select(type == "object" and (.name | type) == "string"
                         and ((.package | type) == "string" or .kind == "container"))
     | {name, package: (if .kind == "container" then null else .package end), exposed, origin, reason,
        kind: (if .kind == "container" then "container" else null end)}]
  else null end;
# Why an entry is urgent: "severity" (on an exposed package when $map is not null), "KEV", both or none (a kernel entry: KEV only).
def reasons($set; $map): [
  if .tier != "kernel" and ((.severity | sev) >= threshold) and ($map == null or $map[.package] != null)
  then "severity" else empty end,
  if in_kev($set) then "KEV" else empty end
];
# Ids of the kernel entries of a state.
def linux_ids: [(.cves | entries)[] | select(.package == "linux") | .id] | lookup;

# Entries fixed by the deploy or by the update, solid, triage and patch.
def fixed_entries($c): [
  ("deploy", "update") as $a | ("solid", "triage", "patch") as $t
  | ($c.comparisons[$a].fixed[$t] | entries)[] | . + {tier: $t, action: $a}
];
# Kernel entries that one step (deployed → main, main → update) removes.
def kernel_entries($c): [
  (["deploy", "deployed", "main"], ["update", "main", "update"]) as [$a, $from, $to]
  | select($c.states[$from].status == "scanned" and $c.states[$to].status == "scanned")
  | ($c.states[$to] | linux_ids) as $kept
  | ($c.states[$from].cves | entries)[]
  | select(.package == "linux" and ($kept[.id] | not))
  | . + {tier: "kernel", action: $a}
];
# Names of the comparisons whose status satisfies the test.
def comparisons_where($c; f): [("deploy", "update") as $a | select($c.comparisons[$a].status | f) | $a];

# Whole days between two ISO 8601 UTC timestamps, null when one is not readable.
def days_between($from; $to):
  try ((($to | fromdateiso8601) - ($from | fromdateiso8601)) / 86400 | floor) catch null;

# What the host's scan covers: no record, never, stale, not scanned, covered.
def coverage($x):
  if $x.record == null then "no record"
  elif $x.cve == null then "never"
  elif $x.cve.predicate.states.deployed.toplevel != null
       and $x.cve.predicate.states.deployed.toplevel != $x.record.subject[0].name then "stale"
  elif $x.cve.predicate.states.deployed.status != "scanned" then "not scanned"
  else "covered" end;

# One host's entry of the predicate.
def host_urgency($x; $set; $now):
  (if $x.record == null then null else $x.cve.predicate end) as $c
  | coverage($x) as $cov
  | {scan: $c.generatedAt,
     scanAgeDays: (if $c == null then null else days_between($c.generatedAt; $now) end),
     coverage: $cov,
     unknown: comparisons_where($c; . == null or . == "unavailable"),
     degraded: comparisons_where($c; . == "degraded")}
  + if $cov != "covered" then {} else
      ($c.states.deployed.exposure | exposed_map) as $dm
      | ($c.states.main.exposure | exposed_map) as $mm
      | ($c.states.deployed.exposure | exposure_incomplete) as $di
      | ($c.states.main.exposure | exposure_incomplete) as $mi
      | {deploy: $dm, update: $mm} as $maps
      | {deploy: ($dm != null and ($di | not)), update: ($mm != null and ($mi | not))} as $complete
      | ([fixed_entries($c)[], kernel_entries($c)[]]
        | map(. + {reasons: reasons($set; if $complete[.action] then $maps[.action] else null end)} | select(.reasons | length > 0)
              | . + {via: (if (.reasons | index("severity")) != null and $maps[.action] != null
                           then ($maps[.action][.package] // []) else [] end)})
        | unique_by(key) | by_severity) as $urgent
      | ($urgent | map({(key): true}) | add // {}) as $seen
      | {urgent: $urgent,
         severeNotExposed: [fixed_entries($c)[]
                            | select($complete[.action] and ((.severity | sev) >= threshold)
                                     and $maps[.action][.package] == null
                                     and (in_kev($set) | not) and ($seen[key] | not))
                            | {id, package, version, severity, tier, action}]
                           | unique_by(key) | by_severity,
         exposure: (if $complete.deploy and $complete.update then "known" else "unknown" end),
         exposureEntries: ($c.states.deployed.exposure | exposure_entries),
         images: ($c.states.deployed.exposure | if type == "object" and (.images | type) == "number" then .images else null end),
         exploitedNoFix: [($c.states.deployed.cves | entries)[]
                           | select(in_kev($set) and ($seen[key] | not))
                           | {id, package, version, severity}]
                         | unique_by(key) | by_severity}
    end;

def urgency($kev; $now; $repo):
  (($kev.ids // []) | lookup) as $set
  | {repository: $repo, generatedAt: $now,
     rule: {severity: threshold, exposure: true,
            kev: (if $kev == null then null
                  else {catalogVersion: $kev.catalogVersion, count: ($kev.ids | length)} end)},
     # A host without record is kept when it has a record file that does not read.
     hosts: (.hosts | with_entries(select(.value.record != null or .value.recorded == true))
             | map_values(host_urgency(.; $set; $now)))};

# Exit class of the predicate: 10 urgent, 11 something unknown, else 0. $host "" looks at the fleet.
def exit_class($host):
  [.hosts | to_entries[] | select($host == "" or .key == $host) | .value] as $hs
  | if any($hs[]; (.urgent // []) | length > 0) then 10
    elif .rule.kev == null
         or any($hs[]; .coverage != "covered" or (.unknown | length) > 0) then 11
    else 0 end;

# Cells of the fleet table, shared by the report, status and the site.
def urgent_cell:
  if .coverage != "covered" or (.unknown | length) >= 2 then "?"
  else "\(.urgent | length)"
    + (if (.unknown | length) > 0 then " [\(.unknown[0]) unknown]" else "" end)
    + (if (.degraded | length) > 0 then " [degraded]" else "" end) end;
def exploited_cell($kev_known):
  if .coverage == "covered" and $kev_known then "\(.exploitedNoFix | length)" else "?" end;
def scan_cell:
  if .coverage == "never" or .coverage == "no record" then "never"
  elif .coverage == "stale" then "stale scan"
  else (.scan[0:10] + " " + .scan[11:16])
    + (if (.scanAgeDays // 0) > 7 then " [\(.scanAgeDays) d old]" else "" end) end;
def severe_cell:
  if urgent_cell == "?" or (.exposure // "unknown") == "unknown" then "?" else "\(.severeNotExposed | length)" end;
def images_marker: if (.images | type) == "number" and .images > 0 then " [\(.images) images not scanned]" else "" end;
