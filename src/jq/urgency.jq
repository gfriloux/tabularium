# Urgency rule. Input: status_input's document {main, freshness, hosts: {<h>: {record, cve}}}.
# Use as: include "urgency"; urgency($kev; $now; $repo; $vex)   (jq -L <src/jq>)
# $kev is null or {catalogVersion, ids}; $now an ISO 8601 UTC timestamp; $vex {<host>: <OpenVEX document>}.
include "vex";

# Severity from which a fixed CVE is urgent.
def threshold: 9.0;
# Severity as a number, null when it is not one ("", "high", null).
def sev: if type == "number" then . else (tonumber? // null) end;
# The usable entries of a list: objects with a string id and a string package. Anything else is ignored.
def entries: [(. // [])[]? | select(type == "object" and (.id | type) == "string" and (.package | type) == "string")];
# Identity of an entry: a package of the host and the same package in an image never merge.
def key: "\(.id)\u0001\(.package)\u0001\(.image // "")";
# A lookup object from a list of strings (membership in O(1)).
def lookup: map(select(type == "string") | {(.): true}) | add // {};
# Is the entry's id in the KEV set? Only exact CVE ids match.
def in_kev($set): .id | type == "string" and startswith("CVE-") and $set[.] == true;
# Severity high first, unknown last, then id, package and image (the host's first).
def by_severity: sort_by([-((.severity | sev) // -1), .id, .package, (.image // "")]);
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
# Is an image scanned, with a list of CVEs? Anything else claims nothing.
def image_scanned: .status == "scanned" and (.cves | type) == "array";
# The usable images of a list: objects with a string name.
def named_images: [(if type == "array" then .[] else empty end) | select(type == "object" and (.name | type) == "string")];
# Is the container $n exposed in a complete exposure object: true, false, or null when no container
# entry names it (judged exposed by the rule). Matched by container name only: a correction on a package never reaches an image.
def container_exposed($n):
  [.entries[] | select(type == "object" and .kind == "container" and .name == $n and (.exposed | type) == "boolean")
   | .exposed]
  | if any(.[]; .) then true elif length > 0 then false else null end;
# The CVEs of the deployed state's scanned images, each with its list: urgent, severeNotExposed,
# exploitedNoFix, severeNoImageFix. $complete: is the deployed exposure usable and complete?
# A CVE is fixed by the deploy when the container's deploy comparison lists it in `fixed`.
def image_entries($c; $set; $complete):
  ($c.comparisons.deploy | if type == "object" then .images else null end
   | if type == "object" then . else {} end) as $cmp
  | [($c.states.deployed.images | named_images)[] | select(image_scanned)
     | .name as $n
     | ($cmp[$n] | if type == "object" then . else null end) as $k
     | (if $complete then $c.states.deployed.exposure | container_exposed($n) else null end) as $exposed
     | ($k.fixed | entries | map("\(.id)\u0001\(.package)") | lookup) as $fixed
     # Without comparison, or with main's image not scanned, nobody knows whether a fix exists.
     | ($k == null or $k.status == "partial") as $fix_unknown
     | (.cves | entries)[]
     | {id, package, version, severity, image: $n} as $e
     | ($e | in_kev($set)) as $kev
     | (($e.severity | sev) >= threshold) as $severe
     | if $fixed["\(.id)\u0001\(.package)"] then
         ($severe and $exposed != false) as $by_severity
         | if $kev or $by_severity then
             {list: "urgent",
              entry: ($e + {tier: "image", action: "deploy",
                            reasons: [if $by_severity then "severity" else empty end,
                                      if $kev then "KEV" else empty end],
                            # Only a container known to be exposed is a path; unknown is judged exposed, without via.
                            via: (if $by_severity and $exposed == true then [$n] else [] end)})}
           elif $severe then {list: "severeNotExposed", entry: ($e + {tier: "image", action: "deploy"})}
           else empty end
       # A removed container: its CVEs are neither fixed nor waiting for a fix.
       elif $k.status == "removed" then empty
       elif $kev then {list: "exploitedNoFix", entry: ($e + {fixUnknown: $fix_unknown})}
       # An exposure unknown is never treated as safe.
       elif $severe and $exposed != false then
         {list: "severeNoImageFix", entry: ($e + {fix, fixUnknown: $fix_unknown})}
       else empty end];
# The images of the deployed state: {declared, scanned, notScanned, mainNotScanned}; null when nothing
# says how many there are. A scan made before images has only the count: none of them is scanned.
def images_summary($c):
  $c.states.deployed.images as $d
  | ($c.states.deployed.exposure | if type == "object" then .images else null end) as $old
  | if ($d | type) == "array" then
      ($d | named_images) as $u
      | [$u[] | select(image_scanned | not) | {name, reason}] as $ns
      | ($ns | map(.name) | lookup) as $nsn
      | {declared: ($d | length), scanned: ([$u[] | select(image_scanned)] | length), notScanned: $ns,
         mainNotScanned: [($c.states.main | if type == "object" then .images else null end | named_images)[]
                          | select((image_scanned | not) and ($nsn[.name] | not)) | {name, reason}]}
    elif ($old | type) == "number" then {declared: $old, scanned: 0, notScanned: [], mainNotScanned: []}
    else null end;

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

# The lists an exception can take an entry from.
def exception_lists: ["urgent", "severeNotExposed", "severeNoImageFix", "exploitedNoFix"];
# Input: an entry of the list $from. {out: <entry with its exception>} when an active statement of $ss
# matches it (not_affected first, then the newest timestamp, then the last in the file), else {keep: <entry>},
# with exceptionExpired (the latest review date) when only expired statements match it.
def exception_judge($ss; $from):
  . as $e
  | [$ss[] | select(. as $s | $e | vex_match($s))] as $m
  | [$m[] | select(.expired | not)] as $a
  | if $a != [] then
      ($a | max_by([.kind == "not_affected", .timestamp, .index])) as $s
      | {out: ($e + {exception: {kind: $s.kind, justification: $s.justification, reason: $s.reason,
                                 reviewBy: $s.reviewBy, from: $from}})}
    elif $m != [] then {keep: ($e + {exceptionExpired: ($m | map(.reviewBy) | max)})}
    else {keep: $e} end;
# Input: a covered host's entry. Its entries excepted by the statements $ss leave their lists for `excepted`.
def apply_exceptions($ss):
  reduce exception_lists[] as $l (. + {excepted: []};
    if (.[$l] | type) != "array" then .
    else [.[$l][] | exception_judge($ss; $l)] as $j
         | .[$l] = [$j[] | .keep // empty]
         | .excepted += [$j[] | .out // empty] end)
  | .excepted |= by_severity;
# Input: a covered host's entry. Its exceptions applied: `excepted` and `exceptions`. A host absent from $vex
# has no document; a document that does not read excepts nothing and says so.
def host_exceptions($host; $vex; $today):
  (if ($vex | type) == "object" and ($vex | has($host)) then {present: true, doc: $vex[$host]}
   else {present: false} end) as $d
  | if ($d.present | not) then
      . + {excepted: [], exceptions: {file: null, unreadable: false, statements: 0, invalid: [], nextReview: null}}
    elif ($d.doc | vex_readable | not) then
      . + {excepted: [], exceptions: {file: "\($host).openvex.json", unreadable: true, statements: null,
                                       invalid: [], nextReview: null}}
    else
      ($d.doc | vex_statements($host; $today)) as $v
      | apply_exceptions($v.statements)
      | .exceptions = {file: "\($host).openvex.json", unreadable: false, statements: ($d.doc.statements | length),
                       invalid: $v.invalid,
                       nextReview: ([.excepted[].exception | select(.kind == "later") | .reviewBy] | min)}
    end;

# One host's entry of the predicate.
def host_urgency($x; $set; $now; $host; $vex):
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
      | image_entries($c; $set; $complete.deploy) as $img
      | def image_list($l): [$img[] | select(.list == $l) | .entry];
      ([fixed_entries($c)[], kernel_entries($c)[]]
        | map(. + {reasons: reasons($set; if $complete[.action] then $maps[.action] else null end)} | select(.reasons | length > 0)
              | . + {via: (if (.reasons | index("severity")) != null and $maps[.action] != null
                           then ($maps[.action][.package] // []) else [] end)})
        | . + image_list("urgent")
        | unique_by(key) | by_severity) as $urgent
      | ($urgent | map({(key): true}) | add // {}) as $seen
      | {urgent: $urgent,
         severeNotExposed: [fixed_entries($c)[]
                            | select($complete[.action] and ((.severity | sev) >= threshold)
                                     and $maps[.action][.package] == null
                                     and (in_kev($set) | not) and ($seen[key] | not))
                            | {id, package, version, severity, tier, action}]
                            + image_list("severeNotExposed")
                           | unique_by(key) | by_severity,
         # Null for a scan made before images: nobody looked inside them.
         severeNoImageFix: (if ($c.states.deployed.images | type) == "array"
                            then image_list("severeNoImageFix") | unique_by(key) | by_severity else null end),
         exposure: (if $complete.deploy and $complete.update then "known" else "unknown" end),
         exposureEntries: ($c.states.deployed.exposure | exposure_entries),
         images: images_summary($c),
         exploitedNoFix: [($c.states.deployed.cves | entries)[]
                           | select(in_kev($set) and ($seen[key] | not))
                           | {id, package, version, severity}]
                          + [image_list("exploitedNoFix")[] | select($seen[key] | not)]
                         | unique_by(key) | by_severity}
      # The lists are final here: exceptions move entries out of them, after $seen served.
      | host_exceptions($host; $vex; $now[0:10])
    end;

def urgency($kev; $now; $repo; $vex):
  (($kev.ids // []) | lookup) as $set
  | {repository: $repo, generatedAt: $now,
     rule: {severity: threshold, exposure: true,
            kev: (if $kev == null then null
                  else {catalogVersion: $kev.catalogVersion, count: ($kev.ids | length)} end)},
     # A host without record is kept when it has a record file that does not read.
     hosts: (.hosts | with_entries(select(.value.record != null or .value.recorded == true)
                                   | .key as $h | .value |= host_urgency(.; $set; $now; $h; $vex)))};
def urgency($kev; $now; $repo): urgency($kev; $now; $repo; {});

# Why one host of the predicate is unknown (coverage, an unknown comparison, unreadable exceptions), else null.
def host_unknown:
  if .coverage != "covered" then (.coverage // "unknown")
  elif (.unknown | length) > 0 then "comparison unknown"
  elif (.exceptions | type) == "object" and .exceptions.unreadable == true then "exceptions unreadable"
  else null end;

# Exit class of the predicate: 10 urgent, 11 something unknown (exceptions unreadable included), else 0.
# $host "" looks at the fleet.
def exit_class($host):
  [.hosts | to_entries[] | select($host == "" or .key == $host) | .value] as $hs
  | if any($hs[]; (.urgent // []) | length > 0) then 10
    elif .rule.kev == null or any($hs[]; host_unknown != null) then 11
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
# Images declared and none read (--no-images, every image failed): no figure, never 0.
def no_image_scanned:
  (.images | type) == "object" and (.images.declared | type) == "number" and .images.declared > 0
  and .images.scanned == 0;
# One per CVE and container: an image carries a CVE once, however many of its packages name it.
def no_fix_pairs: [.severeNoImageFix[] | [.image, .id]] | unique;
# The [image, id] pairs whose every entry the distribution will not fix (grype `wont-fix`, fix known): they leave the figure.
def wont_fix_groups:
  [.severeNoImageFix | group_by([.image, .id])[]
   | select(all(.[]; .fix == "wont-fix" and .fixUnknown != true)) | [.[0].image, .[0].id]];
def wont_fix_count: wont_fix_groups | length;
def no_fix_count: (no_fix_pairs | length) - wont_fix_count;
def no_fix_cell:
  if urgent_cell == "?" or .severeNoImageFix == null or (.exposure // "unknown") == "unknown"
     or no_image_scanned then "?"
  else "\(no_fix_count)" end;
# Entries in the unit of the lists: a host entry counts once, an image entry once per container and CVE.
def entry_count:
  ([.[] | select(.image == null)] | length) + ([.[] | select(.image != null) | [.image, .id]] | unique | length);
# Entries excepted; 0 for an export made before exceptions.
def excepted_count: .excepted | if type == "array" then . else [] end | entry_count;
# Entries of the four lists whose only matching statements have expired.
def expired_count:
  [(.urgent, .severeNotExposed, .severeNoImageFix, .exploitedNoFix) | if type == "array" then .[] else empty end
   | select(type == "object" and .exceptionExpired != null)]
  | entry_count;
def excepted_cell:
  if .coverage != "covered" or ((.exceptions | type) == "object" and .exceptions.unreadable == true) then "?"
  else "\(excepted_count)" + (expired_count | if . > 0 then " [\(.) expired]" else "" end) end;
# Images of the deployed state not scanned; `images` is an object, or the count of an older export.
def images_marker:
  (if (.images | type) == "number" then .images
   elif (.images | type) == "object" and (.images.declared | type) == "number" and (.images.scanned | type) == "number"
   then .images.declared - .images.scanned
   else 0 end) as $n
  | if $n == 1 then " [1 image not scanned]" elif $n > 0 then " [\($n) images not scanned]" else "" end;
