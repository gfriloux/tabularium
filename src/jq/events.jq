include "urgency";
include "text";

# A seen state: an object with a `hosts` object and a `generatedAt` string.
def state_ok: type == "object" and (.hosts | type) == "object" and (.generatedAt | type) == "string";

# Events that are news for the worse (everything but `resolved`).
def worse: map(select(.kind != "resolved"));

# Key of an entry: [id, image, null], or [id, null, package] without image.
def ev_key: if .image != null then [.id, .image, null] else [.id, null, .package] end;

# Entries of a list sharing a key, as {key, id, image, packages, severity, expired}.
def ev_groups:
  entries | group_by(ev_key)
  | map({key: (.[0] | ev_key), id: .[0].id, image: (.[0].image // null),
         packages: ([.[].package] | unique),
         severity: (map(select(.severity != null)) | .[0].severity),
         expired: (map(select(.exceptionExpired != null)) | .[0].exceptionExpired),
         action: .[0].action, tier: .[0].tier});

def ev_keys: [ev_groups[].key] | unique;

# Keys of the severe lists whose exception expired, with the list's name in front.
def ev_expired_groups($list):
  [(.[$list] // [])[]? | select(type == "object" and .exceptionExpired != null)]
  | ev_groups | map(. + {list: $list, ekey: ([$list] + .key)});

def ev_expired_all: ev_expired_groups("severeNotExposed") + ev_expired_groups("severeNoImageFix");

# What a host's state holds for it: the three key lists (arrays of arrays, anything else read as empty) and why it was unknown.
def ev_host_state($state; $name):
  ($state.hosts[$name]? | if type == "object" then . else {} end) as $h
  | def keys_of($k): $h[$k] | if type == "array" then map(select(type == "array")) else [] end;
  {urgent: keys_of("urgent"), exploited: keys_of("exploited"), expired: keys_of("expired"),
   unknown: ($h.unknown | if type == "string" then . else null end)};

def ev_reliable($kev): .coverage == "covered" and $kev;

# A covered host with a comparison unknown: its lists may miss entries, so nothing is resolved and no key is dropped.
def ev_partial: ((.unknown // []) | length) > 0;

def ev_base($host; $kind):
  {host: $host, kind: $kind, id: (.id | clean), image: (.image | if . == null then null else clean end),
   packages: (.packages | map(clean)), severity: (.severity | if . == null then null else clean end)};

def ev_news($host; $kind; $keys; $list; $action):
  [($list | ev_groups)[] | select(.key | IN($keys[]) | not)
   | ev_base($host; $kind)
     + (if $action then {action: .action, tier: .tier} else {} end)
     + (if .expired != null then {expired: .expired} else {} end)];

def ev_resolved($host; $name; $keys; $list):
  ([$list | ev_groups[].key]) as $now
  | [$keys[] | select(IN($now[]) | not)
     | {host: $host, kind: "resolved", list: $name, id: (.[0] | clean),
        image: (.[1] | if . == null then null else clean end),
        packages: (if .[2] != null then [.[2] | clean] else [] end), severity: null}];

def ev_kind_rank: {unknown: 0, urgent: 1, exploited: 2, expired: 3, resolved: 4}[.kind];

def ev_sort: sort_by([ev_kind_rank, -((.severity | sev) // -1), .id, (.image // "")]);

# Events of one host.
def ev_host($name; $state; $kev):
  ev_host_state($state; $name) as $s
  | host_unknown as $why
  | (if $why != null and $s.unknown == null then [{host: $name, kind: "unknown", why: $why}] else [] end)
    + (if ev_reliable($kev) then
         (ev_news($name; "urgent"; $s.urgent; .urgent; true)
          + ev_news($name; "exploited"; $s.exploited; .exploitedNoFix; false)
          + [ev_expired_all[] | select(.ekey | IN($s.expired[]) | not)
             | {host: $name, kind: "expired", id: (.id | clean),
                image: (.image | if . == null then null else clean end),
                packages: (.packages | map(clean)), severity: (.severity | if . == null then null else clean end),
                list: .list, date: .expired}]
          + (if ev_partial then []
             else ev_resolved($name; "urgent"; $s.urgent; .urgent)
                  + ev_resolved($name; "exploitedNoFix"; $s.exploited; .exploitedNoFix) end))
       else [] end)
  | ev_sort;

# Events between a seen state and the predicate of a new `urgency` export; hosts in `keys` order.
def events($state; $new):
  (if $state | state_ok then $state else null end) as $st
  | ($new.rule.kev != null) as $kev
  | (if $kev == false and ($st == null or $st.kev != false)
     then [{host: null, kind: "unknown", why: "no KEV catalogue"}] else [] end)
    + ([$new.hosts | keys[] as $n | $new.hosts[$n] | ev_host($n; $st; $kev)] | add // []);

# One host of the next seen state: reliable lists are replaced by the new keys (joined to the state's while a
# comparison is unknown), the others carried over.
def ev_seen_host($s; $kev):
  host_unknown as $why
  | if ev_reliable($kev) then
      {urgent: (.urgent | ev_keys), exploited: (.exploitedNoFix | ev_keys),
       expired: ([ev_expired_all[].ekey] | unique), unknown: $why} as $n
      | if ev_partial
        then {urgent: ($s.urgent + $n.urgent | unique), exploited: ($s.exploited + $n.exploited | unique),
              expired: ($s.expired + $n.expired | unique), unknown: $why}
        else $n end
    else {urgent: $s.urgent, exploited: $s.exploited, expired: $s.expired, unknown: $why} end;

# The next seen state, from the previous one, the new predicate and the export's file name.
def seen($state; $new; $export):
  (if $state | state_ok then $state else null end) as $st
  | ($new.rule.kev != null) as $kev
  | {export: $export, generatedAt: $new.generatedAt, kev: $kev,
     hosts: ([$new.hosts | keys[] as $n | {key: $n, value: ($new.hosts[$n] | ev_seen_host(ev_host_state($st; $n); $kev))}] | from_entries)};

# The next seen state after `urgent <host>`: only $host's entry and `kev` come from $new, the rest of a usable state
# stays (its other hosts were not shown); without one, the whole state as `seen`.
def seen_host($state; $new; $export; $host):
  if ($state | state_ok) and ($new.hosts | has($host)) then
    ($new.rule.kev != null) as $kev
    | $state + {kev: $kev, hosts: ($state.hosts + {($host): ($new.hosts[$host] | ev_seen_host(ev_host_state($state; $host); $kev))})}
  else seen($state; $new; $export) end;

# Where an event happens: the container and its packages, or the packages alone.
def ev_where: (.packages | join(", ")) as $p
  | if .image != null then (if $p == "" then .image else "\(.image): \($p)" end) else $p end;

# The kind of an event as the terminal names it (a resolved event names its list).
def ev_label: if .kind == "resolved" then (if .list == "exploitedNoFix" then "exploited" else .list end) else .kind end;

# The report's name of a list of the predicate.
def ev_list_name: {severeNotExposed: "severe, not exposed", severeNoImageFix: "severe, no image fix"}[.] // .;

# One event as a terminal line, without indentation nor host.
def event_line:
  (({resolved: "-", unknown: "?"}[.kind] // "+")) as $mark
  | ((ev_label | clean) | . + " " * (9 - length)) as $label
  | (if .kind == "unknown" then "\(.why | clean)"
     elif .kind == "resolved" then "\(.id)  \(ev_where)"
     elif .kind == "expired" then "\(.id)  \(ev_where)  (\(.date | clean), \(.list | ev_list_name))"
     else ((if .severity != null then "\(.severity)  " else "" end) + "\(.id)  \(ev_where)"
           + (if .kind == "urgent" and .action != null then "  \(.action | clean)" else "" end)
           + (if .expired != null then "  exception expired \(.expired | clean)" else "" end)) end) as $rest
  | "\($mark) \($label)  \($rest)";

# One line per event, the hosts padded to the longest one; the event without host has no host column.
def ev_lines($es):
  ([$es[] | .host | select(. != null) | clean | length] | max // 0) as $w
  | $es[] | "  \(if .host == null then "" else (.host | clean) + " " * ($w - (.host | clean | length)) + "  " end)\(event_line)";

# The date of a seen state as the terminal and the messages say it (UTC, to the minute).
def ev_since: (.generatedAt | clean) as $g | "\($g[0:10]) \($g[11:16])";

# The lines `urgent` prints about changes: a header with the seen state's date, one line per event (of $host, or all
# when it is empty; the event without host always), or nothing without a usable state.
def since_lines($state; $events; $host):
  if ($state | state_ok) | not then empty
  else
    [$events[] | select($host == "" or .host == null or .host == $host)] as $es
    | "since \($state | ev_since)" as $head
    | if ($es | length) == 0 then "\($head): no change"
      else "\($head):", ev_lines($es)
      end
  end;

# An event with every text field through `clean` (null stays null, absent stays absent).
def ev_clean_fields:
  reduce ("host", "why", "expired", "date", "action", "tier", "list") as $k (.; if .[$k] != null then .[$k] |= clean else . end);

# What a channel receives: null when nothing got worse between $state and $new, else the payload of $detail
# ("none": a count; "full": the repository, the events and their lines).
def payload($state; $new; $detail):
  (events($state; $new) | worse) as $w
  | if ($w | length) == 0 then null
    else
      ($w | map(.host) | unique | length) as $n
      | (if $n == 1 then "1 host" else "\($n) hosts" end) as $count
      | if $detail == "full" then
          ($state | state_ok) as $ok
          | {source: "tabularium", detail: "full",
             text: ((["tabularium: \($new.repository // "" | clean)" + (if $ok then ", since \($state | ev_since)" else "" end) + ":"]
                     + [ev_lines($w)]) | join("\n")),
             hosts: $n, repository: ($new.repository // "" | clean), generatedAt: $new.generatedAt,
             since: (if $ok then $state.generatedAt | clean else null end),
             events: ($w | map(ev_clean_fields))}
        else
          {source: "tabularium", detail: "none", text: "tabularium: news on \($count). Run: tabularium urgent", hosts: $n}
        end
    end;

# Fields each type of channel may carry, besides the common ones.
def notify_fields: {mail: ["to", "from"], webhook: ["url", "urlFile"], command: ["command"]};

# A mail address: one word, no control character, space or comma (it ends up in a header).
def notify_addr: type == "string" and test("\\A[^[:cntrl:][:space:],]+\\z");

# Why a channel is invalid, or null; $i is its position (0-based) in the file.
def notify_channel_error($i):
  (if type == "object" and (.name | type) == "string" and (.name | test("\\A[A-Za-z0-9][A-Za-z0-9._-]*\\z"))
   then "channel \(.name)" else "channel \($i + 1)" end) as $c
  | if type != "object" then "\($c): not an object"
    elif (.name | type) != "string" or (.name | test("\\A[A-Za-z0-9][A-Za-z0-9._-]*\\z") | not) then "\($c): name missing or invalid"
    elif (notify_fields[.type]? // null) == null then "\($c): unknown type"
    elif ((keys - ["name", "type", "detail"] - notify_fields[.type]) | length) > 0 then "\($c): unknown field"
    elif has("detail") and (.detail != "none" and .detail != "full") then "\($c): detail must be none or full"
    elif .type == "mail" and (((.to | type) != "array") or (.to | length) == 0 or (.to | all(notify_addr) | not)) then "\($c): to must be a non-empty array of addresses"
    elif .type == "mail" and has("from") and (.from | notify_addr | not) then "\($c): from is not an address"
    elif .type == "webhook" and has("url") and has("urlFile") then "\($c): url and urlFile"
    elif .type == "webhook" and (has("url") or has("urlFile") | not) then "\($c): url or urlFile needed"
    elif .type == "webhook" and has("url") and ((.url | type) != "string" or (.url | test("\\Ahttps?://[^[:cntrl:][:space:]\"\\\\]+\\z") | not)) then "\($c): url must be http or https"
    elif .type == "webhook" and has("urlFile") and ((.urlFile | type) != "string" or .urlFile == "") then "\($c): urlFile must be a path"
    elif .type == "command" and (((.command | type) != "array") or (.command | length) == 0 or (.command | all(type == "string" and (test("[[:cntrl:]]") | not)) | not)) then "\($c): command must be a non-empty array of strings without control characters"
    else null end;

# The channels of a parsed notify.json with defaults filled, or {error: <why>}; the why never holds a URL.
def notify_config:
  if type != "object" or (keys - ["channels"] | length) > 0 or (.channels | type) != "array" then {error: "channels must be an array, alone in an object"}
  else
    .channels as $ch
    | ([range(0; $ch | length) as $i | ($ch[$i] | notify_channel_error($i)) | select(. != null)] | first // null) as $e
    | if $e != null then {error: $e}
      else
        ([$ch[].name] | group_by(.) | map(select(length > 1)) | first // null) as $d
        | if $d != null then {error: "channel \($d[0]): name used twice"}
          else {channels: ($ch | map({detail: "none"} + .))} end
      end
  end;

# What `tabularium notify --test` sends.
def test_payload: {source: "tabularium", detail: "none", text: "tabularium: test message", test: true};
