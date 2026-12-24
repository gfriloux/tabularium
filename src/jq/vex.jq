# OpenVEX statements of one host: the two gestures (not_affected, later) read
# and validated, and the match of a statement with an entry of the urgency rule.

# IRI of a host's own entries, or of one of its containers.
def vex_product($host; $container):
  "https://github.com/gfriloux/tabularium/products/host/" + $host
  + (if $container == null then "" else "/container/" + $container end);

# IRI of a package, by name alone.
def vex_package($name): "pkg:generic/" + $name;

# Is the input an OpenVEX document whose statements can be read?
def vex_readable:
  type == "object"
  and (.["@context"] | type == "string" and startswith("https://openvex.dev/ns"))
  and (.statements | type == "array");

# Input: a readable document. Its statements of the two gestures, read, and the
# ones that except nothing, with their index and why. Never throws. A statement's
# `targets` are its products, one each: {place, packages} ([]: every package).
def vex_statements($host; $today):
  def labels: ["component_not_present", "vulnerable_code_not_present",
               "vulnerable_code_not_in_execute_path",
               "vulnerable_code_cannot_be_controlled_by_adversary",
               "inline_mitigations_already_exist"];
  def real_date:
    try ((. + "T00:00:00Z" | fromdateiso8601 | todate)[0:10] == .) catch false;
  def iri: type == "object" and (.["@id"] | type == "string");
  # Input: a product. The container it names ([null]: the host), [] when it is not one of this host's.
  # The IRI is vex_product's, spelled out: jq 1.8.2 aborts when a top-level function of a module reached only
  # through another module (status.jq → urgency → vex) calls another top-level function of its own.
  def place:
    ("https://github.com/gfriloux/tabularium/products/host/" + $host) as $h
    | .["@id"] as $id
    | if $id == $h then [null]
      elif ($id | startswith($h + "/container/")) and ($id | length) > ($h + "/container/" | length)
      then [$id[($h + "/container/" | length):]]
      else [] end;
  # Input: a subcomponent. The package it names, [] when it is not one.
  def package:
    if iri and (.["@id"] | startswith("pkg:generic/")) and (.["@id"] | length) > 12
    then [.["@id"][12:]] else [] end;
  def subcomponents: .subcomponents | if . == null then [] else . end;
  . as $doc
  | ($doc.timestamp | if type == "string" and . != "" then . else "" end) as $doc_ts
  | def judge($s):
      if ($s | type) != "object" then {invalid: {vulnerability: null, why: "unknown status"}}
      elif $s.status == "affected" or $s.status == "fixed" then {ignored: true}
      elif ($s.vulnerability | if type == "object" then .name else null end | type) != "string" then {invalid: {vulnerability: null, why: "no vulnerability name"}}
      else
        $s.vulnerability.name as $id
        | ($s.status_notes | if type == "string" then . else null end) as $notes
        | ($notes | if . == null then null
                    else (capture("\\Areview by (?<d>[0-9]{4}-[0-9]{2}-[0-9]{2}): (?<r>.+)") // null)
                    end) as $m
        | ($m | if . == null then null
                else {d: .d, r: (.r | sub("^\\s+"; "") | sub("\\s+$"; ""))}
                     | if .r != "" and (.d | real_date) then . else null end end) as $later
        | (if $s.status == "not_affected" then
             if ($s.justification | type) != "string" or (labels | index([$s.justification])) == null then "unknown justification" else null end
           elif $s.status == "under_investigation" then
             if $later == null then "no review date" else null end
           else "unknown status" end) as $why
        | ($s.products) as $products
        | (if ($products | type) == "array" and ($products | length) > 0 and all($products[]; iri)
              and all($products[]; (place | length) == 1)
           then null else "unknown product" end) as $why_product
        | (if $why_product == null
              and any($products[]; (.subcomponents | . != null and type != "array")
                                    or any(subcomponents[]; (package | length) == 0))
           then "unknown package" else null end) as $why_package
        | if ($why // $why_product // $why_package) != null
          then {invalid: {vulnerability: $id, why: ($why // $why_product // $why_package)}}
          else
            {ok: {id: $id,
                  kind: (if $s.status == "not_affected" then "not_affected" else "later" end),
                  justification: (if $s.status == "not_affected" then $s.justification else null end),
                  reason: (if $s.status == "not_affected" then $notes else $later.r end),
                  reviewBy: (if $s.status == "not_affected" then null else $later.d end),
                  expired: ($s.status == "under_investigation" and $today > $later.d),
                  timestamp: ($s.timestamp | if type == "string" and . != "" then . else $doc_ts end),
                  places: ([$products[] | place[0]] | unique),
                  targets: [$products[] | {place: place[0], packages: ([subcomponents[] | package[0]] | unique)}]}}
          end
      end;
  [.statements | to_entries[] | {index: .key} + judge(.value)] as $judged
  | {statements: [$judged[] | select(.ok) | {index} + .ok],
     invalid: [$judged[] | select(.invalid) | {index} + .invalid]};

# Input: an entry {id, package, image?}. Does the statement $s concern it? Per product (a target): its place,
# and one of its own packages ([]: every package of that place).
def vex_match($s):
  . as $e
  | .id == $s.id
  and any($s.targets[]; .place == ($e.image // null) and (.packages == [] or any(.packages[]; . == $e.package)));
