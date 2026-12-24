# What `tabularium urgent` prints. Input: the urgency predicate. Run as:
# jq -r -L <src/jq> --arg host <name or ""> -f urgent-report.jq
include "urgency";
include "exposure";
include "text";

def severity_text: if (.severity | sev) == null then "-" else (.severity | clean) end;
def via_text: if (.via // []) | length > 0 then "  via \(.via | map(clean) | join(", "))" else "" end;
def entry_text: "\(severity_text)  \(.id | clean)  \(if .image != null then "\(.image | clean): " else "" end)\(.package | clean) \(.version | clean)";
def fix_text: if .fixUnknown == true then "fix unknown" elif .fix == "wont-fix" then "will not fix"
              elif .fix == "fixed" then "fix upstream" else "no fix known" end;
# The end of a line whose entry only has expired exceptions.
def expired_text: if .exceptionExpired != null then "  [exception expired \(.exceptionExpired | clean)]" else "" end;
# The `severe, no image fix` list: per container (by name) a count line, then one line per CVE
# with its packages; the fix is said once when they agree, per package otherwise. The CVEs the
# distribution will not fix (`wont_fix_groups`) are counted apart and listed only when an exception on them expired.
def no_fix_lines:
  def state: map(fix_text) | if index("fix unknown") != null then "fix unknown"
                             elif index("fix upstream") != null then "fix upstream" else "no fix known" end;
  ({severeNoImageFix: .} | wont_fix_groups) as $wont
  | group_by(.image)[]
  | (reduce .[] as $e ({order: [], by: {}};
       if .by[$e.id] == null then .order += [$e.id] else . end | .by[$e.id] += [$e])
     | [.order[] as $id | .by[$id]]) as $all
  | ($all | map(select(([.[0].image, .[0].id] | IN($wont[])) | not))) as $cves
  | ($all | length - ($cves | length)) as $w
  | ($all | map(select((([.[0].image, .[0].id] | IN($wont[])) | not) or any(.[]; .exceptionExpired != null)))) as $shown
  | ($cves | map(state)) as $states
  | (["fix upstream", "no fix known", "fix unknown"]
       | map(. as $s | ($states | map(select(. == $s)) | length) | select(. > 0) | "\($s) \(.)")
       | join(", ")) as $counted
  | "  \($all[0][0].image | clean): \($cves | length) (\($counted)"
      + (if $w > 0 then (if $counted == "" then "" else "; " end) + "\($w) will not fix" else "" end) + ")",
    ($shown[]
     | (map(fix_text) | unique | length == 1) as $same
     | "    \(.[0] | severity_text)  \(.[0].id | clean)  "
       + (map("\(.package | clean) \(.version | clean)" + (if $same then "" else " (\(fix_text))" end)) | join(", "))
       + (if $same then "  \(.[0] | fix_text)" else "" end)
       + ([.[] | select(.exceptionExpired != null)] | if length > 0 then first | expired_text else "" end));
# What an exception says: the gesture, then the reason when there is one.
def exception_text:
  (if .kind == "not_affected" then "not affected (\(.justification | clean))" else "later until \(.reviewBy | clean)" end)
  + (if (.reason | type) == "string" and .reason != "" then "  \(.reason | clean)" else "" end);
# The `excepted` lines, in the export's order: one per CVE and place; the packages of one container
# under the same exception are joined, a different exception gets its own line.
def excepted_lines:
  reduce .[] as $e ({order: [], by: {}};
    ([$e.id, $e.image, $e.exception] + (if $e.image == null then [$e.package, $e.version] else [] end) | tojson) as $k
    | if $e.image == null then .order += [$k] | .by[$k] = [$e]
      else (if .by[$k] == null then .order += [$k] else . end) | .by[$k] += [$e] end)
  | .by as $by | .order[] | $by[.]
  | "  \(.[0] | severity_text)  \(.[0].id | clean)  "
    + (if .[0].image != null then "\(.[0].image | clean): " else "" end)
    + (map("\(.package | clean) \(.version | clean)") | join(", "))
    + "  \(.[0].exception | exception_text)";
# The containers line, then the ones of main only; nothing when no container is declared.
def containers_lines:
  if (.images | type) == "object" and (.images.declared | type) == "number" and .images.declared > 0 then
    .images as $i
    | ($i.declared - $i.scanned) as $u
    | "containers: \($i.declared) images, \($i.scanned) scanned"
      + (if $u > 0 then ", \($u) not scanned" else "" end)
      + (if $u > 0 and ($i.notScanned | length) > 0
         then " (\($i.notScanned | map("\(.name | clean): \(.reason | clean)") | join(", ")))" else "" end),
      ($i.mainNotScanned[] | "  main: \(.name | clean): \(.reason | clean)")
  else empty end;

(.rule.kev != null) as $known
| (if .rule.kev == null then "KEV catalogue: unavailable"
   else "KEV catalogue: \(.rule.kev.catalogVersion | clean)" end) as $kev_line
| if $host == "" then
    ([["host", "urgent", "severe, not exposed", "severe, no image fix", "exploited, no fix", "excepted", "scanned"]]
      + [.hosts | keys[] as $k | {key: $k, value: .[$k]}
          | [.key, (.value | urgent_cell), (.value | severe_cell), (.value | no_fix_cell), (.value | exploited_cell($known)),
             (.value | excepted_cell),
             (.value | scan_cell) + (.value | images_marker)]]
      | table),
    "",
    ([.hosts[] | select((.urgent // []) | length > 0)] | length) as $n
    | (if $n == 0 then "urgent: none"
       else "urgent: \($n) host\(if $n == 1 then "" else "s" end) (tabularium urgent <host>)" end),
    $kev_line
  else
    .hosts[$host] as $h
    | ($host | clean),
      "  scanned  \($h | scan_cell | clean)",
      "",
      (if $h.coverage != "covered" then "urgent: ? (\($h.coverage | clean))"
       else
         "urgent (\($h.urgent | length)):",
         ($h.urgent[] | "  \(entry_text)  \(.action | clean)  \(.reasons | map(clean) | join(", "))\(via_text)\(expired_text)"),
         (if ($h.unknown | length) > 0 then "  unknown: \($h.unknown | map(clean) | join(", "))" else empty end),
         (if ($h | urgent_cell) == "?" or ($h.exposure // "unknown") == "unknown" then
            (if $h.exposureEntries == null
             then "severe, not exposed: ? (exposure unknown, rescan: tabularium cve \($host | clean))"
             else "severe, not exposed: ? (exposure incomplete)" end)
          else
            "severe, not exposed (\($h.severeNotExposed | length)):",
            ($h.severeNotExposed[] | "  \(entry_text)  \(.action | clean)\(expired_text)")
          end),
         (if $h | no_fix_cell == "?" then
            (if $h.severeNoImageFix == null
             then "severe, no image fix: ? (images not scanned, rescan: tabularium cve \($host | clean))"
             elif $h | no_image_scanned then "severe, no image fix: ? (no image scanned)"
             else "severe, no image fix: ? (exposure unknown)" end)
          else
            "severe, no image fix (\($h | no_fix_count)\(if ($h | wont_fix_count) > 0 then "; \($h | wont_fix_count) the distribution will not fix" else "" end)):",
            ($h.severeNoImageFix | no_fix_lines)
          end),
         (if $known then
            "exploited, no fix (\($h.exploitedNoFix | length)):",
            ($h.exploitedNoFix[] | "  \(entry_text)  KEV\(if .fixUnknown == true then "  fix unknown" else "" end)\(expired_text)")
          else "exploited, no fix: ? (no KEV catalogue)" end),
         (if ($h.exceptions.unreadable // false) then "excepted: ? (exceptions unreadable)"
          else
            "excepted (\($h | excepted_count)):",
            (($h.excepted // []) | excepted_lines),
            (($h.exceptions.invalid // [])[] | "exceptions: statement \(.index) invalid (\(.why | clean))"
               + (if .vulnerability != null then " \(.vulnerability | clean)" else "" end))
          end),
         # "nothing exposed" only when it is known: unreadable entries are filtered out of exposureEntries.
         (if $h.exposureEntries == null then empty
          elif $h.exposureEntries == [] and $h.exposure != "known" then "exposure:"
          else {entries: $h.exposureEntries} | exposure_lines end),
         ($h | containers_lines)
       end),
      "",
      $kev_line
  end
