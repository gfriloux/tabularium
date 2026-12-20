# What `tabularium urgent` prints. Input: the urgency predicate. Run as:
# jq -r -L <src/jq> --arg host <name or ""> -f urgent-report.jq
include "urgency";
include "exposure";
include "text";

def severity_text: if (.severity | sev) == null then "-" else (.severity | clean) end;
def via_text: if (.via // []) | length > 0 then "  via \(.via | map(clean) | join(", "))" else "" end;
def entry_text: "\(severity_text)  \(.id | clean)  \(.package | clean) \(.version | clean)";

(.rule.kev != null) as $known
| (if .rule.kev == null then "KEV catalogue: unavailable"
   else "KEV catalogue: \(.rule.kev.catalogVersion | clean)" end) as $kev_line
| if $host == "" then
    ([["host", "urgent", "severe, not exposed", "exploited, no fix", "scanned"]]
      + [.hosts | keys[] as $k | {key: $k, value: .[$k]}
          | [.key, (.value | urgent_cell), (.value | severe_cell), (.value | exploited_cell($known)),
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
         ($h.urgent[] | "  \(entry_text)  \(.action | clean)  \(.reasons | map(clean) | join(", "))\(via_text)"),
         (if ($h.unknown | length) > 0 then "  unknown: \($h.unknown | map(clean) | join(", "))" else empty end),
         (if ($h | urgent_cell) == "?" or ($h.exposure // "unknown") == "unknown" then
            (if $h.exposureEntries == null
             then "severe, not exposed: ? (exposure unknown, rescan: tabularium cve \($host | clean))"
             else "severe, not exposed: ? (exposure incomplete)" end)
          else
            "severe, not exposed (\($h.severeNotExposed | length)):",
            ($h.severeNotExposed[] | "  \(entry_text)  \(.action | clean)")
          end),
         (if $known then
            "exploited, no fix (\($h.exploitedNoFix | length)):",
            ($h.exploitedNoFix[] | "  \(entry_text)  KEV")
          else "exploited, no fix: ? (no KEV catalogue)" end),
         # "nothing exposed" only when it is known: unreadable entries are filtered out of exposureEntries.
         (if $h.exposureEntries == null then empty
          elif $h.exposureEntries == [] and $h.exposure != "known" then "exposure:"
          else {entries: $h.exposureEntries} | exposure_lines end),
         (if ($h.images | type) == "object" and ($h.images.declared | type) == "number" and $h.images.declared > 0
             and $h.images.scanned == 0
          then "containers: \($h.images.declared) images declared, not scanned" else empty end)
       end),
      "",
      $kev_line
  end
