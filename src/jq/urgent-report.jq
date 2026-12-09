# What `tabularium urgent` prints. Input: the urgency predicate. Run as:
# jq -r -L <src/jq> --arg host <name or ""> -f urgent-report.jq
include "urgency";
include "text";

# Columns padded to their widest cell.
def table: map(map(clean)) | (transpose | map(map(length) | max + 2)) as $w
  | .[] | [range(length) as $i
      | if $i == length - 1 then .[$i] else .[$i] + " " * ($w[$i] - (.[$i] | length)) end]
  | join("");
def severity_text: if (.severity | sev) == null then "-" else (.severity | clean) end;
def entry_text: "\(severity_text)  \(.id | clean)  \(.package | clean) \(.version | clean)";

(.rule.kev != null) as $known
| (if .rule.kev == null then "KEV catalogue: unavailable"
   else "KEV catalogue: \(.rule.kev.catalogVersion | clean)" end) as $kev_line
| if $host == "" then
    ([["host", "urgent", "exploited, no fix", "scanned"]]
      + [.hosts | keys[] as $k | {key: $k, value: .[$k]}
          | [.key, (.value | urgent_cell), (.value | exploited_cell($known)), (.value | scan_cell)]]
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
         ($h.urgent[] | "  \(entry_text)  \(.action | clean)  \(.reasons | map(clean) | join(", "))"),
         (if ($h.unknown | length) > 0 then "  unknown: \($h.unknown | map(clean) | join(", "))" else empty end),
         (if $known then
            "exploited, no fix (\($h.exploitedNoFix | length)):",
            ($h.exploitedNoFix[] | "  \(entry_text)  KEV")
          else "exploited, no fix: ? (no KEV catalogue)" end)
       end),
      "",
      $kev_line
  end
