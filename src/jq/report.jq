# Lines shared by `cve` and `status <host>`: one summary line per comparison,
# optionally the fixed CVEs by tier, then the bumps of important packages.

include "text";

def report_cve_line: "    \(.severity | if . == null then "-" else clean end)  \(.id | clean)  \(.package | clean) \(.version | clean)";

# Input: the images of a comparison. Sums over containers, then the ones that came or went.
def image_lines:
  # Never 0 for a container nobody could compare: name it.
  [.[]] as $v
  | def sum($k): [$v[][$k] | length] | add // 0;
    def names($s): [to_entries[] | select(.value.status == $s) | .key | clean];
    "  images: fixed \(sum("fixed")), new \(sum("new")), remaining \(sum("remaining"))"
    + (names("added") | if length > 0 then ", added: \(join(", "))" else "" end)
    + (names("removed") | if length > 0 then ", removed: \(join(", "))" else "" end)
    + ([names("partial"), names("not scanned")] | add | sort | if length > 0 then ", not compared: \(join(", "))" else "" end);

def comparison_lines($states; $comparisons; $detail):
  def line($label):
    if .status == "unavailable" then "\($label): unavailable (\(.why | clean))"
    else "\($label): fixed \([.fixed[] | length] | add) (solid \(.fixed.solid | length), triage \(.fixed.triage | length), patch \(.fixed.patch | length)), new \(.new.solid + .new.triage | length), remaining \(.remaining.solid + .remaining.triage | length), kernel \(.kernel.from) → \(.kernel.to)"
      + (if .status == "degraded"
         then " [degraded: \((.missingSources | map(clean)) + [(.images // {}) | to_entries[] | select(.value.status == "partial") | "image \(.key | clean)"]
                             + (.unpinned | map("image \(clean) not pinned")) | join(", "))]"
         else "" end)
    end;
  [["deploy", "deployed", "main"], ["update", "main", "update"]][]
  | . as [$c, $from, $to]
  | select($comparisons[$c])
  | $comparisons[$c]
    + {why: ([$from, $to] | map(select($states[.].status != "scanned") | "\(.): \($states[.].reason)") | join(", ")),
       # Scanned images named by a tag only, on either side of a comparison of images (cve.jq).
       unpinned: (if $comparisons[$c].images == null then []
                  else [$states[$from, $to].images | arrays[] | select(type == "object" and .status == "scanned"
                        and .pinned == false) | .name | strings] | unique end)}
  | line("\($from) → \($to)"),
    (select(.status != "unavailable")
      | (.images | select(. != null and . != {}) | image_lines),
        (if $detail then
           (("solid", "triage", "patch") as $k | (.fixed[$k] // []) | select(length > 0)
             | "  fixed, \($k):", (sort_by([-(.severity | tonumber? // 0), .id])[] | report_cve_line)),
           ((.uncertain // []) | select(length > 0) | "  uncertain:", (.[] | report_cve_line)),
           ((.images // {}) | to_entries[] | select(.value.fixed | length > 0)
             | "  fixed, image \(.key | clean):", (.value.fixed[] | report_cve_line))
         else empty end),
        (if .bumps == null then "bumps \($from) → \($to): unknown"
         elif .bumps == [] then "bumps \($from) → \($to): none"
         else "bumps \($from) → \($to):", (.bumps[] | "  \(.name | clean) \(.from | clean) → \(.to | clean)") end));

# Input: the update state. What moved with it (not when no input was taken), then what could not (0 to 2 lines; none for an older export).
def update_lines:
  select((.inputs | type) == "array")
  | (.inputs | length) as $n
  | [.inputs[] | select(.status == "moved") | .name | clean] as $moved
  | (select($n > 0) | "update: \($n) input\(if $n == 1 then "" else "s" end), "
      + (if $moved == [] then "none moved" else "\($moved | length) moved (\($moved | join(", ")))" end)),
    ([(.inputs[] | select(.status == "unavailable") | "\(.name | clean) (upstream unavailable)"),
      (.inputs[] | select(.status == "kept") | "\(.name | clean) (kept)"),
      ((.inputsSkipped // [])[] | "\(.name | clean) (\(.reason | clean))")]
     | select(length > 0) | "update: not moved: \(join(", "))"),
    (select(.fallback == "nixpkgs") | "update: all inputs failed (build), nixpkgs only");
