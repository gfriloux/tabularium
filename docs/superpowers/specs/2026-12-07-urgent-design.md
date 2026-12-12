# Urgent updates — design

Status: approved by the owner, 2026-12-07 (builder check done). Parent: `docs/design.md` (vulnerabilities, after
lot 4 and the views). First of three pieces agreed with the owner:

| # | Piece | Design |
|---|---|---|
| 1 | The urgency rule and its signal | this document |
| 2 | Exceptions: "not us", "does not affect us" (OpenVEX), "seen, later" | to come |
| 3 | `update` state simulating an update of every input | to come |

## Intent

The owner looks at the CVEs for one reason: **to know whether an update is
urgent**. Four scanned hosts show 535 distinct CVEs, plus 1879 on the kernel.
That is an inventory, not an answer.

An update is urgent only for what an action fixes: deploying `main`, or
updating the inputs then deploying. A serious CVE that no action removes is
not an "urgent update"; it is something else to know.

## Goals

1. `tabularium urgent`: one table of the fleet that says, per host, how many
   CVEs make an update urgent, and exits with a code that says so.
2. `tabularium urgent <host>`: the list behind the figure.
3. The same figure in `tabularium status` and on the site, computed once.
4. Recomputed in seconds, without `nix` and without rescanning.

## Non-goals

- Exceptions and snoozing (piece 2). The export leaves room for them.
- Updating every input in the `update` state (piece 3).
- Scheduling and notifications. The exit code is what a scheduler will use.
- EPSS, a configurable threshold, telling which input brings a fix.

## Anti-goals

- **`0` for something unknown.** A host without usable scan, or with a stale
  one, shows `?`.
- **Hiding an exploited CVE because nothing fixes it.** It has its own line.
- **A figure computed on another scan than the one shown.** Views show
  `stale` when the urgency export does not match the host's usable scan.
- **Sending anything about the fleet.** The only network access is the
  download of a public catalogue.
- **A second implementation of the rule.** Views read the export.

## The rule (owner: "B")

For a host whose usable scan is current (same rule as `status`):

| Class | Definition |
|---|---|
| Candidate | an entry of `comparisons.deploy.fixed` or `comparisons.update.fixed` (solid, triage, patch), with its action: `deploy` or `update` |
| Urgent | a candidate with severity ≥ 9.0, or whose id is in the KEV catalogue |
| Urgent, kernel | a `linux` entry of a state that the next state no longer has, and whose id is in KEV. Severity alone never makes a kernel entry urgent (owner accepted: 31 per host otherwise, on a matching known to be noisy) |
| Exploited, no fix | an entry of the deployed state, kernel included, whose id is in KEV and that is not urgent |

- Entries are keyed by `(id, package)`. The two `fixed` sets are disjoint by
  construction (`deploy`: in deployed, not in `main`; `update`: in `main`,
  not in `update`), so an entry has one action and counts once.
- Kernel entries follow the same two steps: deployed → `main` gives action
  `deploy`, `main` → `update` gives `update`, each only when both states are
  scanned.
- KEV matches ids starting with `CVE-`, exactly. Other ids are never in KEV.
- `uncertain` entries are not candidates.
- An entry without numeric severity is urgent only through KEV.
- The threshold is a constant, 9.0.

Measured on the owner's fleet (2026-12-06, KEV 2026.12.04): 7 to 10 urgent
per host, all through `update`; 1 exploited without fix on each host.

## KEV catalogue

| Topic | Decision |
|---|---|
| Source | CISA Known Exploited Vulnerabilities, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| Fetched by | `tabularium urgent`, with `curl`, when the cached copy is older than 24 h |
| Cache | `$TABULARIUM_STORE/.kev/catalogue.json` (a dot directory: not a repository for the site) |
| Offline or fetch error | the cached copy is used, its `catalogVersion` printed; a warning on stderr |
| No copy at all | the KEV rule is not applied; the output says `KEV catalogue: unavailable`; the export records it; the exit code is at least "cannot tell" |

## Approaches

| | A. In the views | B. At scan time | C. A command writing an export |
|---|---|---|---|
| Where the rule lives | twice: jq for `status`, Rust for the site | in `tabularium cve` | once, in `tabularium urgent` |
| New threshold, fresh KEV, an exception | immediate | a rescan, minutes per host | rerun, seconds |
| Risk | two implementations drifting | a signal frozen at scan time | one more export |

**Owner picked C.** One rule, cheap to recompute, and the exceptions of
piece 2 plug in without rescanning.

## `tabularium urgent [<host>]`

Reads the usable `cve` export of each recorded host of the repository
(`usable_cve`, as it is) and the KEV catalogue. With or without `<host>`,
it computes every host and writes the whole export; `<host>` only chooses
what is printed and what the exit code is about. An unknown host: exit 1,
`no deployment recorded for <host>`, as `status`. Writes
`$TABULARIUM_STORE/<repo>/urgency/<YYYYMMDDTHHMMSSZ>.json`, an in-toto
statement like the other exports, predicate type
`https://github.com/gfriloux/tabularium/predicates/urgency/v0.1`.

```text
$ tabularium urgent
host         urgent  exploited, no fix  scanned
RogueLeader  7       1                  2026-12-06 14:57
clochette    9       1                  2026-12-06 09:01
exampleHost  10      1                  2026-12-06 14:24
skitarii     7       1                  2026-12-06 08:26

urgent: 4 hosts (tabularium urgent <host>)
KEV catalogue: 2026.12.04
export: /home/…/.tabularium/nixos/urgency/20261207T090000Z.json
```

| Cell | Value |
|---|---|
| `urgent` | the count; `?` when the host is not covered; `N [update unknown]` or `N [deploy unknown]` when that comparison is `unavailable`; a `[degraded]` suffix as in `status` |
| `exploited, no fix` | the count; `?` when the deployed state is not scanned or KEV is unavailable |
| `scanned` | date of the scan used, `never`, or `stale scan`; a `[N d old]` suffix when older than 7 days |

With `<host>`: the header facts, then two lists.

```text
skitarii
  scanned  2026-12-06 08:26

urgent (7):
  9.8  CVE-…  openssl 3.5.9   update   severity
  7.5  CVE-…  bind 9.20.11    update   KEV
  …
exploited, no fix (1):
  8.8  CVE-…  libfoo 1.2      KEV
```

Sorted by severity, high first, then id. Reasons: `severity`, `KEV`,
`severity, KEV`.

| Exit | Meaning |
|---|---|
| 0 | nothing urgent, every host covered with both comparisons, KEV known |
| 10 | something urgent |
| 11 | nothing urgent found, but it cannot be told for sure: a host not covered (never scanned, stale scan, deployed state not scanned), a comparison unavailable, or no KEV catalogue. `degraded` alone does not give 11 |
| 1 | no record, or another error |
| 64 | usage |

10 wins over 11: something urgent by severity is 10 even without KEV.
10 and 11 are not 1, so that a scheduler does not take a crash for an alert.
With `<host>`, the code is about that host.

## Export

```json
{"rule": {"severity": 9.0, "kev": {"catalogVersion": "2026.12.04", "count": 1814}},
 "generatedAt": "…", "repository": "nixos",
 "hosts": {"skitarii": {
   "scan": "2026-12-06T08:26:13Z",
   "coverage": "covered",
   "unknown": [],
   "urgent": [{"id": "…", "package": "…", "version": "…", "severity": "9.8",
               "tier": "solid", "action": "update", "reasons": ["severity"]}],
   "exploitedNoFix": [{"id": "…", "package": "…", "version": "…", "severity": "8.8"}]}}}
```

- `kev` is `null` when no catalogue was available.
- `coverage`: `covered`, `stale`, `never`, or `not scanned` (deployed state
  skipped or failed). Lists are absent unless `covered`.
- `unknown`: `"deploy"` and/or `"update"` when that comparison is
  `unavailable` in the `cve` export (one of its two states is not scanned);
  the other comparison still counts. `degraded` comes from the comparison's
  status, as in `status`.
- `scan` is the `generatedAt` of the `cve` export used.

## In the views

| View | Change |
|---|---|
| `tabularium status` | a column `urgent` after `behind main`: the cell of `tabularium urgent`; `?` without urgency export or without the host in it; `outdated (tabularium urgent)` when the export's `scan` for the host is not the `generatedAt` of the host's usable scan, even if the figure would be the same |
| `tabularium status <host>` | a line `urgent  N (tabularium urgent <host>)` |
| Site, fleet page | columns `urgent` and `exploited, no fix`, same cells |
| Site, host page | at the top of the CVE section, the two lists; in the CVE tables, a marker on urgent rows |
| Site, CVE list and CVE page | a marker `urgent` or `exploited, no fix` on the entries the export names, per host. Nothing else: the site knows KEV only through the export |

The site reads the newest urgency export of each repository. It shows the
catalogue version and the date the urgency was computed.

## Constraints

- bash and jq, like `status`; the Rust crate only reads and renders.
- No `nix`. Network: the KEV download only.
- Large JSON never goes through a command-line argument.
- Unreadable exports are skipped with a warning, as elsewhere.
- Never put real fleet data in a fixture or a commit.

## Decided (owner)

| Topic | Decision |
|---|---|
| Purpose | know whether an update is urgent |
| Rule | B: severity ≥ 9, any package, fixed by an action; plus KEV whatever the score |
| What counts | only what an action fixes |
| Signal | on demand first; scheduling later |
| Approach | C |
| VEX format (piece 2) | OpenVEX |
| `update` state (piece 3) | simulates an update of every input |
| Age of a scan and exit 0 | no bound (2026-12-12): without a deployment an old scan is not a fault; the `[N d old]` suffix is enough. The real answer to new CVEs on an unchanged host is to search them from its SBOM, a later piece |

## Designer's calls (to check)

| Topic | Call | Reason |
|---|---|---|
| Kernel | urgent through KEV only | 31 per host by severity alone; the owner saw the figure |
| Exploited, no fix | its own column and list, not counted as urgent | not an update to make, but must not be hidden |
| Exit codes | 10 urgent, 11 cannot tell | distinct from an error |
| KEV cache | one for the whole store, refreshed after 24 h | the catalogue changes a few times a week |
| Scan age | a `[N d old]` suffix after 7 days, the figure is still shown | an old scan still says something; the mark says how old |
| Threshold | constant 9.0 | one rule to judge first |
| Outdated urgency export | views show `outdated (tabularium urgent)`, never the old figure | same principle as a stale scan; another word, because `stale scan` already means "redeployed since the scan" |
| `urgent <host>` | still writes the whole export | a one-host export would blank the other hosts in the views |
| Non-CVE ids | never matched to KEV | KEV lists CVE ids only |
| Unavailable comparison | figure shown with `[update unknown]` | a partial answer, said as such |

## Left to the builder

- jq layout (`src/jq/urgent.jq`), how the kernel sets are computed from the
  states, the exact column widths.
- How the fake `curl` of the tests serves the catalogue.
- Rust model and page changes; where the urgent marker sits in the tables.
- Tests: the rule row by row; KEV fresh, cached, absent; exit codes; a stale
  urgency export; parity between `status` and the site on the new column.
