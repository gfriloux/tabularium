# Exposure in the urgency rule — design

Status: draft, to be approved by the owner. Parent:
`docs/superpowers/specs/2026-12-07-urgent-design.md`. It replaces the order
of the pieces that document announced:

| # | Piece | Design |
|---|---|---|
| A | Exposure in the urgency rule | this document |
| B | Scan the container images the configuration declares | to come |
| C | Exceptions on one CVE (OpenVEX, "seen, later") | to come |

## Intent

The owner sorts CVEs by a question the rule does not ask: **can an attacker
reach the software?** A remote code execution in a reverse proxy open to the
world is a catastrophe. The same score on `curl`, run by hand by someone
already on the machine, is not.

No CVE database holds that. CVSS scores the worst use of a software (the six
`curl` entries of the owner's fleet are "network, no privileges, no user
interaction"). The difference is in the fleet: what listens, and to whom.

tabularium must serve other fleets than the owner's (a professional use is
hoped for). Exposure is a general notion: it holds for a native NixOS service
today and for a container later (piece B).

## Goals

1. A CVE is urgent because of its severity only when the package is exposed
   on that host.
2. Exposure is deduced from the configuration and corrected by the owner,
   each correction carrying a reason.
3. What the rule no longer calls urgent stays visible, with its count.
4. A host whose configuration declares container images says so, with their
   number, as long as they are not scanned.
5. Piece B plugs containers into the same notion without redoing it.

## Non-goals

- Scanning container images (piece B).
- Exceptions on one CVE, snoozing (piece C).
- Levels of exposure (internet, private network). Exposed or not.
- Reading ports, firewall rules or listening sockets.
- EPSS.

## Anti-goals

- **A service nobody declared counted as not exposed.** The default errs
  towards too many alerts.
- **A shorter list that hides.** A severe CVE on a package that is not
  exposed is counted and listed apart, never dropped.
- **A reassuring `0` on a host whose exposed software is not looked at.**
  Hence goal 4.
- **A correction without a reason.**
- **A second implementation of the rule.** Still `src/jq/urgency.jq` only.

## Decided with the owner

| Topic | Decision |
|---|---|
| Order | A, then B, then C |
| How exposure is known | deduced, then corrected by the owner with a reason |
| Default | the package of an enabled service is exposed; an installed tool is not |
| Where corrections live | in the NixOS configuration, next to the service, through a module tabularium provides |
| Dependencies | the runtime dependencies of an exposed service are exposed, "via" that service |
| Exceptions on one CVE (piece C) | stay in the store, never in a repository |
| Which commit's corrections apply | `main`'s, for every state (owner, 2026-12-17): a correction describes the fleet as the owner knows it today. It applies after a commit and `tabularium cve <host>`, without a deploy |

## Approaches

How tabularium learns that a package is exposed:

| | 1. Declared | 2. Deduced | 3. Deduced, corrected |
|---|---|---|---|
| Source | a list the owner keeps | the configuration alone | the configuration, plus corrections |
| A new service, forgotten | not exposed: silent, the dangerous way | exposed | exposed |
| What the configuration cannot say (a proxy in front, a strong authentication) | said | lost | said, as a correction |
| Cost | a file to keep in step | none | a correction when the default is wrong |

**Owner picked 3.** 1 fails silently towards "not exposed". 2 promises an
accuracy the configuration cannot give.

Where the corrections live:

| | In the NixOS configuration | A file in the repository | In the store |
|---|---|---|---|
| Next to the service | yes | no | no |
| Reviewed, shared, dated by git | yes | yes | no |
| Cost | a module to import, a commit to change | two places to keep in step | tied to one machine |

**Owner picked the NixOS configuration.**

## The module

`nixosModules.default` of this flake. It declares options and nothing else:
no package, no file, no service. Importing it must not change the toplevel
derivation (to be checked by a test or by hand).

```nix
tabularium.exposure.<name> = {
  package = pkgs.postgresql;   # optional when <name> is an enabled service
  exposed = false;
  reason = "listens on the internal network only";
};
```

| Option | Type | Rule |
|---|---|---|
| `<name>` | attribute name | the service name (`services.<name>`) when the entry corrects a deduced one; any name otherwise |
| `package` | package or null | required when `<name>` is not an enabled service with a `package` option |
| `exposed` | bool | required |
| `reason` | non-empty string | required; evaluation fails without it |

## What is exposed

For one evaluated NixOS system:

| Source | Exposed | Label |
|---|---|---|
| `services.<n>` enabled by the configuration, with a `package` option | yes | `<n>` |
| `home-manager.users.<u>.services.<n>`, same rule | yes | `<n>` |
| `services.<n>` that NixOS enables by itself | no | |
| `tabularium.exposure.<n>` with `exposed = true` | yes | `<n>` |
| `tabularium.exposure.<n>` with `exposed = false` | no, and it removes the deduced entry of the same name | `<n>` |
| `programs.<n>`, `virtualisation.<n>`, `environment.systemPackages`, home-manager packages | no | |
| The kernel | unchanged: urgent through KEV only | |

- A package is **exposed directly** when it is the package of an exposed
  entry, **exposed via `<n>`** when it is in the runtime closure of that
  package. One package can be exposed via several entries; all are named.
- A package that an entry declares not exposed is not exposed as a
  dependency either (owner, 2026-12-19, after a real scan: `curl` came out
  exposed via `tailscale`, through `iproute2` → `elfutils`). The correction
  wins over the closure; the package stays exposed as the own package of
  another exposed entry.
- The module reuses what `src/important.nix` does to read enabled services
  safely (`tryEval`, renamed options).

"Enabled by itself": every definition of `services.<n>.enable` comes from the
file that declares the option (or there is none: the option's default).
Measured on two hosts of the owner (2026-12-15): `nscd` (package `glibc`) and
`lvm` are in that case; counting them would expose `glibc` on every host.
A service enabled by another module (a web application enabling `nginx`)
is enabled by the configuration: it counts.

Known limits, to be written in the docs:

- a service whose module has no `package` option is not seen; the owner
  declares it by hand;
- what a unit adds beside its package (wrappers, plugins, `path`) is not in
  the closure.

## Where the facts come from

`tabularium cve <host>` already evaluates and realises each state. It adds,
per state:

```json
"exposure": {
  "corrections": "<commit of main the corrections were read from>",
  "entries": [
    {"name": "openssh", "package": "openssh", "version": "10.6p1",
     "exposed": true, "origin": "deduced", "reason": null,
     "closure": [{"name": "openssl", "version": "3.5.9"}, …]},
    {"name": "postgresql", "package": "postgresql", "version": "17.2",
     "exposed": false, "origin": "declared",
     "reason": "listens on the internal network only", "closure": []}
  ],
  "images": 6
}
```

| Fact | From |
|---|---|
| Deduced entries | one `nix eval` per state, as `important` today |
| Corrections (`tabularium.exposure`) | one `nix eval` of the host on `main`, applied to every state; `corrections` records that commit |
| `closure` | `nix path-info -r` on every output of the package of each exposed entry that is in the closure of the state's toplevel; names and versions parsed from the store paths, the way the scanner names its packages, so that they match the `package` and `version` of the scan entries |
| `images` | the number of `virtualisation.oci-containers.containers` of the state |

- The closure does not come from the SBOM: its dependency graph loses the
  edges of merged components (checked 2026-12-15: `openssh` → `openssl` is
  missing; fixed upstream by nikstur/bombon#243, not merged).
- A state that is `skipped` or `failed` has `exposure` null.
- A correction is applied to a state by name: `exposed = false` on `<n>`
  removes the state's deduced entry `<n>`; an entry with a `package` is
  looked up in the state by package name. The package main names may be
  absent from an older state: the entry is then listed with `closure` null
  and, when `exposed = true`, the comparison is `degraded`.
- `main` cannot be evaluated for the host, or does not import the module:
  no corrections, `corrections` null, deduced entries only.
- A correction needs a new scan to take effect. The existing
  `[main moved since scan]` marker is what tells the owner the scan
  predates `main`.
- An entry none of whose outputs is in the toplevel's closure (the module
  wraps or overrides the package): `closure` null, the entry counts as
  exposed without known dependencies, and the comparison is `degraded`.
  Nothing more is realised.
- A state that is scanned but whose exposure cannot be evaluated (a dirty
  record, a failing `nix eval`): `exposure` null, as `important` today.
- The cve predicate type stays `v0.1`; `exposure` is a new, optional field.

## The rule

For a candidate (an entry fixed by a deploy or an update, as today):

| Case | Class |
|---|---|
| In KEV | urgent, whatever the exposure (unchanged) |
| Severity ≥ 9.0 and the package is exposed in the state the action leaves (deployed for `deploy`, main for `update`) | urgent, reason `severity`, with `via` |
| Severity ≥ 9.0 and the package is not exposed | **severe, not exposed**: its own list and count |
| Kernel | unchanged |
| The scan has no `exposure` (older export) | as before this change: severity alone is urgent; the host carries `exposure: unknown` |

- "The state the action leaves": a `deploy` fix is judged on the deployed
  state's exposure, an `update` fix on main's. That is where the vulnerable
  package is.
- Matching a candidate to the exposure is by package name alone. The scan
  keeps one entry per `(id, package)`, so a host with two versions of a
  package cannot tell them apart; the name alone errs towards exposed.
- When the state an action is judged on has no `exposure`, the old rule
  applies to that action and the host carries `exposure: unknown`. The exit
  code does not change for it: the old rule hides nothing.
- `exploited, no fix` is unchanged.

## What the commands show

```text
$ tabularium urgent
host         urgent  severe, not exposed  exploited, no fix  scanned
RogueLeader  0       7                    1                  2026-12-15 09:01
skitarii     1       6                    1                  2026-12-15 09:12  [6 images not scanned]
```

```text
$ tabularium urgent skitarii
urgent (1):
  9.8  CVE-…  openssl 3.5.9   update   severity   via openssh
severe, not exposed (6):
  9.1  CVE-…  curl 8.22.0     update
exposure:
  openssh      exposed       deduced
  tailscale    exposed       deduced
  postgresql   not exposed   "listens on the internal network only"
containers: 6 images declared, not scanned
```

| View | Change |
|---|---|
| `tabularium urgent` | column `severe, not exposed`; marker `[N images not scanned]`; with `<host>`: `via`, the second list, the exposure table |
| Exit code | unchanged: 10 when something is urgent. `severe, not exposed` alone is 0. Images not scanned do not change the code |
| `tabularium status` | the `urgent` column follows the new figure; the images marker on the host line |
| `tabularium cve <host>` | prints the exposure table of the deployed state |
| Site | fleet: column `severe, not exposed`, images marker; host page: the list, the exposure table, `via` |
| Urgency export | per host: `severeNotExposed` (as `urgent`), `via` on urgent entries, `exposure` (`known`/`unknown`), `images` |

## Designer's calls (to check)

| Topic | Call | Reason |
|---|---|---|
| A correction of `main` on an older state | applied by name; a recent declaration can describe a service that was different then | the owner's call is `main`; the cost is accepted and written here |
| Exposed or not, no levels | boolean | one rule to judge first |
| `programs` and `virtualisation` not exposed by default | only `services` | they are mostly tools; the Docker daemon does not listen on the network by default |
| Images not scanned do not change the exit code | marker only | else every host with a container is 11 until piece B |
| Old scans | rule as before, `exposure: unknown` | no silent change of a figure computed on old data |
| Closure by name | parsed from store paths | the scan entries carry no store path |
| Services NixOS enables by itself | not deduced | `nscd` would expose `glibc` everywhere (measured) |
| home-manager services | deduced like system services | a user daemon listens too |
| Two versions of a package | match by name | errs towards exposed |
| `severe, not exposed` | does not make the exit code 10 | that is the point of the piece |

## Left to the builder

- Where the entries are computed (a new `src/exposure.nix` or an extension
  of `src/important.nix`), and how the module shares that code.
- How store path names are parsed so that they match the scanner's.
- jq layout, column widths, Rust model and pages.
- Fakes: how the fake `nix` serves exposure entries and closures.
- Tests: the rule row by row; a declared correction in both directions; a
  dependency exposed via two services; an old scan without `exposure`; the
  images marker; parity between `status` and the site.
- Docs: `CLAUDE.md`, and a short page on declaring exposure in a
  configuration (fish and Nix examples).
