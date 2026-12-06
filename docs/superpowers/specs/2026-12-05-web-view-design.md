# Web view of the store — design

Status: approved by the owner, 2026-12-05 (builder check done). Parent: `docs/design.md` (viewer, after the CLI
view). Mockups accepted by the owner: `.superpowers/brainstorm/` (not
committed), described below.

## Intent

tabularium prefigures a company use (owner). The person in charge of a fleet
asks: over all our NixOS repositories, where does each host stand?

The CLI view answers for one repository, in a terminal. The web view answers
for **every repository of a store**, and adds what a terminal does poorly:
sorting and filtering hundreds of CVEs, reading across hosts, and searching
the SBOMs.

Three uses of the SBOM, in the owner's words:

| Use | What the view offers |
|---|---|
| Complete inventory | per host, every component with version and licence |
| Impact search when a CVE comes out | which hosts have package X, over every host and repository |
| Legal request | the CycloneDX file of a host at a deployment, as produced |

Later, a second project: the CLI uploads its exports to an API that gives
the same view for a whole company. This design must not have to be redone
for it, and does not build it.

## Goals

1. `tabularium web [--out <dir>]` writes a static site from the store.
   Opening `index.html` from disk is enough: no process, no network.
2. The site covers every repository found in the store.
3. Pages (below): fleet, host, CVE list, one CVE, package search, SBOM
   inventory.
4. The site is a function of a store directory and nothing else: no `git`,
   no `nix`, no network at generation. The future API serves the same
   rendering over the files it received.

## Non-goals

- The collecting API, a server mode, authentication.
- VEX and triage, compliance.
- Producing SBOMs automatically at `record` (separate change, proposed after
  this one).
- Fixing the store key (checkout dirname). Needed before the API, not here.
- Filling missing licences (177 of 1519 components on one host today).
- Trends and history charts.

## Anti-goals

- **A missing scan read as good news.** Every cross-host page states its
  coverage (`scanned 2 of 5 hosts`, `3 without SBOM`). A host that is not
  scanned shows `?` and `not scanned`, never `0`.
- **Any network request from a page.** No CDN, no remote font, no analytics.
  CSS and JavaScript are embedded or sit next to the pages.
- **A second truth.** A figure shown by `tabularium status` and by the site
  for the same store must be the same figure.
- **Output in a repository.** Vulnerability data is never public.
- **A dashboard look.** See Visual direction.

## Constraints

- Opened through `file://`: browsers block `fetch` of sibling files there.
  Data needed by JavaScript is inside the page or in a `.js` file loaded by
  a `<script>` tag.
- Pages are complete without JavaScript (every table is in the HTML).
  JavaScript only adds sorting, filtering and the package search.
- Sizes today: 2 repositories, 4 hosts, about 2100 CVE entries per scanned
  host (about 1880 of them on the kernel), about 1500 components and 1 MB
  per SBOM. Client-side search is accepted at this scale; a server takes
  over later (owner accepted the limit).
- Exports are too large for command-line arguments (see `CLAUDE.md`).
- Unreadable or odd files in the store are skipped with a warning on stderr,
  as `status` does; the rest is shown.
- Accessibility: WCAG AA contrast, keyboard use, visible focus, no state
  shown by colour alone.

## Approaches

| | A. Static pages in jq | B. Static generator in Rust | C. Web server in Rust |
|---|---|---|---|
| Reading | open `index.html` | open `index.html` | a process to run |
| Stack | bash and jq, nothing new | one Rust binary in the flake | Rust binary with HTTP |
| Towards the API | rewritten | same rendering behind a server | already the final shape |
| Scale | index loaded by the browser | same, then server-side | good |
| Effort to a first page | shortest | medium | longest |

Also considered and dropped: an existing viewer (Sunshine, cyclonedx2report)
shows one SBOM at a time, with no fleet and no `deployed → main → update`.

**Owner picked B.** It shows pages soon with nothing running (POC first),
and it is not thrown away when the API comes. `CLAUDE.md` already expected
Rust to arrive with the analysers. C would force service decisions (port,
authentication, storage) that belong to the API project.

## Sources

Everything under `$TABULARIUM_STORE/<repo>/`, for every `<repo>` directory
of the store.

| Data | File |
|---|---|
| Hosts, deployments, subject, commit, dirty | `deployments/<host>/*.json` (all of them: history) |
| Lag deployed → `main`, `main` → upstream | newest `freshness/*.json` |
| CVEs per state, comparisons, bumps | `cve/<host>/*.json`: the **usable** export, same rule as `status` (`usable_cve` in `src/tabularium.sh`) |
| Components, licences | `sbom/<host>/<commit>.cdx.json`, `<commit>` = `gitCommit` of a record |

A repository directory without any readable record is not shown (one exists
today, holding only leftover temporary files). A host directory without a
readable record is ignored.

## Pages

Menu on every page: `Fleet`, `CVE`, `Packages`, `SBOM`. Every page shows
when it was generated. Labels are in English, with the words of the CLI
(`behind`, `up-to-date`, `stale`, `solid`, `triage`, `patch`).

### Fleet (`index.html`)

One block per repository (owner picked this over one flat table).

- Block header: repository, number of hosts, lag of its nixpkgs on upstream
  (branch, days, commits, date checked).
- One row per host: `host`, `deployed`, `behind main`, `CVE`,
  `fixed by deploy`, `fixed by update`, `scanned`, `SBOM` (`ok`, `outdated`
  or `missing`, see States).
- A host name opens its page. A CVE figure opens the host page on that list.
- Markers as in `status`: `stale`, `main moved since scan`, `?`, `never`.

### Host

Header: repository, deployment (date, commit, nixpkgs date), lag behind
`main`, scan date and markers, SBOM component count and download link.

| Tab | Content |
|---|---|
| CVE | four lists: `current`, `fixed by deploy`, `fixed by update`, `new` (see Figures). Columns: severity, CVE, package, version, tier, sources. Filters: tier, minimum severity, text on package or id, kernel hidden by default with its count shown. Then the bumps of important packages for both comparisons |
| Components | components of the SBOM of the current deployment: name, version, licence (`unknown` when absent). Filter by name, by licence present |
| Deployments | every record: date, commit, nixpkgs date, dirty, SBOM (`download` or `missing`) |

The Deployments tab was added by the designer and accepted: it answers "the
SBOM of this host at that date".

### Figures

| Figure or list | Source in the cve export |
|---|---|
| `CVE` (fleet), `current` (host) | entries of `states.deployed.cves`, kernel apart. Known as soon as the deployed state is scanned, even when a comparison is `unavailable` |
| `fixed by deploy` | `comparisons.deploy.fixed` (solid, triage, patch) |
| `fixed by update` | `comparisons.update.fixed` |
| `new` | `comparisons.deploy.new` then `comparisons.update.new`, each labelled with its comparison |
| Tier of a `current` entry | from its `sources`: 2 or more = solid, 1 = triage |
| Kernel | `cve.jq` keeps `linux` out of every comparison. Kernel entries appear only in `current` and in the cross views, with `-` in the fixed columns; the counts `kernel.from → kernel.to` are shown as the CLI prints them |

The mockups said `remaining`; `current` replaces it, because the number is
what the deployed host has, whatever the comparisons say.

A scan made on an older toplevel (the host was redeployed since) is
`stale`, as in `status`: its figures are not shown, and in the cross views
the host counts as not covered, with the marker `stale scan`.

### CVE list

Every CVE of every scanned host, deployed state: severity, CVE, package,
hosts affected, of which fixed by deploy, fixed by update. Same filters as
the host tab. Coverage line.

### One CVE

Header: id, severity, package, link to its NVD page (the only external link
of the site, followed only on click), coverage (`affected`, `clear`,
`not scanned`).

One row per host of the store: repository, host, version deployed, tier,
state after deploying `main`, state after updating nixpkgs, scan date. A
host without usable scan shows `not scanned`.

### Packages

A search box over the components of the SBOM of each host's current
deployment: package, version, repository, host, licence, deployment the
SBOM belongs to. Coverage line in three counts: hosts with a current SBOM,
with an outdated one, without any.

### SBOM

One row per current deployment: repository, host, deployed at, commit,
components, components with a licence, file (`download` or `missing`).
The file is the CycloneDX export, copied unchanged into the site.

### States

| State | What shows |
|---|---|
| Empty store | one page saying nothing is recorded, with the command to start |
| Host recorded, never scanned | `?` figures, `never` |
| Comparison `unavailable` | `?`, with the reason from the export on the host page |
| Deployed state `skipped` or `failed` | no list, the reason |
| Severity absent | `-`, sorted last |
| SBOM of the current deployment | `ok` |
| No SBOM for the current deployment, one for an older deployment | `outdated`: the newest one is shown and searched, labelled "SBOM of an earlier deployment, <date>" wherever its content appears |
| No SBOM at all | `missing`, and the host counted out of the search |

## Visual direction (owner: "registre")

A register, in the sense of the name: the archive of Rome.

- Light ground, dark text, dense tables with fine rules, aligned figures.
  Reads well printed or exported to PDF: a page can be handed over as is.
- Colour only for CVE severity and abnormal states (`missing`,
  `not scanned`, lag), always with the word next to it.
- Light and dark follow the system; print is light.
- Calm on purpose: ENERGY 1, RHYTHM 1, MOTION 1. No animation.
- System fonts only (nothing is fetched).
- The antislop rules of the owner's setup apply when the pages are built:
  every visual choice has a written reason.

## Decided (owner)

| Topic | Decision |
|---|---|
| Views wanted | fleet, CVEs of a host, CVE across hosts, package search, SBOM inventory: all |
| Scope | several repositories from the first version |
| Approach | B, static generator in Rust |
| Fleet layout | one block per repository |
| Host page | three tabs, as mocked |
| Cross views | as mocked, coverage always stated |
| Look | "registre" |
| API | later, separate project; optional and private |
| No SBOM for the current deployment | fall back to the newest SBOM of the host, labelled as outdated (no host of the real store has a current one today) |

## Designer's calls (to check)

| Topic | Call | Reason |
|---|---|---|
| Default output | `$TABULARIUM_STORE/.web/`, and the scan of the store skips dot directories | `web/` could be the name of a repository |
| `main moved since scan` | `mainCommit` of the cve export ≠ `mainCommit` of the newest freshness export of the repository | the site has no checkout; `status` compares with local `main` and may show the marker when the site does not |
| Package search scope | one SBOM per host: the current one, else the newest | older SBOMs stay on the host page |
| Kernel CVEs | hidden by default, count shown, one click to show | they are 9 in 10 of the entries and counted apart by the CLI |
| CVE count per component | not shown | bombon and vulnxscan name packages differently; a wrong join would be a guess |
| One page per CVE | generated for every CVE of a scanned host | works without JavaScript and from `file://` |
| Regeneration | the whole site, written aside then swapped | never a half-written site |
| `--out` safety | refuses a non-empty directory that is not a previous site (marker file), and a path inside a git checkout | swapping must not delete someone's files; output never lands in a repository |
| `current` instead of `remaining` | see Figures | `remaining` belongs to one comparison |
| Stale scan in cross views | not covered, marked | same truth as `status` |
| Repository without records | not shown | nothing to say about it |
| Language | English labels | same words as the CLI and the exports |

## Left to the builder

- Crate layout and name, templating, the few crates used (keep them few and
  well known; `Cargo.lock` committed, built by the flake).
- How `tabularium web` reaches the binary (`runtimeInputs`, as vulnxscan).
- File names and URL scheme of the pages, the shape of the search index.
- How the "usable export" rule is shared or mirrored between bash and Rust,
  and the test that keeps both in step.
- Tests: fixtures of a store with two repositories; checks that a generated
  site has no remote reference besides the NVD links; the empty store.
- Exact fonts, spacing and colours within the direction above.
- Whether a manual theme toggle is added to the system preference.
