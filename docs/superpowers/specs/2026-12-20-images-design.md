# Container images in the urgency rule — design

Status: approved by the owner (2026-12-20), built; amended where the build
taught something (section "Amended while building"). Piece B of
`docs/superpowers/specs/2026-12-15-exposure-design.md` (A exposure, done;
B this document; C exceptions on one CVE, to come).

## Intent

On the owner's fleet, what is open to the internet is mostly containers
(a reverse proxy, a tunnel). tabularium counts them (`[5 images not
scanned]`) and looks at none. A host can show `urgent 0` while its exposed
software is not examined: the anti-goal piece A wrote down.

Piece B scans the images the configuration declares and judges their CVEs
with the rule and the exposure of piece A.

## Goals

1. `tabularium cve <host>` scans the images each state declares
   (`virtualisation.oci-containers.containers`).
2. A CVE of an image is urgent under the same rule as a package: KEV, or
   severity ≥ 9 on an exposed container, and deploying `main` fixes it.
3. A severe CVE on an exposed container that no declared image fixes is
   counted and listed apart: the owner sees it, the exit code does not move.
4. A container is exposed unless the owner says otherwise, with a reason.
5. An image that is not scanned is said so, by name, never counted as clean.

## Non-goals

- Looking in registries for a newer image. Renovate does it in the
  consumer repository; tabularium judges what `main` declares.
- Scanning on the hosts, or reading what runs there.
- Images built by Nix (`imageFile`, `imageStream`): listed as not scanned.
- Private registries: no credential is read; the image is not scanned.
- Exceptions on one CVE (piece C). EPSS.
- Image inventories on the site's SBOM pages (kept for later; the
  inventories are in the store).
- Containers declared elsewhere than `virtualisation.oci-containers`.

## Anti-goals

- **`0` for an image nobody could read.** Not scanned is a state of its own.
- **A CVE urgent with nothing to do.** No image in `main` fixes it: it is in
  the list apart, not in `urgent`.
- **A call home.** syft and grype check for their own updates by default:
  both checks are disabled. Nothing about the fleet is sent anywhere.
- **A second implementation of the rule.** Still `src/jq/urgency.jq` only.

## Decided with the owner

| Topic | Decision |
|---|---|
| Where the scan runs | in `tabularium cve <host>`, per state, in the `cve` export (approach A below) |
| Rule | unchanged: urgent only when deploying `main` fixes it |
| Severe, exposed, no fixing image | a list and a count apart, exit code unchanged |
| Newer images | Renovate's work, not tabularium's |

## Approaches

| | A. In `tabularium cve <host>` | B. A command `tabularium images <host>` |
|---|---|---|
| Results | in the `cve` export, per state | a second export |
| `deployed → main` | the mechanics of packages: an image merged by Renovate and not deployed is "fixed by deploy" | between two exports |
| `urgent` | reads one export | reconciles two exports, each with its date: twice the stale cases |
| Cost | `cve` is longer: syft once per new image, grype at every run (about 2 min per batch of 4 images) | `cve` unchanged |

**Owner picked A.** Images are part of a host's state as its packages are.
Rejected: vulnxscan on images (it reads Nix store paths only).

## Measured (2026-12-20, one image of the fleet, by digest)

| Step | Result |
|---|---|
| syft, read from the registry, no Docker daemon | 77 s, 387 libraries |
| grype on that inventory | 12 CVEs (9 high, 3 medium), each with a fix known upstream |
| grype database | 1.2 GB, one public download; 4.3 GB on disk, read whole at each start of grype (about 2 min) |

- 17 of the fleet's 18 images are pinned by digest (`tag@sha256:…`), one by
  tag alone.
- grype gives a CVSS base score per vulnerability, a fix state
  (`fixed` with versions, `not-fixed`, `unknown`), and the package's name,
  version and type (`apk`, `go-module`, `deb`…).

## Where the facts come from

`src/exposure.nix` already reads `virtualisation.oci-containers.containers`
for the count. It also returns the list: container name and `image`
string, and whether `imageFile` or `imageStream` is set.

Per state, the `cve` export gains `images`, next to `exposure`:

```json
"images": [
  {"name": "traefik",
   "image": "traefik:v3.8.3@sha256:0610…",
   "digest": "sha256:0610…",
   "pinned": true,
   "status": "scanned",
   "cves": [
     {"id": "CVE-…", "package": "busybox", "version": "1.38.0-r9",
      "type": "apk", "severity": "7.5", "fix": "fixed"}
   ]},
  {"name": "db", "image": "ghcr.io/…/postgres:17-…", "digest": "sha256:…",
   "pinned": false, "status": "scanned", "cves": []},
  {"name": "built", "image": "local/built", "digest": null,
   "pinned": false, "status": "not scanned", "reason": "built by Nix", "cves": null}
]
```

| Fact | From |
|---|---|
| `digest` | the `@sha256:…` of the image string; without one, the digest the registry gives for the tag at scan time (`pinned: false`) |
| Inventory | `syft registry:<image>`, CycloneDX, cached by digest and platform in `$TABULARIUM_STORE/.images/<hex>.<platform>.cdx.json`, shared by every host and repository; written once, never recomputed (delete to recompute) |
| `cves` | `grype sbom:<inventory>`, at each `cve` run; each distinct digest is scanned once per run, 4 at a time |
| `severity` | the highest CVSS base score grype gives for the vulnerability, as a string like the package entries; null when it gives none |
| `fix` | grype's fix state: a fix exists upstream of the image, or not |
| grype database | `$TABULARIUM_STORE/.grype/`, refreshed once per run (`grype db update`, public download); its date goes in the export |

- `status`: `scanned`; `not scanned` with a `reason` (`built by Nix`,
  `registry unreadable`, `scan failed`, `skipped`). `cves` is null unless
  `scanned`.
- `tabularium cve --no-images`: every image is `not scanned` (`skipped`).
  Nothing is downloaded.
- The platform asked from the registry is the host's
  (`nixpkgs.hostPlatform`), not the scanning machine's.
- A state that is `skipped` or `failed` has `images` null. `exposure.images`
  (the count) stays, for older readers.
- A failing image never fails `cve`: the export is written, exit 0, the last
  lines of the tool's error on stderr (as vulnxscan today), never in the
  export.
- An image that is not pinned makes the `deployed → main` comparison `degraded`: the tag may
  name another image on the host.
- The cve predicate type stays `v0.1`; `images` is a new, optional field.
- syft and grype come from this flake's nixpkgs, as runtime inputs.

## Comparison

`deployed → main`, per container name:

| Case | Result |
|---|---|
| Same digest in both states | nothing fixed, nothing new; its CVEs are `remaining` |
| Different digests, both scanned | `fixed`, `new`, `remaining` by `(id, package)`, as packages |
| Exactly one side not scanned | nothing `fixed` nor `new` for that container; the comparison is `degraded` |
| Neither side scanned (built by Nix, private registry, `--no-images`, older export) | no claim, not `degraded`: the marker carries it |
| Container only in `deployed` (removed by `main`) | listed as removed; its CVEs are in no list (not fixed, and not "no fix": the deploy removes them) |
| Container only in `main` | listed as added; its CVEs are `new` |

`main → update` does not touch images: `update` moves nixpkgs only.
The comparison object gains `images`, keyed by container name; the package
lists are untouched.

## Exposure of a container

| Source | Exposed | Label |
|---|---|---|
| A declared container | yes | its name, `origin: "deduced"`, `kind: "container"` |
| `tabularium.exposure.<container name>` with `exposed = false` | no | with the reason |

- The module accepts an entry without `package` when `<name>` is a declared
  container (today it asks for a package or a service that has one).
- A name that is both an enabled service and a container: the correction
  applies to both.
- Container entries live in `exposure.entries` with `kind: "container"` and
  no `package` nor `closure`. They do not make a state incomplete (an
  exposed *service* entry without a package or a closure still does).
- An image CVE is matched to exposure by container name, never by package
  name: `openssl` in an image is not `openssl` on the host. A correction on
  a package (`tabularium.exposure.curl`) does not reach inside images.
- Corrections are read on `main` for every state, as in piece A.
- Ports are not read (piece A's non-goal). A sidecar without a published
  port is exposed until the owner says otherwise.

## The rule

For an image CVE of the deployed state:

| Case | Class |
|---|---|
| Fixed by deploy, in KEV | urgent, action `deploy` |
| Fixed by deploy, severity ≥ 9, container exposed | urgent, reason `severity`, `via` the container |
| Fixed by deploy, severity ≥ 9, container not exposed | `severe, not exposed` |
| Not fixed by deploy, in KEV | `exploited, no fix` (existing list) |
| Not fixed by deploy, severity ≥ 9, container exposed, not in KEV | **`severe, no image fix`**: its own list and count |
| Not fixed by deploy, severity ≥ 9, container not exposed | not listed |
| The deployed image is not scanned | nothing is claimed; the host carries the marker |
| The deployed image is scanned, `main`'s is not | KEV and severe-exposed CVEs go to their "no fix" list, marked `fix unknown`: never dropped, never said unfixable |

- "Fixed by deploy": in the deployed image, absent from `main`'s image of
  the same container, both scanned.
- There is no `update` action for an image.
- `severe, no image fix` does not change the exit code. Each line says
  whether a fix exists upstream (`fix`): the image's publisher is late, or
  nobody has a fix.
- An entry of an image carries `image: <container name>` in every list, so
  that a package of the host and a package of an image never merge.
- Exit codes: 10 when something is urgent, images included. An image not
  scanned does not make 11 (as images today); it shows the marker.

## What the commands show

```text
$ tabularium urgent
host      urgent  severe, not exposed  severe, no image fix  exploited, no fix  scanned
skitarii  1       0                    2                     1                  2026-12-20 09:12  [1 image not scanned]
```

```text
$ tabularium urgent skitarii
urgent (1):
  9.8  CVE-…  traefik: golang.org/x/net 0.41.0   deploy   severity   via traefik
severe, no image fix (2):
  9.1  CVE-…  pangolin: libxml2 2.13.4   fix upstream
  9.0  CVE-…  pangolin: sqlite 3.48.0    no fix known
exposure:
  tailscale  exposed      deduced
  traefik    exposed      deduced  container
  redis      not exposed  "no published port, reached by the application only"
containers: 5 images, 4 scanned, 1 not scanned (db: registry unreadable)
```

| View | Change |
|---|---|
| `tabularium cve <host>` | per comparison, a line for images (fixed, new, remaining); a line per image not scanned; flag `--no-images` |
| `tabularium urgent` | column `severe, no image fix`; `[N images not scanned]` counts only the images not scanned; with `<host>`: the list, `<container>: <package>` on image entries, the `containers:` line |
| `tabularium status` | follows the figures of the urgency export; `status <host>` gains the `severe, no image fix` line |
| Site | fleet: the column and the marker; host page: the images (name, image, pinned, status, CVE count), the list |
| Urgency export | per host: `severeNoImageFix` (as `urgent`), `images` as `{declared, scanned, notScanned: [{name, reason}]}`, `image` on entries |

The marker, the `containers:` line and `images` of the urgency export
describe the deployed state. An image that is not scanned on `main` only is
named there too (`main: <name>: <reason>`), and does not count in `N`.

A scan made before this change has no `images`: every declared image counts
as not scanned, as today.

## Designer's calls (to check)

| Topic | Call | Reason |
|---|---|---|
| Same option for containers | `tabularium.exposure.<container name>` | one place for the owner; piece A's goal 5 |
| Service and container of the same name | one correction for both | rare; two options would cost every user |
| Match by container, not by package | package names of an image and of the host do not merge | another distribution, another version |
| A package correction does not reach images | `tabularium.exposure.curl` is about the host's `curl` | the owner's reason was about the host |
| Removed container | its CVEs are not "fixed by deploy" | removing a service is not a security fix to rush |
| `severe, no image fix` only for exposed containers | not exposed and no fix: not listed | nothing to do and nobody reaches it |
| `severe, no image fix` has no equivalent for host packages | images only | the owner asked it for containers; packages keep piece A's lists |
| Not pinned | scanned at today's digest, `degraded` | the figure may not describe the host |
| Inventory cache is global (`.images/`) | keyed by digest | two hosts share images |
| grype results are not cached | scanned at each run | the database moves daily |
| One source (grype) | no `solid`/`triage` tier for images | tiers count sources; there is one |
| `--no-images` | opt-out, not opt-in | a silent skip would hide the exposed software |
| `main`'s image not scanned | the deployed CVEs stay listed, `fix unknown` | dropping them would hide a KEV entry behind a registry hiccup |
| `degraded` only when one side is scanned | both sides unscanned: marker only | else a host with an image built by Nix is `degraded` for ever |
| Images do not make exit 11 | marker only, as piece A | a registry down must not turn the fleet unknown |

## Amended while building

| Topic | Built | Why |
|---|---|---|
| Inventory cache | keyed by digest and platform | a pinned digest is often a multi-arch index |
| grype | one database update per run, scans 4 at a time, auto-update off for the scans | grype reads its 4.3 GB database at each start; both sides of a comparison use the same database |
| Environment of syft and grype | emptied (`env -i`), a HOME inside the run | no registry credential is read, even one present on the machine |
| `update` state | `images` null, never scanned | `main → update` does not touch images |
| Not pinned | never cached; degrades `deployed → main` only | `main → update` compares no image |
| Container with an unknown exposure | judged as exposed | unknown is never treated as safe |
| `severe, no image fix` when no image is scanned | `?`, not `0` | nothing was read |
| Images line of a comparison | `, not compared: <names>` | no `0` for containers nobody compared |
| Platform | falls back to the system's `pkgs` | hosts that do not set `nixpkgs.hostPlatform` |

## Left to the builder

- How `exposure.nix` returns the container list, and how the module's
  assertion learns the container names.
- jq layout (`src/cve.jq`, `src/jq/urgency.jq`), column widths, the Rust
  model and pages; parity between `status` and the site.
- How the digest of an unpinned tag is read (syft's output or the registry).
- Environment of syft and grype (cache directories, update checks off,
  database refresh), and what goes to stderr.
- Fakes: `syft` and `grype` served from fixtures, as `vulnxscan` today.
- Tests: each row of the rule and of the comparison; a correction on a
  container; an image not scanned (each reason); an unpinned image; two
  containers sharing a digest scanned once; `--no-images`; an old export
  without `images`; a package and an image entry of the same name kept apart.
- Docs: `CLAUDE.md`, `docs/exposure.md` (containers), `docs/design.md`.
- To measure on the owner's largest host (9 images) before merging: the
  duration of a first `cve` and of the next one, and the disk used.
