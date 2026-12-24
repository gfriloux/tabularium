# tabularium — Context

Health records of a NixOS fleet ("its smell"), derived from the repository and a
local, uncommitted store. Read `docs/design.md` first: it is the intent, and it
is expected to move as iterative development teaches us things. Update it
rather than forcing the code to fit.

## What exists (lots 1 to 4, CLI view 2026-11-08, web view 2026-12-05, exposure 2026-12-19, images 2026-12-20, exceptions 2026-12-20)

`src/tabularium.sh`, packaged with `writeShellApplication` (runtime: git, jq,
nix, coreutils, grep, sed, curl, syft, grype; nix is pinned by this flake, not the system's). bombon is an input
of this flake; `src/sbom.nix`, `src/important.nix`, `src/exposure.nix`, `src/lib.nix`, `src/cve.jq` and `src/jq/` (`status.jq`,
`report.jq`, `urgency.jq`, `exposure.jq`, `images.jq`) reach the script through `runtimeEnv` (`TABULARIUM_NIX` is the `src` directory). The flake also exports `nixosModules.default` (`src/module.nix`, [docs/exposure.md](docs/exposure.md)). Lot 4 adds miller (`mlr`, CSV → JSON) and vulnxscan (`tiiuae/sbomnix`
input); images add syft and grype (nixpkgs, [docs/images.md](docs/images.md)). The web view adds a Rust crate, `web/` (binary `tabularium-web`, runtime input of the script).

| Command | Effect |
|---|---|
| `tabularium record <host> [--allow-dirty] [--no-sbom] -- <cmd…>` | Refuses a dirty tree (exit 2), runs `<cmd>` with the terminal attached, and on success writes an in-toto Statement v1 to `$TABULARIUM_STORE/<repo>/deployments/<host>/<YYYYMMDDTHHMMSSZ>.json`, then the SBOM of that deployment (as `tabularium sbom <host>`, about 2 min) unless `--no-sbom` or a dirty tree |
| `tabularium last <host>` | `<commit> <deployedAt> [dirty]` of the newest record, exit 1 if none or unreadable |
| `tabularium freshness` | No argument (64 otherwise). Prints an input table (root nixpkgs inputs of `flake.lock` on `main`: lag vs upstream, days + commits), a host table (per host: nixpkgs pinned by its last deployed commit vs `main`'s, days + commits) and `export: <path>` |
| `tabularium cve <host> [--no-build] [--osv] [--no-images]` | Scans 3 states with vulnxscan (OSV off unless `--osv`: it would send each host's component list to api.osv.dev) and the container images each state declares (syft, grype; `--no-images`: every image `not scanned (skipped)`, nothing downloaded): `deployed` (record subject), `main`, `update` (`main` + root `nixpkgs` at upstream head). Prints `deployed → main` and `main → update`: CVEs fixed (solid/triage/patch), new, remaining, kernel apart, bumps of important packages; `deployed → main` also an `images: fixed N, new N, remaining N[, added: …][, removed: …][, not compared: …]` line, `[degraded: image <name>]` (partial) or `[degraded: image <name> not pinned]` (a scanned image named by a tag only, on either side), and `<state>: image <name> not scanned (<reason>)`; then the exposure table of the deployed state (`exposure: nothing exposed` when it has no entry); `export: <path>`. Corrections of `main` that do not evaluate: `tabularium: corrections of main unreadable` and the last 5 lines of the error on stderr, deduced entries only, warning `exposure: corrections of main unreadable` on every state with an exposure (comparisons `degraded`) |
| `tabularium urgent [<host>]` | Is an update urgent? Computes the whole fleet from the stored exports (no `nix`; one public download, the KEV cache), prints a table (`urgent`, `severe, not exposed`, `severe, no image fix`, `exploited, no fix`, scan, `[N images not scanned]`, `[1 image not scanned]` for one) and `export: <path>`. With `<host>`: `via`, the `severe, not exposed` list, the exposure table (`exposure: nothing exposed` when empty and known), the `severe, no image fix` list (per container `<container>: N (fix upstream N, …)`, then one line per CVE with its packages; `fix upstream`, `no fix known`, `fix unknown`; the figure counts a CVE once per container and leaves out those grype marks `wont-fix` on every package (`will not fix`, counted apart in the header, `(N; M the distribution will not fix)`), the export keeps one entry per package, those included; the site lists them with `will not fix`), `<container>: <package>` on the image entries of the other lists, `containers: N images, M scanned, K not scanned (<name>: <reason>)` and `main: <name>: <reason>` lines (indented) for images not scanned on `main` only; the `excepted (N):` list (one line per CVE, per container for images, with the gesture and the reason), `exceptions: statement N invalid (<why>)` lines, `excepted: ? (exceptions unreadable)`; the fleet table has an `excepted` column (`[N expired]`, `?`). Exit 0 nothing urgent, 10 something urgent, 11 something unknown (no KEV catalogue, a host not covered, a comparison unknown, an unreadable exceptions file), 64 usage, 1 no record |
| `tabularium status [<host>]` | Reads exports only (no `nix`, no network, ~0.5 s); per host, the newest `cve` export scanned on the deployed toplevel with a comparison to show, else the newest. Overview: per host deployed date, nixpkgs date, lag behind `main`, `urgent` (figure of the newest `urgency` export, with the `[N images not scanned]` marker (`[1 image not scanned]` for one) in the scan column, `?` unknown or scan older than the deploy, `outdated (tabularium urgent)` when the host was scanned since), then an `urgency:` line (date, KEV version), CVEs fixed by deploy / by update, scan date; `stale` and `[main moved since scan]` markers; up to 5 fixed CVEs per host. With `<host>`: full detail (tiers, bumps) and the `severe, not exposed`, `severe, no image fix` and `excepted: N [N expired]` lines; a review date of an exception passed since the `urgency` export makes the figures `outdated (tabularium urgent)` |
| `tabularium web [--out <dir>]` | Static site of the store (fleet with `urgent`, `severe, not exposed`, `severe, no image fix`, `exploited, no fix` and `excepted` columns and the images marker, hosts with their images table and `excepted` table, CVEs, packages, SBOM inventory), no server; prints `site: <out>/index.html`. Exit 64 usage, 1 refused output directory |
| `tabularium except <host> <CVE> [--container <name>]… [--package <name>] --not-affected <justification> [--reason <text>]` / `… --later <YYYY-MM-DD> --reason <text>` / `<host> --list` | Writes an OpenVEX statement of the owner for one CVE to `$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json` (no `nix`, no network) and prints it with `rerun: tabularium urgent <host>`; `urgent` applies it ([docs/exceptions.md](docs/exceptions.md)). Warning `tabularium: nothing matches <CVE> on <where> in the last urgent export` (written anyway). `--list`: one line per statement (index, CVE, where, package, gesture, reason, review date, `active`/`expired`/`matches nothing`/`invalid (<why>)`). Exit 64 usage (unknown justification, past or unreal date, `--later` without reason, both gestures, CVE not `CVE-N-N`), 1 no record or document unreadable |
| `tabularium sbom <host> [--build]` | bombon CycloneDX SBOM of the toplevel of the newest record, at its commit. Prints `components`/`purl`/`cpe`/`licenses` counts and `export: <path>` |

- Store: `${TABULARIUM_STORE:-$HOME/.tabularium}`, never committed.
- Exit codes: wrapped command's code on failure, 2 dirty, 3 record exists, 4 tree changed during the deploy (not recorded), 5 `sbom`: evaluated toplevel ≠ record subject, 6 `sbom`: toplevel not in the local store (rerun with `--build`), 64 usage. `cve`: 1 no record / no `main` / no `flake.lock` on `main`, else 0 whenever an export is written (states may be `skipped`/`failed`).
- Out path is evaluated **before** the deploy (unknown host fails early); HEAD + `git diff HEAD` are re-checked after it.
- Record written to `.new.XXXXXX` then hard-linked (shared `write_new`): never partial, never overwritten (race → exit 3).
- `freshness`: exit 1 if no `main` branch or no `flake.lock` on `main`; exit 0 whenever an export is written, even partial.
- `freshness` export: `$TABULARIUM_STORE/<repo>/freshness/<YYYYMMDDTHHMMSSZ>.json`, predicate type `https://github.com/gfriloux/tabularium/predicates/freshness/v0.1`.
- `freshness` scope: root nixpkgs inputs only; lags in days + commits. `GITHUB_TOKEN` optional (unauthenticated GitHub API: 60 req/h). Offline: commits `?`/null, upstream `unavailable`.
- `sbom` export: `$TABULARIUM_STORE/<repo>/sbom/<host>/<commit>.cdx.json`, a cache keyed by commit: reused as is, delete it to recompute (bombon upgrade). Refuses a dirty record (exit 2) and a commit missing from the clone (exit 1). No GC root: `record` runs it right after the deploy, while the toplevel is in the local store; a failure there only warns (the record is written, the exit code stays 0).
- `sbom` metadata (`src/sbom.nix`): bombon reads `meta` (CPE, licences, `pname`/`version`) only from derivations reached as attribute values; a toplevel names most packages through string contexts. `environment.systemPackages`, home-manager `home.packages` and the kernel are handed to bombon as `extraPaths`, for the metadata only (the runtime closure stays the toplevel's). bombon is patched (`src/bombon-dedup.patch`): among components of the same name and version it keeps the one with a CPE, then a description. Measured on one host (2026-12-12): metadata on 332/469 components instead of 148/464, CPE on 65 instead of 46. SBOMs already in the store keep the old content until deleted. The packages go to bombon as one carrier derivation (`tabularium-named`, never built): bombon walks the build graph once per extra path, and a workstation's list took the evaluation past 14 GB (2.1 GB with the carrier, 1544 components, measured 2026-12-19; same SBOM, byte for byte, on a server).
- `cve` export: `$TABULARIUM_STORE/<repo>/cve/<host>/<YYYYMMDDTHHMMSSZ>.json`, predicate type `https://github.com/gfriloux/tabularium/predicates/cve/v0.1`. Tiers: solid = ≥ 2 sources, triage = 1, patch = named by a nixpkgs patch file (vulnxscan log). A comparison is `degraded` when a source is missing on one side (WARNING lines of vulnxscan's log) or warnings exist. Realises states by default (prints `<state>: N derivations to build`); `--no-build` marks states needing a local build `skipped`. When vulnxscan fails, the last 20 lines of its log go to stderr (`<state>: …`), never to the export.
- `urgent` rule (`src/jq/urgency.jq`, implemented once, the site only reads the export): a CVE is urgent when it is listed in CISA KEV, or when severity ≥ 9 and the package is exposed, and a deploy or an update fixes it (solid, triage, patch). A deploy fix is judged on the exposure of the deployed state, an update fix on `main`'s; the match is by package name alone. A package declared not exposed (`exposed = false`) is not exposed as a dependency either, the correction wins over the closure; it stays exposed as the own package of another exposed entry. The kernel counts through KEV only. `severe, not exposed`: severity ≥ 9, fixed, package not exposed, not in KEV: counted and listed apart, exit code unchanged (10 only for `urgent`). `exploited, no fix`: KEV entries of the deployed state that nothing fixes, apart. `via`: the exposed entries that reach the package. Images, same rule, same file: CVEs of the deployed state's scanned images (`image: <container>` on each entry; `(id, package, image)` never merges with a host package), matched to exposure by container name only, a container whose exposure is unknown judged exposed; fixed by deploy = in the deploy comparison's `images[<name>].fixed`, so urgent (KEV, or severity ≥ 9 on an exposed container, `tier: image`, `action: deploy`, `via` the container) or `severe, not exposed`; not fixed: KEV → `exploited, no fix`, severity ≥ 9 on an exposed container, not in KEV → `severe, no image fix` (`fix`: grype's state; a CVE `wont-fix` on every package, fix known, leaves the figure but stays in the export, `fixUnknown` when `main`'s image is not scanned or the deploy comparison has no entry for the container; exit code unchanged); a removed container lists nothing; an image not scanned claims nothing; `severe, no image fix` is `?` (`no image scanned`) when images are declared and none is scanned.
- `exposure` (`src/exposure.nix`, `src/module.nix`, `src/jq/exposure.jq`, [docs/exposure.md](docs/exposure.md)): per scanned state of the `cve` export, `{corrections, entries, images}`. Deduced entries: enabled `services.<n>` and home-manager services (counted as enabled by the configuration), with a `package`, unless NixOS enables them itself (`nscd`). `programs`, `virtualisation`, `environment.systemPackages` are never deduced. Corrections (`tabularium.exposure.<n>`, `exposed` and `reason` each, else the toplevel does not evaluate; without `package`, the facts of `services.<n>.package`) are read on `main` for every state, `exposure.corrections` records that commit; they apply after a commit and `tabularium cve <host>`, with no deploy. `closure`: `nix path-info -r` on the roots, the package's outputs present in the state's closure and the paths of the state's closure named as the package; the roots stay in it (`python3.14-searxng` for package `searxng`); names and versions parsed from store paths. Each declared container is an entry (`kind: "container"`, no `package`/`closure`), exposed unless `tabularium.exposure.<container name>` says otherwise (a package correction never reaches an image; a service and a container of one name share the correction; the module accepts an entry without `package` when a container has that name). `images`: number of containers, kept for older readers. `exposure` is null for a `skipped`/`failed` state or a failing evaluation.
- `exposure` unknown: a state is incomplete when an entry is not an object with a string `name` and a boolean `exposed`, or an exposed entry has no string `package` or `closure: null`. A severe CVE judged on it stays urgent, the host's `exposure` is `unknown` and `severe, not exposed` is `?`; a scan made before this change is `unknown` too. `urgent <host>` says `exposure unknown, rescan: tabularium cve <host>` or `exposure incomplete`. Container entries do not make a state incomplete. Images not scanned never change the exit code (neither 10 nor 11); an urgent image CVE gives 10.
- `images` (`src/jq/images.jq`, `cve_images` in `src/tabularium.sh`, [docs/images.md](docs/images.md) for the rest): per state of the `cve` export, `images` = `[{name, image, digest, pinned, status, reason?, cves}]` (`cves` null unless `scanned`; entries `{id, package, version, type, severity, fix}`) and `imagesDb`; `images` null for a `skipped`/`failed` state or containers that do not evaluate; predicate type stays `v0.1`, `images` optional (absent: every declared image counts as not scanned). `src/exposure.nix` returns `containers` (name, `image`, `built`) and `platform` (`nixpkgs.hostPlatform`, else the evaluated `pkgs`'s system). `cve_images`, three passes: syft one at a time (inventory cached at `$TABULARIUM_STORE/.images/<hex>.<platform>.cdx.json`, hard-linked, never recomputed; an unpinned image never cached), grype 4 at a time, only when at least one inventory is to be scanned, after `grype db update` once per run (database `$TABULARIUM_STORE/.grype`; both sides of the deploy comparison see the same database), then entries in container order; a digest is scanned once per run. syft and grype run under `env -i` (PATH, a HOME inside the run, TMPDIR, proxy and certificate variables), update checks off, no registry credential. Reasons: `built by Nix`, `registry unreadable`, `scan failed`, `skipped`. A failing image never fails `cve`. Comparison: `image_comparison` in `src/jq/images.jq`, called by `src/cve.jq` with `--argjson images true`, `deploy` only; there a scanned image with `pinned: false` on either side makes it `degraded`. The `update` state has no images (`images`, `imagesDb` null; also when it is a copy of `main`).
- KEV cache: `$TABULARIUM_STORE/.kev/catalogue.json`, refreshed after 24 h by a public download (nothing is sent); without catalogue the export has `rule.kev` null and `exploited, no fix` is `?`. A download (or a cache) is valid only if its reduction is: `catalogVersion` matching `[0-9A-Za-z._-]+`, entries kept when `cveID` looks like `CVE-N-N`, at least one; else not installed (a cache that fails is treated as absent). `curl --max-filesize 50 MiB`.
- `urgent` export: `$TABULARIUM_STORE/<repo>/urgency/<YYYYMMDDTHHMMSSZ>.json`, predicate type `https://github.com/gfriloux/tabularium/predicates/urgency/v0.1`. Per host: `scan` (the cve export it comes from), `scanAgeDays`, `coverage`, `unknown`, `degraded`, and when `covered`: `urgent`, `severeNotExposed`, `severeNoImageFix` (null for a scan made before images), `exposure` (`known`/`unknown`), `exposureEntries`, `images` (`{declared, scanned, notScanned: [{name, reason}], mainNotScanned}`, null when nothing says how many), `exploitedNoFix`. Entries: `{id, package, version, severity, …}`; image entries add `image` (container name); those of `urgent` and `severeNotExposed` also `tier: "image"`, `action: "deploy"`; those of `severeNoImageFix` and `exploitedNoFix` also `fixUnknown`; `severeNoImageFix` also `fix` (grype's state). Never `0` for something unknown (`?`), never an old figure (`outdated (tabularium urgent)`, `?` when the scan predates the deploy).
- `vex` (`src/jq/vex.jq`, `except` / `vex_file` / `vex_documents` in `src/tabularium.sh`, [docs/exceptions.md](docs/exceptions.md)): OpenVEX document per host, `$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json`, plain OpenVEX written with `jq` (no new dependency; `vexctl` can edit it), never committed. Two gestures: `not_affected` + `justification` (one of OpenVEX's five labels, permanent) and `under_investigation` + `status_notes: review by YYYY-MM-DD: <reason>` ("later", expired the day after the date, UTC, clock `TABULARIUM_NOW`); `affected`/`fixed` ignored. A statement names a CVE (`vulnerability.name`) and products: `https://github.com/gfriloux/tabularium/products/host/<host>` (own entries, not the containers) or `…/container/<name>`, optionally `pkg:generic/<package>` subcomponents (name alone). Matched per product: a statement's `targets` are `[{place, packages}]`, one per product (`packages` `[]`: every package of that place); `vex_match` needs one target with the entry's place and package. Valid when the host of the IRIs is the document's, the justification or the dated notes are right; else listed in `exceptions.invalid`, excepting nothing. Precedence: `not_affected`, then the newest `timestamp`, then the last in the file. `vex_documents` hands `{<host>: <document>}` to `urgency.jq` (a file that is not JSON is `null`). jq 1.8.2 aborts when a module reached only through another module (not also included by the main program) has a top-level function calling another top-level function of its own: `vex.jq` (main → `urgency.jq` → `vex.jq` in `status.jq`) spells the host IRI prefix in two places, no call between its top-level definitions; `text.jq` (`table` calls `clean`) is fine, programs include it directly.
- `exceptions` in the rule (`apply_exceptions`, `host_exceptions` in `src/jq/urgency.jq`): after the four lists are final, an entry matched by an active statement leaves its list for `excepted` with `exception: {kind: "not_affected"|"later", justification, reason, reviewBy, from}`; matched only by expired statements it stays with `exceptionExpired: <date>`. Figures and exit code are computed after the move: an excepted KEV entry no longer gives 10. Counts are entries (image entries once per CVE and container). Export, per covered host: `excepted` (`[]` without file) and `exceptions: {file, unreadable, statements (0 without document, null unreadable), invalid: [{index, vulnerability, why}], nextReview}` (`nextReview`: earliest review date of a `later` that excepts an entry); predicate type stays `v0.1`, an export without them reads as "no exception". No file: nothing. Unreadable file (not JSON, no `@context` `https://openvex.dev/ns…`, no `statements` array, several documents): nothing excepted, stderr `tabularium: exceptions of <host> unreadable`, `excepted` cell `?`, exit class 11. `status` (the shell's day, `TABULARIUM_NOW` else `date -u`, passed to jq) and the site (generation time) read a `nextReview` before today as `outdated (tabularium urgent)` (`-` on the site). The `excepted` cell is `excepted_cell` in `urgency.jq`, mirrored in `web/src/view.rs`.
- `coverage` values: `covered` (lists present), `stale` (scan of another toplevel), `never` (no scan), `not scanned` (deployed state skipped or failed), `no record` (record file unreadable; no lists, `?`, scan `never`, exit 11). Hosts are listed in `keys` order, as `status`. Entries of a cve export without a string `id` and `package` are ignored.
- `clean` (`src/jq/text.jq`): every text of an export that `status`, `urgent` and `cve` print has its control characters (U+0000 to U+001F, U+007F to U+009F) replaced by `?`.
- `web` output: default `$TABULARIUM_STORE/.web`, marker `.tabularium-web`. Refused (exit 1): a non-empty directory without the marker, an explicit `--out` inside a git checkout, a path without final name or with `..`. The whole site is written aside, then swapped.
- `web` is a function of the store only: no `git`, no `nix`, no network. It reads every repository of the store (hence the store key, see open items).
- Large JSON (cve states, exports) never goes through a command-line argument (128 KiB cap): files, `jq -s`, or stdin.
- Important packages (`src/important.nix`): `environment.systemPackages`, home-manager `home.packages`, `.package` of enabled `services`/`programs`/`virtualisation`, the kernel.
- Dirty = `git diff --quiet HEAD` fails. Untracked files do not count (flakes ignore them).
- Presence in the store: `in_store` (`nix path-info` exits 0 for a missing path and reports it as `null`).
- Subject = toplevel store path, digest `sha256` = NAR hash in hex (`nix path-info --json --json-format 2`).
- Predicate type: `https://github.com/gfriloux/tabularium/predicates/deployment/v0.1`.
- `TABULARIUM_NOW` overrides the timestamp (tests only).

Consumer: `gfriloux/nixos` wraps every `just install*` recipe with
`tabularium record <Host> --`; `tabularium` comes from the nixos devShell
(direnv). Merged in gfriloux/nixos#131; its input follows this repo's
default branch, `main`.

## Known differences between `status` and the site

| Case | Site | `status` |
|---|---|---|
| Newest record unreadable | Shows the older record | `never` |
| Newest cve export unreadable, no usable one | Falls back to an older readable export | `?` figures, scanned `never` |
| cve export whose predicate is not an object | Skipped | `null` predicate: `never`; string, number or array: jq error, `status` fails |
| Freshness host entry without nixpkgs lag, export older than the deploy | `?` | `stale` (both show `?` when the export is newer) |
| `[+N uncertain]` | Not on the fleet page | Shown |
| `exploited, no fix` | A fleet column (`?` unknown, `-` outdated) | No column (in `urgent` and `status <host>` only) |
| Host without any readable record | Absent | `-` cells; in `urgent`: `?`, `no record`, exit 11 |
| `severe, no image fix` | A fleet column (`?` unknown, `-` outdated) | No column (in `urgent` and `status <host>` only) |
| `excepted` | A fleet column (`?` unreadable file, `-` outdated) | No column (a line of `status <host>`; a column of `urgent`) |
| `main moved since scan` | Shown when a freshness export newer than the scan names another `main` commit; says nothing otherwise | Compares with the local `main` |

## Tests

`nix flake check` runs everything: STC purity seals (`nix`, `gitleaks`,
`markdown -d MD013,MD033`) plus one derivation per test in `tests/`.

| Test | Covers |
|---|---|
| `web_crate` | `web/tests/*.rs`, run by `cargo test` |
| `tests/web.nix` | Parity: `tabularium status` and the site show the same figures for one store; usage; default output |
| `tests/urgency-rule.nix` | `src/jq/urgency.jq` alone |
| `tests/urgent.nix` | `tabularium urgent`: KEV cache, export, exit codes, exposure, exceptions (lines, unreadable file, `status <host>`) |
| `tests/urgent-prelude.nix` | Shell helpers and fixtures shared by `urgent.nix` and `except.nix` (store, scans, KEV, OpenVEX) |
| `tests/except.nix` | `tabularium except`: document written and appended, refusals, `--list`, warning for a statement that matches nothing |
| `tests/vex-jq.nix` | `src/jq/vex.jq` alone (`vex_product`, `vex_readable`, `vex_statements`, `vex_match`) |
| `tests/exposure.nix` | `src/exposure.nix` and `src/module.nix` on real NixOS evaluations (self-enabled services, home-manager, corrections, module inert) |
| `tests/exposure-jq.nix` | `src/jq/exposure.jq` alone (`exposure_entries`, container entries, `store_name`) |
| `tests/images-jq.nix` | `src/jq/images.jq` alone (`image_ref`, `oci_platform`, `grype_cves`, `grype_db`, `image_comparison`) |
| `tests/cve.nix` | `tabularium cve`, exposure per state, corrections read on `main` |
| `tests/store-helpers.nix` | Hand-written store (`rec`, `fresh`, `cvex`) shared by `status.nix` and `web.nix` |

- `tests/lib.nix` builds its own instance of the script with a **fake `nix`**
  (writeShellApplication prepends runtimeInputs to PATH, so a fake on PATH
  would be shadowed). The fake mimics nix 2.34: it rejects `path-info --json`
  without `--json-format 2`. Real `nix eval` / `path-info` are only exercised
  by hand on exampleHost.
- It also has a fake `curl` (serves `$FAKE_GH/<api path>`, and `$FAKE_KEV` for the CISA URL) and a `lock`
  helper to write a `flake.lock`; `FAKE_NIX_EVAL_FAIL` makes the fake
  `nix eval --json` fail.
- Fake `nix build` logs its arguments to `$TMPDIR/nix-build.log` and serves a
  3-component CycloneDX fixture. `FAKE_NIX_TOPLEVEL` overrides the evaluated
  toplevel, `FAKE_NIX_MISSING` makes `path-info` report a missing path (exit 0, `null`).
- Lot 4 fakes: `vulnxscan` serves `$FAKE_VULNX/<toplevel basename>.csv` (+ `.log`)
  and logs calls to `$TMPDIR/vulnxscan.log`; fake `nix` maps `?rev=<sha>` to
  `$FAKE_NIX_TOPLEVELS/<sha>` and `--override-input` to `$FAKE_NIX_TOPLEVELS/update`,
  serves `$FAKE_NIX_IMPORTANT/<basename>.json`, `FAKE_NIX_TO_BUILD` drives
  `build --dry-run`, realisations go to `$TMPDIR/nix-realise.log`.
  `important.nix` and `cve.jq` are also tested alone (`tests/important.nix`,
  `tests/cve-diff.nix`).
- Exposure fakes: `$FAKE_NIX_EXPOSURE/<toplevel basename>.json` serves `nix eval … exposure.nix` (the corrections call takes its `.corrections`), `FAKE_NIX_EXPOSURE_FAIL` (`1`: every call, `main`: the corrections call) makes it fail, `$FAKE_NIX_CLOSURE/<basename>` serves `nix path-info -r` (else the path itself), `FAKE_NIX_PATH_INFO_FAIL=<basename>` makes `nix path-info -r` fail when one of its paths has that basename. The exposure fixture also serves `containers` and `platform` (default none, `x86_64-linux`).
- Image fakes (`syft`, `grype`, run under `env -i`, so fixtures sit in fixed places under `$TMPDIR`): `syft` serves `$TMPDIR/syft/<image with [^A-Za-z0-9._-] as _>.cdx.json` (+ `.syft.json`) and logs to `$TMPDIR/syft.log`; `grype sbom:<inventory>` serves `$TMPDIR/grype/<metadata.component.name>.json` and logs to `$TMPDIR/grype.log` with `db update` lines; `$TMPDIR/grype-db-fail` makes the update fail. Both exit 97 on an update check left on or a caller credential (`SYFT_REGISTRY_*`, `GRYPE_REGISTRY_*`); `grype` also on a database outside the store and on a scan that would update it.
- Exceptions: documents are written by hand under `$TABULARIUM_STORE/nixos/vex/<host>.openvex.json` (`tests/urgent-prelude.nix`, `tests/except.nix`); `TABULARIUM_NOW` drives expiry in `urgent`, `status`, `web` and `except` (a review date is compared with its UTC day).
- `mkTest name script`: fresh git repo named `nixos`, one committed `flake.nix`,
  `TABULARIUM_STORE=$TMPDIR/store`, helper `records` counts deployment records.
  Tests about `sbom` itself record with `--no-sbom`.
- Never assign `$out` inside a test script: it is Nix's output path.
- Never assert with a bare `! cmd`: a negated command cannot fail a script
  under `errexit`. Use `absent <pattern> <file>` (`mkTest`) or
  `if …; then exit 1; fi`.
- `writeShellApplication` sets `errexit`, `nounset`, `pipefail`: guard commands
  that may fail (see `last`, which tests the directory before `find`).

## Decisions (owner) — do not revisit without asking

- Deploy with **deploy-rs** (gfriloux/nixos#89), push from exampleHost. No
  comin, no pull GitOps. Build signing is a future goal.
- tabularium **wraps** the deploy command; it never deploys, commits, tags or
  pushes. The owner always pushes.
- Nothing is stored on the hosts; no credentials on the hosts; never log into a
  host to learn its state.
- **CycloneDX** for composition (SBOM, compliance), Nix facts as
  `properties` under the registered `nix:` namespace. **in-toto** for claims
  about an artifact (deployments). They nest: in-toto can wrap a CycloneDX BOM.
- Vulnerability data is never public. SBOM/CVE are recomputed from a commit;
  VEX statements are **OpenVEX** files (owner, 2026-12-06), kept in `.tabularium`.
- Rejected: Dependency-Track (v5 needs Postgres, no OpenVEX), crystal-forge
  (central), comin, nix-topology, trivy (compromised 2026-03-19).
- Personal project for now; it prefigures professional choices, hence standards.

## Open items, in order

1. Lot 4 (CVEs, important bumps), the CLI view (`status`) and the web view are done. SBOM at `record` is done (2026-12-06): hosts get a current SBOM at their next deploy. The urgency signal (piece 1) is done (2026-12-07, [spec](docs/superpowers/specs/2026-12-07-urgent-design.md)). Exposure (piece A) is done (2026-12-19, [spec](docs/superpowers/specs/2026-12-15-exposure-design.md)); Container images (piece B) are done (2026-12-20, [spec](docs/superpowers/specs/2026-12-20-images-design.md), [docs/images.md](docs/images.md)); Exceptions on one CVE (piece C) are done (2026-12-20, [spec](docs/superpowers/specs/2026-12-20-exceptions-design.md), [docs/exceptions.md](docs/exceptions.md)); next the `update` state with every input. Exceptions, known limits kept open: no command removes a statement (edit the file); two concurrent `except` runs can lose an update; no progress line during image scans. Not verified yet on a real host: `src/exposure.nix` and `nix path-info -r` only run against a fake `nix` in the tests, apart from the NixOS evaluations of `tests/exposure.nix`; `syft` and `grype` only run against fakes in the tests (measured on one host with 9 images, 2026-12-20: first `cve` 35 min, later ones 17 min 40 s of which about 6 min 30 s for the images, memory peak under 1 GiB; [docs/images.md](docs/images.md)); the consumer change (import the module, declare corrections) belongs to `gfriloux/nixos`. Then, owner's call: the store key (checkout dirname) before the collecting API. Kept for later: packages without CPE in nixpkgs (imagemagick, libsndfile, glib, p7zip, unzip…) and those only reached through string contexts stay bare in the SBOM; `product` of a CPE defaults to `pname` (`git-scm:git-minimal`); report the bombon merge upstream; sbomnix has many guessed CPE (376/481 vendor = product); kernel CVE counts do not move with kernel bumps (193 on 6.18.57 and .60); sbomnix also ships `vulnxscan-diff`.
2. **Polish, later** (POC first, owner 2026-11-07). GPG-signed commits need the owner's key: agents stage, the owner or the main session commits. Review minors:
   `deployedAt` is the start time; `last` takes any `*.json`; store key is
   the checkout dirname; host not validated (`--allow-dirty` as host); fake
   `nix` ignores cwd; other flake inputs (home-manager, stc…) in freshness; `design.md` still says lot 1 waits for #89; nixos
   `nh os switch .` picks the host by hostname, not `-H`.
   Lot 2 minors: head == locked rev still fetches the commit date;
   compare without `per_page=1`; no test for `diverged`; `nixpkgs-unstable`
   and `-small` branches not handled; offline `nix eval` needs inputs local.
   Deployed ≠ booted: after a `switch` the old kernel runs until reboot,
   and tabularium cannot tell without logging into the host.
   Lot 3: licences on 177/1519 components only (none on linux, openssl,
   samba, tailscale); container images are scanned
   (`tabularium cve`, [docs/images.md](docs/images.md)), their inventories are not on the site's SBOM pages;
   images built by Nix and private registries are not scanned.

## Related

- gfriloux/nixos#89 — deploy-rs study (magic rollback, `confirmTimeout = 120`
  for Tailscale, only `deploy-schema` from `deployChecks`).
- gfriloux/stc#146 — ANSSI-BP-028 matrix generated from a Nix evaluation;
  feeds lot 5 (compliance).
- gfriloux/noosphere — DMS widget tracking flake input lag; possible consumer.

## Owner preferences

- One change at a time; wait for explicit validation before the next.
- Explain non-obvious calls before making them.
- fish shell everywhere: docs and commands in fish syntax.
- Docs are terse: tables and commands, not prose.
- `gh` with `--body-file`, never inline `--body`.
- Never run `git push`. Never SSH into hosts; give the command and wait.
