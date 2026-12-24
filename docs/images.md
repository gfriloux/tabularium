# Container images

`tabularium cve <host>` scans the images each state declares
(`virtualisation.oci-containers.containers`) and judges their CVEs with the
rule of [exposure.md](exposure.md).

## What is scanned

| Image | Scanned | `reason` when not |
|---|---|---|
| `name@sha256:<64 hex>` or `name:tag@sha256:…` | yes, inventory cached | |
| Tag only | yes, at today's digest, never cached; `deployed → main` `degraded` (`[degraded: image <name> not pinned]`) | |
| `imageFile` or `imageStream` (built by Nix), no `image` string | no | `built by Nix` |
| Private registry, registry down, inventory that is not CycloneDX | no | `registry unreadable` |
| grype fails (exit code, unreadable report, report without `matches`) | no | `scan failed` |
| `--no-images` | no, nothing downloaded | `skipped` |
| State `skipped` or `failed`, or containers that do not evaluate | `images` null | |
| State `update` | never (`images`, `imagesDb` null): `main → update` does not compare images | |
| Containers outside `virtualisation.oci-containers` | no | |
| A newer image in a registry | not looked for (Renovate's work); `main`'s declaration is judged | |

An image that is not scanned is named, never counted as clean. A failing image
never fails `cve`: export written, exit 0, the last 20 lines of the tool on
stderr (`<state>: <container>: …`), never in the export.

## Files and network

| What | Where | Size |
|---|---|---|
| Inventory (syft, CycloneDX) | `$TABULARIUM_STORE/.images/<hex>.<platform>.cdx.json`, `<platform>` is `linux_amd64`, `linux_arm64` or `any` | per image |
| grype database | `$TABULARIUM_STORE/.grype/` | 1.2 GB downloaded, 4.3 GB on disk |
| Work of one run (syft cache, empty Docker config, home) | temporary directory | removed at the end |

| Leaves the machine | To |
|---|---|
| Registry pulls of the declared images (syft) | each image's registry |
| grype database, one `grype db update` per run | grype's public database |

Nothing about the fleet is sent. syft and grype run with an emptied
environment (`env -i`): `PATH`, a `HOME` inside the run, `TMPDIR`, the proxy
and certificate variables of the caller, plus the tools' own settings:
`SYFT_CHECK_FOR_APP_UPDATE` and `GRYPE_CHECK_FOR_APP_UPDATE` (`false`), and
`GRYPE_DB_CACHE_DIR`, `SYFT_CACHE_DIR`, `DOCKER_CONFIG`, `REGISTRY_AUTH_FILE`,
`XDG_RUNTIME_DIR`, these paths all inside the store or the run. No registry credential is read, even
when one exists on the machine (docker, podman, `SYFT_REGISTRY_*`). Both tools
have their update check off. The platform asked is the host's
(`nixpkgs.hostPlatform`, else the system of the evaluated `pkgs`).

An inventory is keyed by digest and platform: a pinned digest is often a
multi-arch index. It is written once and never recomputed:

```fish
rm $TABULARIUM_STORE/.images/<hex>.linux_amd64.cdx.json
```

## Time

| Step | Measured |
|---|---|
| grype, one scan | 112 s (it reads its whole database at each start) |
| grype, two scans in parallel | 113 s |
| Database, first download | 3 to 6 min |
| syft, small public image | 4 s |
| syft, large image | 77 s |

A digest is scanned once per run, whatever the states or containers that name
it. grype results are not cached (the database moves daily). `grype db update`
runs once per run, at the first state with an inventory to scan: both sides of
`deployed → main` are matched against the same database. A failed update is not
fatal (not retried in the run) and prints `<state>: grype db update: …` on
stderr. Scans run 4 at a time, auto-update off.

| Run | What runs | Measured |
|---|---|---|
| First ever | database download, syft on each image, grype scans | download 3 to 6 min, then as below |
| A later one | grype scans (inventories cached), 4 at a time, per state with images | about 2 min per batch of 4 |
| Pinned image already scanned in the run | nothing | 0 |
| Tag-only image already scanned in the run | syft again (the digest is only known from the registry), no grype when the digest is the same | syft time |

Measured on a host with 9 images, all pinned (2026-12-20, workstation, `cve` with builds):

| Run | Total | `deployed` state | `main` | `update` | Memory peak |
|---|---|---|---|---|---|
| First (database download, 9 inventories) | 35 min 00 s | 26 min 24 s | 3 min 53 s | 3 min 30 s | 962 MiB |
| Second (inventories cached, database current) | 17 min 40 s | 10 min 20 s | 3 min 39 s | 3 min 27 s | 735 MiB |

| Figure | Value |
|---|---|
| Images, each later run | about 6 min 30 s (3 batches of grype) |
| Images, first run only | about 16 min more (database, syft) |
| `.images` | 6.5 MiB |
| `.grype` | 4.1 GiB (1.2 GiB on a compressing filesystem) |

Nothing is printed while the images of a state are read.

## What the commands show

| Command | Images |
|---|---|
| `tabularium cve <host>` | for `deployed → main` only, when the comparison has images, `images: fixed N, new N, remaining N` plus `, added: …`, `, removed: …`, `, not compared: …`; `[degraded: image <name>]` (partial), `[degraded: image <name> not pinned]`; `<state>: image <name> not scanned (<reason>)` |
| `tabularium urgent` | column `severe, no image fix` (one per CVE and container, however many packages name it, minus those the distribution will not fix); `[N images not scanned]` after the scan date (`[1 image not scanned]` for one) |
| `tabularium urgent <host>` | `<container>: <package>` on image entries, list `severe, no image fix` (per container a line `<container>: N (fix upstream N, no fix known N, fix unknown N)`, then one line per CVE with its packages; the fix once when they agree, per package otherwise; a CVE whose every package is `wont-fix` in grype is counted apart: header `(N; M the distribution will not fix)`, `<container>: N (…; M will not fix)`, not listed), `containers: N images, M scanned, K not scanned (<name>: <reason>)`, `main: <name>: <reason>` lines (indented) |
| `tabularium status <host>` | line `severe, no image fix` (`?` when no image is scanned) |
| `tabularium web` | fleet column and marker; host page: table of images (name, image, pinned, status, CVE count) and the list |

## Comparison (`deployed → main`, per container name)

| Case | Result |
|---|---|
| Same digest, both scanned | `same`: its CVEs are `remaining` |
| Different digests, both scanned | `changed`: `fixed`, `new`, `remaining` by `(id, package)` |
| Exactly one side scanned | `partial`: nothing fixed nor new; comparison `degraded` |
| A scanned image named by a tag only, on either side | comparison `degraded` (`image <name> not pinned`): the host may run another image than the one scanned |
| Neither side scanned | `not scanned`: no claim, not `degraded`; named in `not compared` |
| Only in `deployed` | `removed`: its CVEs are in no list |
| Only in `main` | `added`: its CVEs are `new` |

`main → update` does not touch images.

## Rule

An image CVE is judged on the deployed state, matched to exposure by
container name (`openssl` in an image is not `openssl` on the host). Exposure
unknown is judged exposed.

| Case | Class |
|---|---|
| Fixed by deploy, in KEV | `urgent`, action `deploy` |
| Fixed by deploy, severity ≥ 9, container exposed | `urgent`, reason `severity`, `via` the container |
| Fixed by deploy, severity ≥ 9, container not exposed | `severe, not exposed` |
| Not fixed by deploy, in KEV | `exploited, no fix` |
| Not fixed by deploy, severity ≥ 9, container exposed, not in KEV | `severe, no image fix` |
| Not fixed by deploy, severity ≥ 9, container exposed, not in KEV, grype `wont-fix` on every package of the CVE | counted apart (`will not fix`), out of the figure; the export and the site list keep it |
| Not fixed by deploy, severity ≥ 9, container not exposed | not listed |
| Excepted by the owner (`tabularium except <host> <CVE> --container <name> …`) | leaves its list for `excepted`, see [exceptions.md](exceptions.md) |
| Container removed by `main` | not listed |
| Deployed image not scanned | nothing claimed; `[N images not scanned]` |
| Images declared, none scanned (`--no-images`, every image failed) | `severe, no image fix` is `?`, `urgent <host>` says `severe, no image fix: ? (no image scanned)`; one scanned image keeps the figure |
| `main`'s image not scanned, or no comparison entry for the container | KEV and severe-exposed CVEs stay in their "no fix" list, marked `fix unknown` |

`severe, no image fix` does not change the exit code of `urgent` (10 only for
`urgent`); an urgent image CVE gives 10. Images not scanned never change the
exit code (neither 10 nor 11). One source (grype): no tier.

| Fix text | Meaning |
|---|---|
| `fix upstream` | grype knows a fixed version; the image's publisher is late |
| `no fix known` | grype knows none |
| `fix unknown` | `main`'s image was not scanned, or the deploy comparison has no entry for the container |

## Declare a container not exposed

A container is exposed unless the owner says otherwise, with a reason, in the
same option as services. A package correction (`tabularium.exposure.curl`)
does not reach images.

```nix
{
  # Deduced as exposed (a declared container), but no published port.
  tabularium.exposure.redis = {
    exposed = false;
    reason = "no published port, reached by the application only";
  };
}
```

Rescan after the commit on `main`: `tabularium cve <host>`, then
`tabularium urgent`.

## Limits

| Limit | Effect |
|---|---|
| Two `tabularium cve` at once | share `.grype`; worst case `scan failed` |
| An interrupted run | leaves temporary directories, `.images/.new.*` files, and up to 4 grype processes that finish on their own |
| Images built by Nix, private registries | not scanned |
| One source (grype) | no `solid`/`triage` tier |
| Ports are not read | a sidecar without a published port is exposed until declared |
| A scan made before images | every declared image counts as not scanned |
