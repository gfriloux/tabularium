# Commands

```text
tabularium record <host> [--allow-dirty] [--no-sbom] -- <command...>
tabularium last <host>
tabularium freshness
tabularium sbom <host> [--build]
tabularium cve <host> [--no-build] [--osv] [--no-images]
tabularium status [<host>]
tabularium urgent [<host>] [--notify]
tabularium except <host> <CVE> [--container <name>]... [--package <name>] --not-affected <justification> [--reason <text>]
tabularium except <host> <CVE> [--container <name>]... [--package <name>] --later <YYYY-MM-DD> --reason <text>
tabularium except <host> --list
tabularium notify --test [<name>]
tabularium web [--out <dir>]
```

Every command runs inside the checkout of the fleet's flake. A wrong
invocation prints this usage and exits 64.

## At a glance

| Command | Reads | Writes | `nix` | Network |
|---|---|---|---|---|
| `record` | the working tree | a deployment record, then an SBOM | yes | none of its own |
| `last` | newest record | nothing | no | none |
| `freshness` | `flake.lock` on `main`, records | a freshness export | yes | GitHub API |
| `sbom` | newest record | an SBOM, once per commit | yes | none |
| `cve` | newest record, `main` | a cve export, image inventories | yes | GitHub API, vulnerability databases, image registries; api.osv.dev only with `--osv` |
| `urgent` | cve exports, exceptions, seen states | an urgency export, seen states | no | CISA KEV download, cached 24 h; the channels with `--notify` |
| `status` | exports | nothing | no | none |
| `except` | newest record, urgency export | the host's OpenVEX document | no | none |
| `notify` | `notify.json` | nothing | no | the channels |
| `web` | the whole store | a static site | no | none |

Paths and formats of what is written: [store.md](store.md).

## Environment

| Variable | Effect |
|---|---|
| `TABULARIUM_STORE` | Store directory, default `$HOME/.tabularium` |
| `TABULARIUM_REPO` | Key of the repository instead of the one deduced from `origin`, e.g. `alpha/web`. See [store.md](store.md) |
| `TABULARIUM_NOTIFY` | Path of `notify.json`, default `$TABULARIUM_STORE/<repo>/notify.json`. See [notify.md](notify.md) |
| `GITHUB_TOKEN` | Optional. Without it the GitHub API allows 60 requests per hour |
| `TABULARIUM_NOW` | Overrides the clock (`YYYYMMDDTHHMMSSZ`). Tests only |

## record

```fish
tabularium record skitarii -- deploy .#skitarii
tabularium record skitarii --allow-dirty --no-sbom -- deploy .#skitarii
```

| Point | Behaviour |
|---|---|
| Dirty tree | Refused, exit 2. Dirty means `git diff --quiet HEAD` fails; untracked files do not count (flakes ignore them) |
| `--allow-dirty` | Deploys and records with `dirty: true`. No SBOM: no commit describes that tree |
| Unknown host | Fails before the deploy: the toplevel is evaluated first |
| The command | Runs with the terminal attached. Its failure is returned as is, nothing is recorded |
| Tree changed during the deploy | Not recorded, exit 4 |
| Record | Written whole or not at all, never overwritten (exit 3 if one exists for that second) |
| SBOM | Built right after, as `tabularium sbom <host>`, about 2 min. A failure only warns: the record stays, the exit code stays 0 |
| `--no-sbom` | Skips the SBOM |

The recorded date (`deployedAt`) is the start of the deploy.

## last

```fish
tabularium last skitarii
```

Prints `<commit> <deployedAt> [dirty]` of the newest record. Exit 1 when the
host has no record or the record does not read.

## freshness

```fish
tabularium freshness
```

| Table | Content |
|---|---|
| Inputs | Root nixpkgs inputs of `flake.lock` on `main`: branch, releases behind the current stable, lag behind upstream (`main→upstream`) |
| Hosts | Per host and input: nixpkgs of the last deployed commit against `main`'s (`deployed→main`), `never recorded` without a record |

Then `export: <path>`.

| Lag | Meaning |
|---|---|
| `behind 12d 340c` | 12 days, 340 commits behind |
| `up-to-date 0d 0c` | same revision |
| `ahead`, `diverged` | as GitHub's compare API says |
| `?c` | commit count unknown (API unreachable or rate-limited) |
| `unavailable` | upstream head unknown |
| `branch-changed` | the host was deployed from another nixpkgs branch |

Only root inputs locked on `github:nixos/nixpkgs` are listed. Exit 1 without a
`main` branch or a `flake.lock` on `main`; exit 0 whenever an export is
written, even partial.

## sbom

```fish
tabularium sbom skitarii
tabularium sbom skitarii --build
```

CycloneDX SBOM (bombon) of the toplevel of the newest record, at its commit.
Prints `components`, `purl`, `cpe` and `licenses` counts, then `export: <path>`.

| Case | Result |
|---|---|
| SBOM of that commit already in the store | Reused as is. Delete the file to recompute it |
| Dirty record | Exit 2 |
| Commit missing from the clone | Exit 1 |
| The commit evaluates to another toplevel than the record's | Exit 5 |
| Toplevel not in the local Nix store | Exit 6; `--build` builds the host |

## cve

```fish
tabularium cve skitarii
tabularium cve skitarii --no-build --no-images
```

Scans three states of the host and compares them:

| State | What |
|---|---|
| `deployed` | The toplevel of the newest record |
| `main` | The host at `main` |
| `update` | `main` with every root `github` input at the head it follows (its branch, else the default branch) |

| Comparison | Answers |
|---|---|
| `deployed → main` | What would a deploy fix? |
| `main → update` | What would an update of every input fix? |

Each comparison prints the CVEs fixed (by tier), new and remaining, the kernel
CVE counts apart, and the version bumps of important packages. `deployed → main`
adds an `images:` line. Then the exposure table of the deployed state and
`export: <path>`.

| Tier | A fixed CVE is |
|---|---|
| `solid` | reported by at least 2 sources |
| `triage` | reported by 1 source |
| `patch` | named by a nixpkgs patch file |

| Option | Effect |
|---|---|
| `--no-build` | A state that needs a local build is `skipped` instead of built |
| `--osv` | Also queries OSV. Off by default: it sends the host's component list to api.osv.dev |
| `--no-images` | No image is downloaded or scanned (`not scanned (skipped)`) |

| Line | Meaning |
|---|---|
| `update: 12 inputs, 4 moved (alpha, beta, nixpkgs, web)` | Root `github` inputs taken, those that moved. Absent when none is taken |
| `update: not moved: gamma (upstream unavailable), delta (kept), epsilon (not github)` | In this order, each by name. `kept`: moved upstream, left out by the fallback; `not github` (another type, an indirect input), `other host`, `pinned` (by rev): kept as locked |
| `update: all inputs failed (build), nixpkgs only` | The build with every input failed: `update` is `main` with `nixpkgs` alone |

| Marker | Meaning |
|---|---|
| `<state>: N derivations to build` | The state is not in the local store |
| `unavailable (<state>: <reason>)` | One side was `skipped` or `failed` |
| `[degraded: …]` | A source is missing on one side, an image is partial or not pinned |
| `<state>: image <name> not scanned (<reason>)` | See [images.md](images.md) |

Important packages: `environment.systemPackages`, home-manager
`home.packages`, the package of enabled `services`, `programs` and
`virtualisation` entries, the kernel.

Exit 1 without a record, a `main` branch or a `flake.lock` on `main`. Exit 0
whenever an export is written: a state may be `skipped` or `failed` inside it.
When a scanner fails, the end of its log goes to stderr, never to the export.

Heads of the inputs come from the GitHub API (`GITHUB_TOKEN` optional, needed
for a private repository), cached one hour in `.heads.json`
([store.md](store.md)). A head not resolved makes `main → update` `degraded` when the state is scanned; when no head resolves the state is `skipped (upstream unavailable)` and the comparison is unavailable.
`nix flake update` does not move an input pinned by rev, an indirect input follows the registry, an input of another host never reaches api.github.com: all three are skipped.
The fallback needs more than one moved input, `nixpkgs` among them.

Exposure: [exposure.md](exposure.md). Images, caches and measured times:
[images.md](images.md).

## urgent

```fish
tabularium urgent
tabularium urgent skitarii
tabularium urgent --notify
```

Computes the whole fleet from the stored cve exports and writes an urgency
export. Seconds, no `nix`.

A CVE is `urgent` when a deploy or an update fixes it and either:

| Reason | Condition |
|---|---|
| Exploited | listed in CISA KEV |
| Severe and exposed | severity 9 or more, on an exposed package or container |

| Column | Content |
|---|---|
| `urgent` | CVEs matching the rule |
| `severe, not exposed` | severity 9 or more, fixed, package not exposed, not in KEV |
| `severe, no image fix` | severity 9 or more on an exposed container, that the image on `main` does not fix |
| `exploited, no fix` | KEV entries of the deployed state that nothing fixes |
| `excepted` | entries moved aside by an exception, `[N expired]` |
| `scanned` | date of the scan, `[N images not scanned]` |

With `<host>`: each list in full, `via` (the exposed entries that reach the
package), the exposure table, the containers line, the `excepted` list.

| Line or option | Effect |
|---|---|
| `since <date>:` | Before `export:`, one line per change since the run before (`+` worse, `-` resolved, `?` unknown), or `since <date>: no change`. Absent on the first run |
| `--notify` | Before or after `<host>`. Sends the changes for the worse to the channels of `notify.json`, for the whole fleet. Nothing is sent without it |

Events, channels and `notify.json`: [notify.md](notify.md).

| Exit | Meaning |
|---|---|
| 0 | Nothing urgent |
| 10 | Something urgent |
| 11 | Something unknown: no KEV catalogue, a host not covered by a scan, a comparison unknown, an unreadable exceptions file |
| 12 | With `--notify`: neither 10 nor 11, and a delivery failed |
| 1 | Nothing recorded, or no record for `<host>`. With `--notify`: `notify.json` absent, unreadable or invalid, before anything is computed |

Only `urgent` gives 10. The three other lists never change the exit code, and
neither do images that were not scanned.

The kernel counts through KEV only.

## status

```fish
tabularium status
tabularium status skitarii
```

Reads exports only, about 0.5 s. Nothing is computed: figures come from the
newest `freshness`, `cve` and `urgency` exports.

| Column | Content |
|---|---|
| `deployed` | date of the newest record |
| `nixpkgs` | date of the nixpkgs the deployed toplevel was built from |
| `behind main` | lag of the deployed nixpkgs behind `main`'s |
| `urgent` | figure of the newest urgency export |
| `CVE fixed by deploy`, `by update` | counts by tier, `[degraded]`, `[+N uncertain]` |
| `scanned` | date of the cve export, `[main moved since scan]` |

Below the table: lag of `main` behind upstream, the `urgency:` line (date, KEV
version), and up to 5 CVEs fixed by deploy per host. With `<host>`: every fixed
CVE by tier, the bumps, and the `severe, not exposed`, `severe, no image fix`
and `excepted` lines.

| Cell | Meaning | Fix |
|---|---|---|
| `?` | unknown | run the missing command |
| `stale` | export older than the last deploy | `tabularium freshness`, `tabularium cve <host>` |
| `outdated (tabularium urgent)` | scanned again, or a review date passed, since `urgent` ran | `tabularium urgent` |
| `urgency: not computed (tabularium urgent)` | no urgency export | `tabularium urgent` |
| `no CVE scan (tabularium cve <host>)` | no cve export | `tabularium cve <host>` |

## except

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --container web --later 2027-03-01 --reason 'upstream image due in February'
tabularium except skitarii --list
```

Writes one OpenVEX statement about one CVE of one host. `urgent` applies it at
its next run. Options, refusals and the file: [exceptions.md](exceptions.md).

## notify

```fish
tabularium notify --test
tabularium notify --test team
```

Sends a test message to every channel of `notify.json`, or to the one named.
Prints one line per channel: `<name>  <type>  delivered` or `failed (<why>)`.
It reads `notify.json` only: no export, no seen state. Sending real news is
`tabularium urgent --notify`. Channels and the file: [notify.md](notify.md).

| Exit | Meaning |
|---|---|
| 0 | All delivered |
| 12 | A delivery failed |
| 1 | `notify.json` absent, unreadable or invalid, or a channel not named in the file |

## web

```fish
tabularium web
tabularium web --out ~/fleet-site
```

Static site of the store: fleet, hosts (images and exceptions tables), CVEs,
packages, SBOM inventory. No server: open the printed `site: <out>/index.html`
in a browser.

| Point | Behaviour |
|---|---|
| Default output | `$TABULARIUM_STORE/.web` |
| Scope | Every repository of the store |
| Refused, exit 1 | A non-empty directory the site did not write (no `.tabularium-web` marker), an explicit `--out` inside a git checkout, a path with `..` or without a final name |
| Write | The whole site is written aside, then swapped |

The site shows vulnerability data: do not publish it.

## Exit codes

| Code | Command | Meaning |
|---|---|---|
| 0 | all | Done. For `freshness` and `cve`: an export was written, possibly partial |
| 1 | all | No record, no `main`, no `flake.lock` on `main`, unreadable file, `notify.json` absent or invalid (`urgent --notify`, `notify`), refused output directory, not in a git checkout or no usable key (`web` excepted), the store of this repository still under its old directory name ([store.md](store.md)) |
| 2 | `record`, `sbom` | Dirty tree, dirty record |
| 3 | `record` | The file already exists |
| 4 | `record` | The tree changed during the deploy, not recorded |
| 5 | `sbom` | The evaluated toplevel is not the record's |
| 6 | `sbom` | Toplevel not in the local store, rerun with `--build` |
| 10 | `urgent` | Something urgent |
| 11 | `urgent` | Something unknown |
| 12 | `urgent --notify`, `notify` | A delivery failed (10 and 11 win over it) |
| 64 | all | Usage |
| other | `record` | The deploy command's own exit code |

## Limits

| Limit | Effect |
|---|---|
| Deployed is not booted | After a `switch` the old kernel runs until reboot; tabularium cannot tell |
| Store keyed by the `origin` remote | Renaming or moving the repository, or an ssh host alias, changes the key: an empty history until `mv` or `TABULARIUM_REPO` ([store.md](store.md)) |
| `update` state | Inputs that are not `github` stay as locked; a private repository needs `GITHUB_TOKEN`; builds more often than `main`'s state |
| `freshness` | Root nixpkgs inputs only; `nixpkgs-unstable` and `-small` branches not handled |
| Images built by Nix, private registries | Not scanned |
| Changes made on a host outside the deploy command | Not seen |
