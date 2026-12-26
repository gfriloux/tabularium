# The store

`${TABULARIUM_STORE:-$HOME/.tabularium}`: plain files, written by tabularium,
readable by anything. It lives on the machine that deploys. It is never
committed: it holds the fleet's vulnerability picture.

```fish
set -x TABULARIUM_STORE ~/records
```

## Layout

`<repo>` is the directory name of the checkout.

| Path | Written by | Content |
|---|---|---|
| `<repo>/deployments/<host>/<YYYYMMDDTHHMMSSZ>.json` | `record` | One record per deployment |
| `<repo>/freshness/<YYYYMMDDTHHMMSSZ>.json` | `freshness` | Lag of inputs and hosts |
| `<repo>/sbom/<host>/<commit>.cdx.json` | `sbom`, `record` | SBOM of the host at that commit |
| `<repo>/cve/<host>/<YYYYMMDDTHHMMSSZ>.json` | `cve` | Three scanned states, two comparisons |
| `<repo>/urgency/<YYYYMMDDTHHMMSSZ>.json` | `urgent` | The fleet's urgency |
| `<repo>/vex/<host>.openvex.json` | `except`, or by hand | The host's exceptions |
| `.images/<hex>.<platform>.cdx.json` | `cve` | Inventory of one container image, by digest |
| `.grype/` | `cve` | grype's database, 4.3 GB on disk |
| `.kev/catalogue.json` | `urgent` | CISA KEV catalogue, refreshed after 24 h |
| `.heads.json` | `cve` | Heads of the root `github` inputs (`owner/repo@ref`), reused for 1 hour |
| `.web/` | `web` | The static site |

Timestamps are UTC and sort by name: the newest file is the last one.

## Formats

| File | Format | Predicate type |
|---|---|---|
| Deployment record | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/deployment/v0.1` |
| Freshness export | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/freshness/v0.1` |
| CVE export | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/cve/v0.1` |
| Urgency export | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/urgency/v0.1` |
| SBOM, image inventory | CycloneDX | |
| Exceptions | OpenVEX v0.2.0 | |

## A deployment record

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "/nix/store/…-nixos-system-skitarii-…",
      "digest": { "sha256": "<NAR hash, hex>" }
    }
  ],
  "predicateType": "https://github.com/gfriloux/tabularium/predicates/deployment/v0.1",
  "predicate": {
    "host": "skitarii",
    "repository": "nixos",
    "gitCommit": "<commit>",
    "dirty": false,
    "deployedAt": "2026-12-24T09:12:00Z",
    "command": ["deploy", ".#skitarii"]
  }
}
```

The subject is the toplevel store path. `deployedAt` is the start of the
deploy.

## Read it yourself

```fish
jq '.predicate | {host, gitCommit, deployedAt}' ~/.tabularium/nixos/deployments/skitarii/*.json
jq '.predicate.hosts | map_values(.urgent | length?)' (ls ~/.tabularium/nixos/urgency/*.json | tail -n 1)
jq '.components | length' ~/.tabularium/nixos/sbom/skitarii/*.cdx.json
```

| Export | Top of the predicate |
|---|---|
| freshness | `mainCommit`, `generatedAt`, `inputs`, `hosts` |
| cve | `host`, `generatedAt`, `mainCommit`, `states` (`deployed`, `main`, `update`), `comparisons` (`deploy`, `update`) |
| urgency | `generatedAt`, `rule`, `hosts` |

## How files are written

| Rule | Effect |
|---|---|
| Written aside, then linked | A file appears whole or not at all |
| Never overwritten | A record or an export that exists is kept; `record` exits 3 |
| One file per run | History is the list of files |
| Exceptions | The one file that is edited: `version` incremented at each write |

## What to keep

| Content | If lost |
|---|---|
| `deployments/` | The deployment history is gone: nothing else records it. Back it up |
| `vex/` | The owner's judgements are gone. Back it up |
| `sbom/`, `cve/`, `freshness/`, `urgency/` | Recomputed by their command; past exports are lost as history |
| `.images/`, `.grype/`, `.kev/`, `.heads.json`, `.web/` | Caches: downloaded or generated again |

## What to delete

| To | Delete |
|---|---|
| Recompute an SBOM (after a bombon change) | `<repo>/sbom/<host>/<commit>.cdx.json` |
| Rescan an image from the registry | `.images/<hex>.<platform>.cdx.json` |
| Force a KEV download | `.kev/catalogue.json` |
| Resolve the heads of the inputs again before the hour | `.heads.json` |
| Remove an exception | its statement in `<repo>/vex/<host>.openvex.json` (no command does it) |
| Free disk space | `.grype/`, downloaded again at the next `cve` |

## Privacy

| Data | Leaves the machine |
|---|---|
| Records, SBOMs, exports, exceptions | Never |
| Component list of a host | Only with `cve --osv`, to api.osv.dev |
| Names of the declared images | To their registries, when `cve` pulls them |
| Revisions of nixpkgs, names of the root `github` inputs | To the GitHub API (`freshness`, `cve`) |

When the store sits inside a repository, git-ignore it.
