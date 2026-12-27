# The store

`${TABULARIUM_STORE:-$HOME/.tabularium}`: plain files, written by tabularium,
readable by anything. It lives on the machine that deploys. It is never
committed: it holds the fleet's vulnerability picture.

```fish
set -x TABULARIUM_STORE ~/records
```

## Layout

`<repo>` is the key of the repository, each `/` written `+`
(`github.com/o/web` gives `github.com+o+web`). One key per repository, the same
in every clone and worktree.

| Source, in order | Key | Directory |
|---|---|---|
| `TABULARIUM_REPO` set | Its value as it is | `alpha/web` gives `alpha+web` |
| `origin` remote (`git config --get remote.origin.url`) is a network address | Host and path, userinfo and port dropped, slashes and one `.git` dropped, lowercased | `git@github.com:o/Web.git` gives `github.com+o+web` |
| No `origin`, or a local path (`/x`, `../x`, `x`, `file://…`) | Directory name of the main checkout (a linked worktree of a normal clone gets the main checkout's name; worktrees of a bare repository without `origin` each take their own directory name) | `web` |

| Point | Behaviour |
|---|---|
| Valid key | Segments joined by `/`, each matching `[A-Za-z0-9_-][A-Za-z0-9._-]*`, 256 characters at most; checked in the C locale, so every machine agrees |
| `TABULARIUM_REPO` | Checked as it is, not lowercased; empty counts as unset |
| Invalid | Exit 1: `tabularium: TABULARIUM_REPO is not a valid key`, or `tabularium: the origin remote gives no usable key, set TABULARIUM_REPO` (nothing of the address is printed) |
| Outside a git checkout | Exit 1: `tabularium: not in a git checkout`, even with `TABULARIUM_REPO` set |
| Network address | `ssh://`, `git://`, `http://`, `https://`, `git+ssh://`, `ssh+git://`, or the scp form `[user@]host:path` |
| Credentials | Userinfo and port are dropped, never written to the store, an export or a message. A secret placed in the path of the address is not detected and becomes part of the key: set `TABULARIUM_REPO` |
| `web` | Needs no key: lists every directory of the store, `+` shown as `/` |

```fish
set -x TABULARIUM_REPO alpha/web
```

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

## A store written before the key

Directories used to be named after the checkout (`web`). While the old
directory of this repository exists, every command that needs the store
stops, exit 1, before anything is written (`record`: before the deploy):

```text
tabularium: the store of this repository moved
  from: /home/u/.tabularium/web
  to:   /home/u/.tabularium/github.com+o+web
  run:  mv /home/u/.tabularium/web /home/u/.tabularium/github.com+o+web
```

| Point | Behaviour |
|---|---|
| Old directory | `$TABULARIUM_STORE/<name>` for two names, the working tree's root first, then the main checkout's (they differ in a linked worktree), when the newest record of its `deployments/` that names a commit (40 hex characters) names one this clone has; a file that is not a record is skipped; any other directory (no record, unknown commit) is another repository's and left alone. The first one recognised is named; the second comes at the next run |
| Not concerned | `web`, `notify --test` with `TABULARIUM_NOTIFY` set |
| New directory already exists | The last line is `merge the first into the second by hand, then remove it` |
| tabularium | Moves nothing itself |
| Comes back at every run | Another checkout of the same repository keeps writing a directory named like this checkout (a clone without `origin`, or with a local path as `origin`): give both the same key with `TABULARIUM_REPO` |
| Rollout | A consumer that pins tabularium keeps writing the old directory until its lock is updated: update the lock and move the directory in the same step |

Merge two directories by hand (two old clones of one repository, or an old
directory and a store already started under the key):

```fish
command cp -r --update=none ~/.tabularium/web2/. ~/.tabularium/github.com+o+web/
LC_ALL=C diff -rq ~/.tabularium/web2 ~/.tabularium/github.com+o+web
```

`command` skips a shell alias of `cp` or `rm`; `LC_ALL=C` keeps the messages of
`diff` in English, as quoted below. `--update=none` (coreutils 9.3 or later)
keeps the file already there. Records and exports carry a
timestamp in their name: they collide only on the same name (same host, same
second). `diff -rq` lists what the copy dropped: `Files … differ` for a name on
both sides with another content. `Only in <new>` lines are expected; no line
may read `Only in …web2`. The files that can differ are
`vex/<host>.openvex.json`, `notify.json` and `notify/` (and the `sbom/` caches,
same name, usually same content): merge those by hand. Then, and only then:

```fish
command rm -r ~/.tabularium/web2
```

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
    "repository": "github.com/o/web",
    "gitCommit": "<commit>",
    "dirty": false,
    "deployedAt": "2026-12-24T09:12:00Z",
    "command": ["deploy", ".#skitarii"]
  }
}
```

The subject is the toplevel store path. `deployedAt` is the start of the
deploy. `repository` is the key; exports written before the key keep the
directory name they had.

## Read it yourself

```fish
jq '.predicate | {host, gitCommit, deployedAt}' ~/.tabularium/github.com+o+web/deployments/skitarii/*.json
jq '.predicate.hosts | map_values(.urgent | length?)' (ls ~/.tabularium/github.com+o+web/urgency/*.json | tail -n 1)
jq '.components | length' ~/.tabularium/github.com+o+web/sbom/skitarii/*.cdx.json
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
