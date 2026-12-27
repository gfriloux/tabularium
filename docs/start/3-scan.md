---
time: "minutes"
needs: "a recorded deployment, a main branch with a flake.lock"
---

# Scan the host

Two commands look at what you deployed. `freshness` measures how far nixpkgs
lags behind. `cve` lists the CVEs that a deploy, or an update of the flake's
inputs, would fix. Run both after each deploy.

```fish
tabularium freshness
tabularium cve skitarii
```

| Command | Cost | Network |
|---|---|---|
| `freshness` | seconds | GitHub API |
| `cve <host>` | minutes: it builds `main` and `update` unless `--no-build` (17 min 40 s measured on a host with 9 images) | GitHub API, vulnerability databases, image registries |

`cve` is the slow step. Start it and do something else.

## freshness

`freshness` prints two tables, then `export: <path>`. The first compares the
nixpkgs of `main` with its upstream branch. The second compares, per host, the
nixpkgs of the deployed commit with `main`'s. A lag reads `behind 12d 340c`:
12 days and 340 commits behind.

Without `GITHUB_TOKEN`, the GitHub API allows 60 requests per hour. The token
is optional.

## cve

`cve` scans three states of the host:

| State | What |
|---|---|
| `deployed` | The toplevel of the newest record |
| `main` | The host at `main` |
| `update` | `main` with every root `github` input at the head it follows (its branch, else the default branch) |

Then it prints two comparisons. `deployed → main` answers "what would a deploy
fix?", `main → update` answers "what would an update of every input fix?". Each lists
the CVEs fixed, by tier, the new ones and the remaining ones. The exposure
table of the deployed state comes next, and `export: <path>` last.

A state that is not in the local Nix store prints
`<state>: N derivations to build` and is built. With `--no-build` it is
`skipped` instead.

The container images the host declares are scanned too. On the host measured
above, the first run took 35 min: about 16 min of it went to downloading the
vulnerability database and reading each image once. The second run took
17 min 40 s. `--no-images` leaves the images out. Details: [images.md](../images.md).

## If it refuses

| What you see | What to do |
|---|---|
| Exit 1, `tabularium: no main branch` | Both commands compare with `main`: create it |
| Exit 1, `tabularium: no flake.lock on main` | Commit `flake.lock` on `main` |
| Exit 1, `tabularium: no deployment recorded for skitarii` (`cve`) | Record a deployment first ([step 2](2-record.md)) |
| `unavailable (<state>: <reason>)` in a comparison | That state was `skipped` (`--no-build`; for `update`, also `upstream unavailable` or `no root input to update`) or `failed` (the end of the scanner's log is on stderr). The export is still written, exit 0 |

Every option and marker: [commands.md](../commands.md#cve).

> [!TIP]
> Done when `tabularium cve skitarii` ends with `export: <path>`.

> [!NOTE]
> Why three states? `main` tells you what deploying your current work would
> fix. `update` tells you what updating the inputs would fix, before you
> update them.

> [!NOTE]
> The exposure table lists what the deployed state exposes: enabled services
> with a package, and the containers. Step 4 uses it to judge severe CVEs. To
> correct it: [exposure.md](../exposure.md).
