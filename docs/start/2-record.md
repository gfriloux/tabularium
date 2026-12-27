---
time: "your deploy, plus about 2 min"
needs: "a git tree without uncommitted changes"
---

# Record a deployment

Put `tabularium record <host> --` in front of the command you already use to
deploy. tabularium runs it and, when it succeeds, writes down which commit the
host now runs.

```fish
tabularium record skitarii -- deploy .#skitarii
```

What happens, in order:

1. A tree with uncommitted changes is refused before anything runs.
2. The host's toplevel is evaluated. An unknown host fails here, before the
   deploy.
3. Your command runs with the terminal attached: sudo prompts work as before.
4. If it succeeds, a record is written to the store. If it fails, nothing is
   written and its exit code is returned.
5. The SBOM of that deployment is built, about 2 min.

The SBOM starts with this line on stderr, and ends with the counts
`components`, `purl`, `cpe`, `licenses` and `export: <path>`:

```text
sbom: building the inventory of skitarii, about 2 min (--no-sbom skips it)
```

tabularium never deploys, commits, tags or pushes. Your command does the
deploy; tabularium only takes note.

## In a justfile

If your deploys go through `just`, wrap the recipe:

```just
install-skitarii:
    tabularium record skitarii -- deploy .#skitarii
```

## If it refuses

| What you see | What to do |
|---|---|
| Exit 2, `tabularium: working tree is dirty, refusing to deploy (use --allow-dirty to record it as dirty)` | Commit first. Untracked files do not count. `--allow-dirty` records the deploy as `dirty`, without an SBOM |
| An evaluation error from `nix`, before the deploy | Either the host is not one of the flake's `nixosConfigurations` (check its name), or its configuration does not evaluate (fix the error shown) |
| Your command's own exit code | The deploy failed; nothing was recorded |
| Exit 4, `tabularium: the tree changed during the deploy, …; not recorded` | Leave the tree alone during the deploy, then deploy again |
| `tabularium: the deployment is recorded, its SBOM is not: rerun tabularium sbom skitarii` | The record is written and the exit code is 0. Run `tabularium sbom skitarii` |

Other exit codes: [commands.md](../commands.md#record).

> [!TIP]
> Done when `tabularium last skitarii` prints the deployed commit and the date
> the deploy started, `<commit> <deployedAt>` (followed by `dirty` for a
> deploy made with `--allow-dirty`).

> [!NOTE]
> Why refuse a modified tree? A record names a commit. If the deployed tree
> differs from that commit, the record would be false, and no commit would
> describe the system to build its SBOM from.

> [!NOTE]
> Why the SBOM right after the deploy? At that moment the deployed system is in
> the local Nix store and the inventory costs no rebuild. `--no-sbom` skips it;
> `tabularium sbom skitarii` builds it later (`--build` once the system has
> left the local store).
