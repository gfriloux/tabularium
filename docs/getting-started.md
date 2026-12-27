# Getting started

## Requirements

| Need | Why |
|---|---|
| A flake with `nixosConfigurations.<host>` | every command evaluates or names a host of the flake |
| A `main` branch with a `flake.lock` | `freshness` and `cve` compare the deployed commit with `main` |
| Commands run inside the checkout | the store is keyed by the `origin` remote ([store.md](store.md)) |
| `x86_64-linux` | the only system the flake builds for |
| The machine that deploys | the deployed toplevel is in its Nix store, the records are in its home |

Nothing is installed on the hosts and nothing logs into them.

## Install

One-off:

```fish
nix run github:gfriloux/tabularium -- status
```

In the devShell of the fleet's flake:

```nix
{
  inputs.tabularium.url = "github:gfriloux/tabularium";

  outputs = { nixpkgs, tabularium, ... }: let
    pkgs = nixpkgs.legacyPackages.x86_64-linux;
  in {
    devShells.x86_64-linux.default = pkgs.mkShell {
      packages = [ tabularium.packages.x86_64-linux.default ];
    };
  };
}
```

The package carries its own tools (`nix`, `git`, `jq`, `syft`, `grype`,
vulnxscan): nothing else to install.

The NixOS module is optional. It only serves exposure corrections, see
[exposure.md](exposure.md).

## Record a deployment

Put `tabularium record <host> --` in front of the deploy command:

```fish
tabularium record skitarii -- deploy .#skitarii
```

| Step | What happens |
|---|---|
| 1 | A dirty tree is refused (exit 2); `--allow-dirty` records it as `dirty` |
| 2 | The host's toplevel is evaluated: an unknown host fails before the deploy |
| 3 | The command runs with the terminal attached (sudo prompts work) |
| 4 | On success, a record is written to the store |
| 5 | The SBOM of that deployment is built, about 2 min (`--no-sbom` skips it) |

tabularium never deploys, commits, tags or pushes. A failing deploy command
writes nothing and its exit code is returned.

In a `justfile`:

```just
install-skitarii:
    tabularium record skitarii -- deploy .#skitarii
```

```fish
tabularium last skitarii
```

```text
<commit> <deployedAt> [dirty]
```

## After a deploy

```fish
tabularium freshness
tabularium cve skitarii
tabularium urgent
tabularium status
tabularium web
```

| Command | Cost | Network |
|---|---|---|
| `freshness` | seconds | GitHub API |
| `cve <host>` | minutes: it builds `main` and `update` unless `--no-build` (17 min 40 s measured on a host with 9 images) | GitHub API, vulnerability databases, image registries |
| `urgent` | seconds | one public download (CISA KEV), cached 24 h |
| `status` | about 0.5 s | none |
| `web` | seconds | none |

`cve` is the slow step and the only one that needs `nix`. `urgent`, `status`
and `web` only read what the earlier commands exported: rerun them at will.

## Read the result

```fish
tabularium status
tabularium urgent skitarii
```

| Cell | Meaning |
|---|---|
| `?` | unknown, never a guessed `0` |
| `-` | does not apply (no record) |
| `never` | no deployment recorded, or no scan |
| `stale` | the export is older than the last deploy |
| `outdated (tabularium urgent)` | the host was scanned, or a review date passed, since `urgent` ran: rerun it |
| `[degraded]` | a source was missing on one side of the comparison |
| `[main moved since scan]` | `main` has new commits since `cve` ran |
| `[N images not scanned]` | container images the scan could not read |

`tabularium urgent` exits 10 when something is urgent, 11 when something is
unknown, 0 otherwise.

## Silence a CVE

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --later 2027-03-01 --reason 'fix due in February'
tabularium urgent skitarii
```

The CVE moves to `excepted`, still counted and listed. See
[exceptions.md](exceptions.md).

## Next

| Topic | Page |
|---|---|
| Every command and exit code | [commands.md](commands.md) |
| Where the files are, what to back up | [store.md](store.md) |
| Declare what is exposed | [exposure.md](exposure.md) |
| Container images | [images.md](images.md) |
