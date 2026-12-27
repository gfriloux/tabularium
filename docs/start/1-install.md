---
needs: "a NixOS flake, an x86_64-linux machine that deploys"
---

# Install

tabularium runs on the machine you deploy from, inside the checkout of your
fleet's flake. Nothing is installed on the hosts and nothing logs into them.

## What you need

| Need | Why |
|---|---|
| A flake with `nixosConfigurations.<host>` | every command evaluates or names a host of the flake |
| A `main` branch with a `flake.lock` | `freshness` and `cve` compare the deployed commit with `main` |
| Commands run inside the checkout | the store is keyed by the `origin` remote, else by the checkout's directory name ([store.md](../store.md)) |
| `x86_64-linux` | the only system the flake builds for |
| The machine that deploys | the deployed toplevel is in its Nix store, the records are in its home |

## Run it once

From the checkout:

```fish
nix run github:gfriloux/tabularium -- status
```

Nothing is recorded yet, so `status` has nothing to show. It says so on
stderr and exits 1:

```text
tabularium: nothing recorded yet
```

That is the expected answer at this point. Step 2 writes the first record.

| What you see instead | What to do |
|---|---|
| Exit 1, `tabularium: not in a git checkout` | Run it from inside the checkout |
| Exit 1, `tabularium: the origin remote gives no usable key, set TABULARIUM_REPO` | Name the repository yourself: `set -x TABULARIUM_REPO alpha/web` ([store.md](../store.md)) |
| Exit 1, `tabularium: the store of this repository moved` | An older tabularium kept this repository under the checkout's name: do what its last line says ([store.md](../store.md)) |

## Put it in the devShell

The next steps call `tabularium` directly, so it has to be on your `PATH` in
the checkout. Add it to the devShell of the fleet's flake:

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

Commit the change: step 2 refuses a tree with uncommitted changes. Then enter
the shell with `nix develop`, or let direnv load it if the checkout uses it.

The package carries its own tools (`nix`, `git`, `jq`, `syft`, `grype`,
vulnxscan): there is nothing else to install.

tabularium also ships a NixOS module. It is optional and only serves exposure
corrections ([exposure.md](../exposure.md)). You can leave it out for now.

> [!TIP]
> Done when `tabularium status`, run in the devShell of the checkout, prints
> `tabularium: nothing recorded yet`.
