---
needs: "un flake NixOS, une machine x86_64-linux qui déploie"
---

# Installer

tabularium tourne sur la machine depuis laquelle vous déployez, dans le
checkout du flake de votre parc. Rien n'est installé sur les hôtes et rien ne
s'y connecte.

## Ce qu'il vous faut

| Besoin | Pourquoi |
|---|---|
| Un flake avec `nixosConfigurations.<host>` | chaque commande évalue ou nomme un hôte du flake |
| Une branche `main` avec un `flake.lock` | `freshness` et `cve` comparent le commit déployé à `main` |
| Lancer les commandes dans le checkout | la clé du store est le remote `origin`, sinon le nom du répertoire du checkout ([store.md](../store.md)) |
| `x86_64-linux` | le seul système que le flake construit |
| La machine qui déploie | le toplevel déployé est dans son store Nix, les enregistrements dans son home |

## Le lancer une fois

Depuis le checkout :

```fish
nix run github:gfriloux/tabularium -- status
```

Rien n'est encore enregistré, `status` n'a donc rien à montrer. Il le dit sur
stderr et sort en 1 :

```text
tabularium: nothing recorded yet
```

C'est la réponse attendue à ce stade. L'étape 2 écrit le premier
enregistrement.

| Ce que vous voyez à la place | Que faire |
|---|---|
| Code 1, `tabularium: not in a git checkout` | Lancez-le depuis le checkout |
| Code 1, `tabularium: the origin remote gives no usable key, set TABULARIUM_REPO` | Nommez le dépôt vous-même : `set -x TABULARIUM_REPO alpha/web` ([store.md](../store.md)) |
| Code 1, `tabularium: the store of this repository moved` | Un tabularium plus ancien rangeait ce dépôt sous le nom du checkout : faites ce que dit sa dernière ligne ([store.md](../store.md)) |

## Le mettre dans le devShell

Les étapes suivantes appellent `tabularium` directement : il doit être dans
votre `PATH` au sein du checkout. Ajoutez-le au devShell du flake du parc :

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

Commitez le changement : l'étape 2 refuse un arbre avec des modifications non
commitées. Entrez ensuite dans le shell avec `nix develop`, ou laissez direnv
le charger si le checkout s'en sert.

Le paquet embarque ses outils (`nix`, `git`, `jq`, `syft`, `grype`,
vulnxscan) : rien d'autre à installer.

tabularium fournit aussi un module NixOS. Il est facultatif et ne sert qu'aux
corrections d'exposition ([exposure.md](../exposure.md)). Vous pouvez vous en
passer pour l'instant.

> [!TIP]
> C'est bon quand `tabularium status`, lancé dans le devShell du checkout,
> affiche `tabularium: nothing recorded yet`.
