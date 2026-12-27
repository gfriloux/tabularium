# Démarrer

## Prérequis

| Besoin | Pourquoi |
|---|---|
| Un flake avec `nixosConfigurations.<host>` | chaque commande évalue ou nomme un hôte du flake |
| Une branche `main` avec un `flake.lock` | `freshness` et `cve` comparent le commit déployé à `main` |
| Lancer les commandes dans le checkout | la clé du store est le remote `origin` ([store.md](store.md)) |
| `x86_64-linux` | le seul système que le flake construit |
| La machine qui déploie | le toplevel déployé est dans son store Nix, les enregistrements dans son home |

Rien n'est installé sur les hôtes et rien ne s'y connecte.

## Installer

Ponctuellement :

```fish
nix run github:gfriloux/tabularium -- status
```

Dans le devShell du flake du parc :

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

Le paquet embarque ses outils (`nix`, `git`, `jq`, `syft`, `grype`,
vulnxscan) : rien d'autre à installer.

Le module NixOS est facultatif. Il ne sert qu'aux corrections d'exposition,
voir [exposure.md](exposure.md).

## Enregistrer un déploiement

Mettre `tabularium record <host> --` devant la commande de déploiement :

```fish
tabularium record skitarii -- deploy .#skitarii
```

| Étape | Ce qui se passe |
|---|---|
| 1 | Un arbre modifié (dirty) est refusé (code 2) ; `--allow-dirty` l'enregistre comme `dirty` |
| 2 | Le toplevel de l'hôte est évalué : un hôte inconnu échoue avant le déploiement |
| 3 | La commande tourne avec le terminal attaché (les invites sudo fonctionnent) |
| 4 | En cas de succès, un enregistrement est écrit dans le store |
| 5 | Le SBOM de ce déploiement est construit, environ 2 min (`--no-sbom` le saute) |

tabularium ne déploie, ne commite, ne tague et ne pousse jamais. Une commande
de déploiement qui échoue n'écrit rien et son code de sortie est rendu tel
quel.

Dans un `justfile` :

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

## Après un déploiement

```fish
tabularium freshness
tabularium cve skitarii
tabularium urgent
tabularium status
tabularium web
```

| Commande | Coût | Réseau |
|---|---|---|
| `freshness` | quelques secondes | API GitHub |
| `cve <host>` | des minutes : construit `main` et `update` sauf avec `--no-build` (17 min 40 s mesurées sur un hôte à 9 images) | API GitHub, bases de vulnérabilités, registres d'images |
| `urgent` | quelques secondes | un téléchargement public (CISA KEV), en cache 24 h |
| `status` | environ 0,5 s | aucun |
| `web` | quelques secondes | aucun |

`cve` est l'étape lente et la seule qui a besoin de `nix`. `urgent`, `status`
et `web` ne lisent que ce que les commandes précédentes ont exporté : on les
relance à volonté.

## Lire le résultat

```fish
tabularium status
tabularium urgent skitarii
```

| Cellule | Sens |
|---|---|
| `?` | inconnu, jamais un `0` deviné |
| `-` | sans objet (pas d'enregistrement) |
| `never` | aucun déploiement enregistré, ou aucun scan |
| `stale` | l'export est plus vieux que le dernier déploiement |
| `outdated (tabularium urgent)` | l'hôte a été scanné, ou une date de revue est passée, depuis le dernier `urgent` : le relancer |
| `[degraded]` | une source manquait d'un côté de la comparaison |
| `[main moved since scan]` | `main` a de nouveaux commits depuis le dernier `cve` |
| `[N images not scanned]` | images de conteneurs que le scan n'a pas pu lire |

`tabularium urgent` sort en 10 quand quelque chose est urgent, en 11 quand
quelque chose est inconnu, en 0 sinon.

## Écarter une CVE

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --later 2027-03-01 --reason 'fix due in February'
tabularium urgent skitarii
```

La CVE passe dans `excepted`, toujours comptée et listée. Voir
[exceptions.md](exceptions.md).

## Ensuite

| Sujet | Page |
|---|---|
| Chaque commande et code de sortie | [commands.md](commands.md) |
| Où sont les fichiers, quoi sauvegarder | [store.md](store.md) |
| Déclarer ce qui est exposé | [exposure.md](exposure.md) |
| Images de conteneurs | [images.md](images.md) |
