---
time: "des minutes"
needs: "un déploiement enregistré, une branche main avec un flake.lock"
---

# Scanner l'hôte

Deux commandes examinent ce que vous avez déployé. `freshness` mesure le
retard de nixpkgs. `cve` liste les CVE qu'un déploiement, ou une mise à jour
des inputs du flake, corrigerait. Lancez les deux après chaque déploiement.

```fish
tabularium freshness
tabularium cve skitarii
```

| Commande | Coût | Réseau |
|---|---|---|
| `freshness` | quelques secondes | API GitHub |
| `cve <host>` | des minutes : construit `main` et `update` sauf avec `--no-build` (17 min 40 s mesurées sur un hôte à 9 images) | API GitHub, bases de vulnérabilités, registres d'images |

`cve` est l'étape lente. Lancez-la et passez à autre chose.

## freshness

`freshness` affiche deux tableaux, puis `export: <path>`. Le premier compare
le nixpkgs de `main` à sa branche amont. Le second compare, pour chaque hôte,
le nixpkgs du commit déployé à celui de `main`. Un retard se lit
`behind 12d 340c` : 12 jours et 340 commits de retard.

Sans `GITHUB_TOKEN`, l'API GitHub autorise 60 requêtes par heure. Le jeton est
facultatif.

## cve

`cve` scanne trois états de l'hôte :

| État | Quoi |
|---|---|
| `deployed` | Le toplevel du dernier enregistrement |
| `main` | L'hôte à `main` |
| `update` | `main` avec chaque input `github` racine à la tête qu'il suit (sa branche, sinon la branche par défaut) |

Puis il affiche deux comparaisons. `deployed → main` répond à « que
corrigerait un déploiement ? », `main → update` à « que corrigerait une mise à
jour de tous les inputs ? ». Chacune liste les CVE corrigées, par niveau, les
nouvelles et celles qui restent. Viennent ensuite le tableau d'exposition de
l'état déployé, et `export: <path>` en dernier.

Un état absent du store Nix local affiche `<state>: N derivations to build` et
est construit. Avec `--no-build`, il est `skipped` à la place.

Les images de conteneurs que l'hôte déclare sont scannées aussi. Sur l'hôte
mesuré plus haut, le premier lancement a pris 35 min, dont environ 16 min pour
télécharger la base de vulnérabilités et lire chaque image une première fois.
Le deuxième a pris 17 min 40 s. `--no-images` laisse les images de côté.
Le détail : [images.md](../images.md).

## En cas de refus

| Ce que vous voyez | Que faire |
|---|---|
| Code 1, `tabularium: no main branch` | Les deux commandes comparent à `main` : créez-la |
| Code 1, `tabularium: no flake.lock on main` | Commitez `flake.lock` sur `main` |
| Code 1, `tabularium: no deployment recorded for skitarii` (`cve`) | Enregistrez d'abord un déploiement ([étape 2](2-record.md)) |
| `unavailable (<state>: <reason>)` dans une comparaison | Cet état a été `skipped` (`--no-build` ; pour `update`, aussi `upstream unavailable` ou `no root input to update`) ou `failed` (la fin du journal du scanner est sur stderr). L'export est écrit quand même, code 0 |

Toutes les options et tous les marqueurs : [commands.md](../commands.md#cve).

> [!TIP]
> C'est bon quand `tabularium cve skitarii` se termine par `export: <path>`.

> [!NOTE]
> Pourquoi trois états ? `main` vous dit ce que déployer votre travail en cours
> corrigerait. `update` vous dit ce qu'une mise à jour des inputs
> corrigerait, avant de la faire.

> [!NOTE]
> Le tableau d'exposition liste ce que l'état déployé expose : les services
> activés qui ont un paquet, et les conteneurs. L'étape 4 s'en sert pour juger
> les CVE sévères. Pour le corriger : [exposure.md](../exposure.md).
