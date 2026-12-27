---
time: "votre déploiement, plus environ 2 min"
needs: "un arbre git sans modification non commitée"
---

# Enregistrer un déploiement

Mettez `tabularium record <host> --` devant la commande qui vous sert déjà à
déployer. tabularium la lance et, si elle réussit, note quel commit tourne
désormais sur l'hôte.

```fish
tabularium record skitarii -- deploy .#skitarii
```

Ce qui se passe, dans l'ordre :

1. Un arbre avec des modifications non commitées est refusé avant que quoi que
   ce soit ne tourne.
2. Le toplevel de l'hôte est évalué. Un hôte inconnu échoue ici, avant le
   déploiement.
3. Votre commande tourne avec le terminal attaché : les invites sudo
   fonctionnent comme avant.
4. Si elle réussit, un enregistrement est écrit dans le store. Si elle échoue,
   rien n'est écrit et son code de sortie est rendu tel quel.
5. Le SBOM de ce déploiement est construit, environ 2 min.

Le SBOM commence par cette ligne sur stderr, et se termine par les compteurs
`components`, `purl`, `cpe`, `licenses` et `export: <path>` :

```text
sbom: building the inventory of skitarii, about 2 min (--no-sbom skips it)
```

tabularium ne déploie, ne commite, ne tague et ne pousse jamais. Votre
commande fait le déploiement ; tabularium ne fait qu'en prendre note.

## Dans un justfile

Si vos déploiements passent par `just`, enveloppez la recette :

```just
install-skitarii:
    tabularium record skitarii -- deploy .#skitarii
```

## En cas de refus

| Ce que vous voyez | Que faire |
|---|---|
| Code 2, `tabularium: working tree is dirty, refusing to deploy (use --allow-dirty to record it as dirty)` | Commitez d'abord. Les fichiers non suivis ne comptent pas. `--allow-dirty` enregistre le déploiement comme `dirty`, sans SBOM |
| Une erreur d'évaluation de `nix`, avant le déploiement | Soit l'hôte ne fait pas partie des `nixosConfigurations` du flake (vérifiez son nom), soit sa configuration ne s'évalue pas (corrigez l'erreur affichée) |
| Le code de sortie de votre commande | Le déploiement a échoué ; rien n'a été enregistré |
| Code 4, `tabularium: the tree changed during the deploy, …; not recorded` | Ne touchez pas à l'arbre pendant le déploiement, puis redéployez |
| `tabularium: the deployment is recorded, its SBOM is not: rerun tabularium sbom skitarii` | L'enregistrement est écrit et le code de sortie vaut 0. Lancez `tabularium sbom skitarii` |

Les autres codes de sortie : [commands.md](../commands.md#record).

> [!TIP]
> C'est bon quand `tabularium last skitarii` affiche le commit déployé et la
> date de début du déploiement, `<commit> <deployedAt>` (suivis de `dirty` pour
> un déploiement fait avec `--allow-dirty`).

> [!NOTE]
> Pourquoi refuser un arbre modifié ? Un enregistrement nomme un commit. Si
> l'arbre déployé diffère de ce commit, l'enregistrement serait faux, et aucun
> commit ne décrirait le système dont on construit le SBOM.

> [!NOTE]
> Pourquoi le SBOM juste après le déploiement ? À ce moment, le système déployé
> est dans le store Nix local et l'inventaire ne coûte aucune reconstruction.
> `--no-sbom` le saute ; `tabularium sbom skitarii` le construit plus tard
> (avec `--build` une fois le système sorti du store local).
