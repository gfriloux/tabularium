# tabularium

Le carnet de santé d'un parc NixOS, tiré de son dépôt et d'un store local,
jamais commité. Pas d'agent sur les hôtes, pas de serveur, pas de base de
données.

tabularium enveloppe la commande de déploiement et note quel commit tourne sur
chaque hôte. De ce commit et de `main` il déduit le reste : retard de nixpkgs,
SBOM, CVE, et si une mise à jour est urgente.

| Question | Commande |
|---|---|
| Qu'est-ce qui est déployé sur un hôte ? | `tabularium last <host>` |
| Quel est le retard du parc ? | `tabularium freshness` |
| De quoi un hôte est-il fait ? | `tabularium sbom <host>` |
| Quelles CVE un déploiement ou une mise à jour corrige-t-il ? | `tabularium cve <host>` |
| Une mise à jour est-elle urgente ? | `tabularium urgent [<host>]` |
| Où en est le parc ? | `tabularium status [<host>]`, `tabularium web` |
| Cette CVE ne nous concerne pas, ou peut attendre | `tabularium except <host> <CVE> …` |

## Essayer

Depuis le checkout d'un flake qui définit `nixosConfigurations.<host>` :

```fish
nix run github:gfriloux/tabularium -- record skitarii -- deploy .#skitarii
nix run github:gfriloux/tabularium -- last skitarii
nix run github:gfriloux/tabularium -- status
```

`x86_64-linux` uniquement.

## Documentation

La version anglaise fait référence : une page française peut avoir du retard.

| Page | Contenu |
|---|---|
| [getting-started.md](getting-started.md) | Installation, premier enregistrement, la routine après un déploiement |
| [commands.md](commands.md) | Chaque commande : arguments, sortie, codes de sortie, usage du réseau |
| [store.md](store.md) | Le store : arborescence, formats, quoi sauvegarder, quoi supprimer |
| [exposure.md](exposure.md) | Quels paquets comptent comme exposés, comment le corriger (module NixOS) |
| [images.md](images.md) | Images de conteneurs : ce qui est scanné, caches, coût |
| [exceptions.md](exceptions.md) | Exceptions sur une CVE (OpenVEX) |
| [../design.md](../design.md) | Intention, principes, décisions, ordre de livraison (en anglais) |

## Formats

| Fait | Format |
|---|---|
| Enregistrements de déploiement, exports freshness, CVE et urgence | in-toto Statement v1 |
| SBOM | CycloneDX (bombon pour les hôtes, syft pour les images) |
| Exceptions | OpenVEX |

Le store contient des données de vulnérabilité : il n'est jamais commité ni
publié.

## Développement

```fish
nix flake check
```

Lance les sceaux de pureté (`nix`, `gitleaks`, `markdown`) et une dérivation
par test de `tests/`.

Le site de documentation (Astro Starlight, `site/`) est généré depuis
`README.md`, `docs/*.md` et `docs/fr/*.md` : on édite le Markdown, jamais
`site/src/content/docs`.

```fish
cd site
npm ci
npm run dev
```
