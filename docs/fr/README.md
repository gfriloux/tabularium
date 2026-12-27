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
| Qui est prévenu quand ça empire ? | `tabularium urgent --notify`, `tabularium notify --test` |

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
| [start/1-install.md](start/1-install.md) | Commencer ici : cinq étapes, de l'installation à une première réponse, puis écarter une CVE |
| [commands.md](commands.md) | Chaque commande : arguments, sortie, codes de sortie, usage du réseau |
| [store.md](store.md) | Le store : arborescence, formats, quoi sauvegarder, quoi supprimer |
| [exposure.md](exposure.md) | Quels paquets comptent comme exposés, comment le corriger (module NixOS) |
| [images.md](images.md) | Images de conteneurs : ce qui est scanné, caches, coût |
| [exceptions.md](exceptions.md) | Exceptions sur une CVE (OpenVEX) |
| [notify.md](notify.md) | Changements depuis le lancement précédent, notifications (mail, webhook, commande) |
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

### Site de documentation

Astro, avec nos propres gabarits, dans `site/`. Généré depuis `README.md`,
`docs/**/*.md` et leurs versions françaises dans `docs/fr/` : on édite le
Markdown, jamais `site/src/content/docs` ni `site/src/generated` (écrits par
`site/scripts/sync.mjs`).

| Gabarit | Pages | Source |
|---|---|---|
| Accueil | `/`, `/fr/` | le premier paragraphe et le tableau des questions de ce fichier ; le reste dans `site/src/i18n/ui.ts` |
| Étape | `/start/<slug>/` | `docs/start/<n>-<slug>.md` (front matter `time`, `needs` ; `> [!TIP]` c'est bon quand, `> [!NOTE]` note de marge) |
| Guide | `/guides/<slug>/`, `/project/design/` | `docs/<slug>.md` |
| Référence | `/reference/commands/`, `/reference/store/` | `docs/commands.md`, `docs/store.md` |

| Tâche | Où |
|---|---|
| Déclarer une nouvelle page | `sources` dans `site/scripts/sync.mjs` (une étape : un nouveau fichier dans `docs/start/` suffit) |
| Traduire une page | le fichier du même nom sous `docs/fr/` ; sans lui, la page anglaise est servie sous `/fr/` avec un avertissement |
| Rediriger une ancienne URL | `moved` dans `site/scripts/sync.mjs` |
| Changer une couleur | `site/src/styles/tokens.css`, valeurs claires et sombres ; `npm test` vérifie le contraste des deux thèmes |

```fish
cd site
npm ci
npm test           # tests du script de synchronisation
npm run build      # sync, astro build, pagefind, check-dist
npm run preview    # http://localhost:4321/tabularium/
```

GitHub Actions le publie à chaque push sur `main` qui touche les pages
(`.github/workflows/docs.yml`).

## Licence

Licence Apache 2.0 : [LICENSE](../../LICENSE).
