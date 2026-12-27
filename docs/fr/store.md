# Le store

`${TABULARIUM_STORE:-$HOME/.tabularium}` : de simples fichiers, écrits par
tabularium, lisibles par n'importe quoi. Il vit sur la machine qui déploie. Il
n'est jamais commité : il contient l'état des vulnérabilités du parc.

```fish
set -x TABULARIUM_STORE ~/records
```

## Arborescence

`<repo>` est la clé du dépôt, chaque `/` écrit `+`
(`github.com/o/web` donne `github.com+o+web`). Une clé par dépôt, la même dans
chaque clone et chaque worktree.

| Source, dans l'ordre | Clé | Répertoire |
|---|---|---|
| `TABULARIUM_REPO` défini | Sa valeur telle quelle | `alpha/web` donne `alpha+web` |
| Le remote `origin` (`git config --get remote.origin.url`) est une adresse réseau | Hôte et chemin, identifiant et port retirés, barres et un `.git` retirés, en minuscules | `git@github.com:o/Web.git` donne `github.com+o+web` |
| Pas d'`origin`, ou un chemin local (`/x`, `../x`, `x`, `file://…`) | Nom du répertoire du checkout principal (un worktree lié d'un clone normal prend le nom du checkout principal ; les worktrees d'un dépôt nu sans `origin` prennent chacun le nom de leur propre répertoire) | `web` |

| Point | Comportement |
|---|---|
| Clé valide | Segments joints par `/`, chacun correspondant à `[A-Za-z0-9_-][A-Za-z0-9._-]*`, 256 caractères au plus ; vérifiée en locale C, donc toutes les machines s'accordent |
| `TABULARIUM_REPO` | Vérifié tel quel, sans passage en minuscules ; vide vaut non défini |
| Invalide | Code 1 : `tabularium: TABULARIUM_REPO is not a valid key`, ou `tabularium: the origin remote gives no usable key, set TABULARIUM_REPO` (rien de l'adresse n'est affiché) |
| Hors d'un checkout git | Code 1 : `tabularium: not in a git checkout`, même avec `TABULARIUM_REPO` défini |
| Adresse réseau | `ssh://`, `git://`, `http://`, `https://`, `git+ssh://`, `ssh+git://`, ou la forme scp `[user@]host:path` |
| Identifiants | L'identifiant et le port sont retirés, jamais écrits dans le store, un export ou un message. Un secret placé dans le chemin de l'adresse n'est pas détecté et entre dans la clé : définir `TABULARIUM_REPO` |
| `web` | N'a pas besoin de clé : liste chaque répertoire du store, `+` affiché `/` |

```fish
set -x TABULARIUM_REPO alpha/web
```

| Chemin | Écrit par | Contenu |
|---|---|---|
| `<repo>/deployments/<host>/<YYYYMMDDTHHMMSSZ>.json` | `record` | Un enregistrement par déploiement |
| `<repo>/freshness/<YYYYMMDDTHHMMSSZ>.json` | `freshness` | Retard des inputs et des hôtes |
| `<repo>/sbom/<host>/<commit>.cdx.json` | `sbom`, `record` | SBOM de l'hôte à ce commit |
| `<repo>/cve/<host>/<YYYYMMDDTHHMMSSZ>.json` | `cve` | Trois états scannés, deux comparaisons |
| `<repo>/urgency/<YYYYMMDDTHHMMSSZ>.json` | `urgent` | L'urgence du parc |
| `<repo>/vex/<host>.openvex.json` | `except`, ou à la main | Les exceptions de l'hôte |
| `.images/<hex>.<platform>.cdx.json` | `cve` | Inventaire d'une image de conteneur, par digest |
| `.grype/` | `cve` | La base de grype, 4,3 Go sur disque |
| `.kev/catalogue.json` | `urgent` | Catalogue CISA KEV, rafraîchi après 24 h |
| `.heads.json` | `cve` | Têtes des inputs `github` racine (`owner/repo@ref`), réutilisées 1 h |
| `.web/` | `web` | Le site statique |

Les horodatages sont en UTC et se trient par nom : le fichier le plus récent
est le dernier.

## Un store écrit avant la clé

Les répertoires portaient le nom du checkout (`web`). Tant que l'ancien
répertoire de ce dépôt existe, toute commande qui a besoin du store s'arrête,
code 1, avant d'écrire quoi que ce soit (`record` : avant le déploiement) :

```text
tabularium: the store of this repository moved
  from: /home/u/.tabularium/web
  to:   /home/u/.tabularium/github.com+o+web
  run:  mv /home/u/.tabularium/web /home/u/.tabularium/github.com+o+web
```

| Point | Comportement |
|---|---|
| Ancien répertoire | `$TABULARIUM_STORE/<nom>` pour deux noms, la racine de l'arbre de travail d'abord, puis le checkout principal (ils diffèrent dans un worktree lié), quand l'enregistrement le plus récent de son `deployments/` qui nomme un commit (40 caractères hexadécimaux) en nomme un que ce clone possède ; un fichier qui n'est pas un enregistrement est ignoré ; tout autre répertoire (sans enregistrement, commit inconnu) est celui d'un autre dépôt et reste intact. Le premier reconnu est nommé ; le second vient au lancement suivant |
| Non concernés | `web`, `notify --test` avec `TABULARIUM_NOTIFY` défini |
| Le nouveau répertoire existe déjà | La dernière ligne est `merge the first into the second by hand, then remove it` |
| tabularium | Ne déplace rien lui-même |
| Revient à chaque lancement | Un autre checkout du même dépôt continue d'écrire un répertoire nommé comme ce checkout (un clone sans `origin`, ou avec un chemin local comme `origin`) : donner la même clé aux deux avec `TABULARIUM_REPO` |
| Déploiement | Un consommateur qui épingle tabularium continue d'écrire l'ancien répertoire jusqu'à la mise à jour de son lock : mettre à jour le lock et déplacer le répertoire en une seule étape |

Fusionner deux répertoires à la main (deux anciens clones d'un même dépôt, ou
un ancien répertoire et un store déjà commencé sous la clé) :

```fish
command cp -r --update=none ~/.tabularium/web2/. ~/.tabularium/github.com+o+web/
LC_ALL=C diff -rq ~/.tabularium/web2 ~/.tabularium/github.com+o+web
```

`command` contourne un alias de `cp` ou de `rm` ; `LC_ALL=C` garde les messages
de `diff` en anglais, tels que cités ci-dessous. `--update=none` (coreutils 9.3
ou plus) garde le fichier déjà présent. Enregistrements et exports
portent un horodatage dans leur nom : ils ne se heurtent que sur un même nom
(même hôte, même seconde). `diff -rq` liste ce que la copie a laissé :
`Files … differ` pour un nom présent des deux côtés avec un autre contenu. Des
lignes `Only in <new>` sont normales ; aucune ligne ne doit afficher
`Only in …web2`. Les fichiers qui peuvent différer sont
`vex/<host>.openvex.json`, `notify.json` et `notify/` (et les caches `sbom/`,
même nom, en général même contenu) : les fusionner à la main. Ensuite, et
seulement alors :

```fish
command rm -r ~/.tabularium/web2
```

## Formats

| Fichier | Format | Type de prédicat |
|---|---|---|
| Enregistrement de déploiement | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/deployment/v0.1` |
| Export freshness | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/freshness/v0.1` |
| Export CVE | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/cve/v0.1` |
| Export d'urgence | in-toto Statement v1 | `https://github.com/gfriloux/tabularium/predicates/urgency/v0.1` |
| SBOM, inventaire d'image | CycloneDX | |
| Exceptions | OpenVEX v0.2.0 | |

## Un enregistrement de déploiement

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "/nix/store/…-nixos-system-skitarii-…",
      "digest": { "sha256": "<NAR hash, hex>" }
    }
  ],
  "predicateType": "https://github.com/gfriloux/tabularium/predicates/deployment/v0.1",
  "predicate": {
    "host": "skitarii",
    "repository": "github.com/o/web",
    "gitCommit": "<commit>",
    "dirty": false,
    "deployedAt": "2026-12-24T09:12:00Z",
    "command": ["deploy", ".#skitarii"]
  }
}
```

Le sujet est le chemin du toplevel dans le store Nix. `deployedAt` est le
début du déploiement. `repository` est la clé ; les exports écrits avant la clé
gardent le nom de répertoire qu'ils avaient.

## Le lire soi-même

```fish
jq '.predicate | {host, gitCommit, deployedAt}' ~/.tabularium/github.com+o+web/deployments/skitarii/*.json
jq '.predicate.hosts | map_values(.urgent | length?)' (ls ~/.tabularium/github.com+o+web/urgency/*.json | tail -n 1)
jq '.components | length' ~/.tabularium/github.com+o+web/sbom/skitarii/*.cdx.json
```

| Export | Haut du prédicat |
|---|---|
| freshness | `mainCommit`, `generatedAt`, `inputs`, `hosts` |
| cve | `host`, `generatedAt`, `mainCommit`, `states` (`deployed`, `main`, `update`), `comparisons` (`deploy`, `update`) |
| urgency | `generatedAt`, `rule`, `hosts` |

## Comment les fichiers sont écrits

| Règle | Effet |
|---|---|
| Écrit à côté, puis lié | Un fichier apparaît entier ou pas du tout |
| Jamais écrasé | Un enregistrement ou un export existant est gardé ; `record` sort en 3 |
| Un fichier par lancement | L'historique est la liste des fichiers |
| Exceptions | Le seul fichier modifié en place : `version` incrémentée à chaque écriture |

## Quoi garder

| Contenu | S'il est perdu |
|---|---|
| `deployments/` | L'historique des déploiements disparaît : rien d'autre ne le garde. À sauvegarder |
| `vex/` | Les jugements du propriétaire disparaissent. À sauvegarder |
| `sbom/`, `cve/`, `freshness/`, `urgency/` | Recalculés par leur commande ; les anciens exports sont perdus comme historique |
| `.images/`, `.grype/`, `.kev/`, `.heads.json`, `.web/` | Caches : retéléchargés ou régénérés |

## Quoi supprimer

| Pour | Supprimer |
|---|---|
| Recalculer un SBOM (après un changement de bombon) | `<repo>/sbom/<host>/<commit>.cdx.json` |
| Rescanner une image depuis le registre | `.images/<hex>.<platform>.cdx.json` |
| Forcer un téléchargement de KEV | `.kev/catalogue.json` |
| Résoudre à nouveau les têtes des inputs avant l'heure | `.heads.json` |
| Retirer une exception | sa déclaration dans `<repo>/vex/<host>.openvex.json` (aucune commande ne le fait) |
| Libérer de la place | `.grype/`, retéléchargé au prochain `cve` |

## Confidentialité

| Donnée | Quitte la machine |
|---|---|
| Enregistrements, SBOM, exports, exceptions | Jamais |
| Liste des composants d'un hôte | Seulement avec `cve --osv`, vers api.osv.dev |
| Noms des images déclarées | Vers leurs registres, quand `cve` les télécharge |
| Révisions de nixpkgs, noms des inputs `github` racine | Vers l'API GitHub (`freshness`, `cve`) |

Quand le store est dans un dépôt, l'ajouter au `.gitignore`.
