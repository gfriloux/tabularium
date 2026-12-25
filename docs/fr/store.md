# Le store

`${TABULARIUM_STORE:-$HOME/.tabularium}` : de simples fichiers, écrits par
tabularium, lisibles par n'importe quoi. Il vit sur la machine qui déploie. Il
n'est jamais commité : il contient l'état des vulnérabilités du parc.

```fish
set -x TABULARIUM_STORE ~/records
```

## Arborescence

`<repo>` est le nom du répertoire du checkout.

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
    "repository": "nixos",
    "gitCommit": "<commit>",
    "dirty": false,
    "deployedAt": "2026-12-24T09:12:00Z",
    "command": ["deploy", ".#skitarii"]
  }
}
```

Le sujet est le chemin du toplevel dans le store Nix. `deployedAt` est le
début du déploiement.

## Le lire soi-même

```fish
jq '.predicate | {host, gitCommit, deployedAt}' ~/.tabularium/nixos/deployments/skitarii/*.json
jq '.predicate.hosts | map_values(.urgent | length?)' (ls ~/.tabularium/nixos/urgency/*.json | tail -n 1)
jq '.components | length' ~/.tabularium/nixos/sbom/skitarii/*.cdx.json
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
