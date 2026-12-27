# Commandes

```text
tabularium record <host> [--allow-dirty] [--no-sbom] -- <command...>
tabularium last <host>
tabularium freshness
tabularium sbom <host> [--build]
tabularium cve <host> [--no-build] [--osv] [--no-images]
tabularium status [<host>]
tabularium urgent [<host>] [--notify]
tabularium except <host> <CVE> [--container <name>]... [--package <name>] --not-affected <justification> [--reason <text>]
tabularium except <host> <CVE> [--container <name>]... [--package <name>] --later <YYYY-MM-DD> --reason <text>
tabularium except <host> --list
tabularium notify --test [<name>]
tabularium web [--out <dir>]
```

Chaque commande se lance dans le checkout du flake du parc. Un appel mal formé
affiche cet usage et sort en 64.

## En bref

| Commande | Lit | Écrit | `nix` | Réseau |
|---|---|---|---|---|
| `record` | l'arbre de travail | un enregistrement de déploiement, puis un SBOM | oui | aucun de son fait |
| `last` | le dernier enregistrement | rien | non | aucun |
| `freshness` | `flake.lock` de `main`, les enregistrements | un export freshness | oui | API GitHub |
| `sbom` | le dernier enregistrement | un SBOM, une fois par commit | oui | aucun |
| `cve` | le dernier enregistrement, `main` | un export cve, des inventaires d'images | oui | API GitHub, bases de vulnérabilités, registres d'images ; api.osv.dev seulement avec `--osv` |
| `urgent` | les exports cve, les exceptions, les états vus | un export d'urgence, les états vus | non | téléchargement de CISA KEV, en cache 24 h ; les canaux avec `--notify` |
| `status` | les exports | rien | non | aucun |
| `except` | le dernier enregistrement, l'export d'urgence | le document OpenVEX de l'hôte | non | aucun |
| `notify` | `notify.json` | rien | non | les canaux |
| `web` | tout le store | un site statique | non | aucun |

Chemins et formats de ce qui est écrit : [store.md](store.md).

## Environnement

| Variable | Effet |
|---|---|
| `TABULARIUM_STORE` | Répertoire du store, par défaut `$HOME/.tabularium` |
| `TABULARIUM_REPO` | Clé du dépôt à la place de celle déduite d'`origin`, p. ex. `alpha/web`. Voir [store.md](store.md) |
| `TABULARIUM_NOTIFY` | Chemin de `notify.json`, par défaut `$TABULARIUM_STORE/<repo>/notify.json`. Voir [notify.md](notify.md) |
| `GITHUB_TOKEN` | Facultatif. Sans lui l'API GitHub autorise 60 requêtes par heure |
| `TABULARIUM_NOW` | Remplace l'horloge (`YYYYMMDDTHHMMSSZ`). Tests uniquement |

## record

```fish
tabularium record skitarii -- deploy .#skitarii
tabularium record skitarii --allow-dirty --no-sbom -- deploy .#skitarii
```

| Point | Comportement |
|---|---|
| Arbre modifié (dirty) | Refusé, code 2. Modifié veut dire que `git diff --quiet HEAD` échoue ; les fichiers non suivis ne comptent pas (les flakes les ignorent) |
| `--allow-dirty` | Déploie et enregistre avec `dirty: true`. Pas de SBOM : aucun commit ne décrit cet arbre |
| Hôte inconnu | Échoue avant le déploiement : le toplevel est évalué d'abord |
| La commande | Tourne avec le terminal attaché. Son échec est rendu tel quel, rien n'est enregistré |
| Arbre modifié pendant le déploiement | Pas enregistré, code 4 |
| Enregistrement | Écrit entier ou pas du tout, jamais écrasé (code 3 s'il en existe un pour cette seconde) |
| SBOM | Construit juste après, comme `tabularium sbom <host>`, environ 2 min. Un échec ne fait qu'avertir : l'enregistrement reste, le code de sortie reste 0 |
| `--no-sbom` | Saute le SBOM |

La date enregistrée (`deployedAt`) est le début du déploiement.

## last

```fish
tabularium last skitarii
```

Affiche `<commit> <deployedAt> [dirty]` du dernier enregistrement. Code 1
quand l'hôte n'a pas d'enregistrement ou qu'il est illisible.

## freshness

```fish
tabularium freshness
```

| Tableau | Contenu |
|---|---|
| Inputs | Inputs nixpkgs racine du `flake.lock` de `main` : branche, versions de retard sur la stable courante, retard sur l'amont (`main→upstream`) |
| Hôtes | Par hôte et input : nixpkgs du dernier commit déployé face à celui de `main` (`deployed→main`), `never recorded` sans enregistrement |

Puis `export: <path>`.

| Retard | Sens |
|---|---|
| `behind 12d 340c` | 12 jours, 340 commits de retard |
| `up-to-date 0d 0c` | même révision |
| `ahead`, `diverged` | ce que dit l'API compare de GitHub |
| `?c` | nombre de commits inconnu (API injoignable ou quota atteint) |
| `unavailable` | tête de l'amont inconnue |
| `branch-changed` | l'hôte a été déployé depuis une autre branche de nixpkgs |

Seuls les inputs racine verrouillés sur `github:nixos/nixpkgs` sont listés.
Code 1 sans branche `main` ou sans `flake.lock` sur `main` ; code 0 dès qu'un
export est écrit, même partiel.

## sbom

```fish
tabularium sbom skitarii
tabularium sbom skitarii --build
```

SBOM CycloneDX (bombon) du toplevel du dernier enregistrement, à son commit.
Affiche les compteurs `components`, `purl`, `cpe` et `licenses`, puis
`export: <path>`.

| Cas | Résultat |
|---|---|
| SBOM de ce commit déjà dans le store | Réutilisé tel quel. Supprimer le fichier pour le recalculer |
| Enregistrement dirty | Code 2 |
| Commit absent du clone | Code 1 |
| Le commit s'évalue en un autre toplevel que celui de l'enregistrement | Code 5 |
| Toplevel absent du store Nix local | Code 6 ; `--build` construit l'hôte |

## cve

```fish
tabularium cve skitarii
tabularium cve skitarii --no-build --no-images
```

Scanne trois états de l'hôte et les compare :

| État | Quoi |
|---|---|
| `deployed` | Le toplevel du dernier enregistrement |
| `main` | L'hôte à `main` |
| `update` | `main` avec chaque input `github` racine à la tête qu'il suit (sa branche, sinon la branche par défaut) |

| Comparaison | Répond à |
|---|---|
| `deployed → main` | Que corrigerait un déploiement ? |
| `main → update` | Que corrigerait une mise à jour de tous les inputs ? |

Chaque comparaison affiche les CVE corrigées (par niveau), nouvelles et
restantes, les compteurs de CVE du noyau à part, et les montées de version des
paquets importants. `deployed → main` ajoute une ligne `images:`. Puis le
tableau d'exposition de l'état déployé et `export: <path>`.

| Niveau | Une CVE corrigée est |
|---|---|
| `solid` | signalée par au moins 2 sources |
| `triage` | signalée par 1 source |
| `patch` | nommée par un fichier de patch de nixpkgs |

| Option | Effet |
|---|---|
| `--no-build` | Un état qui demande une construction locale est `skipped` au lieu d'être construit |
| `--osv` | Interroge aussi OSV. Désactivé par défaut : cela envoie la liste des composants de l'hôte à api.osv.dev |
| `--no-images` | Aucune image n'est téléchargée ni scannée (`not scanned (skipped)`) |

| Ligne | Sens |
|---|---|
| `update: 12 inputs, 4 moved (alpha, beta, nixpkgs, web)` | Inputs `github` racine pris, ceux qui ont bougé. Absente si aucun n'est pris |
| `update: not moved: gamma (upstream unavailable), delta (kept), epsilon (not github)` | Dans cet ordre, chacun par nom. `kept` : a bougé en amont, écarté par le repli ; `not github` (autre type, input indirect), `other host`, `pinned` (par rev) : gardé tel que verrouillé |
| `update: all inputs failed (build), nixpkgs only` | La construction avec tous les inputs a échoué : `update` est `main` avec `nixpkgs` seul |

| Marqueur | Sens |
|---|---|
| `<state>: N derivations to build` | L'état n'est pas dans le store local |
| `unavailable (<state>: <reason>)` | Un côté est `skipped` ou `failed` |
| `[degraded: …]` | Une source manque d'un côté, une image est partielle ou non épinglée |
| `<state>: image <name> not scanned (<reason>)` | Voir [images.md](images.md) |

Paquets importants : `environment.systemPackages`, `home.packages` de
home-manager, le paquet des entrées `services`, `programs` et `virtualisation`
activées, le noyau.

Code 1 sans enregistrement, sans branche `main` ou sans `flake.lock` sur
`main`. Code 0 dès qu'un export est écrit : un état peut y être `skipped` ou
`failed`. Quand un scanner échoue, la fin de son journal part sur stderr,
jamais dans l'export.

Les têtes des inputs viennent de l'API GitHub (`GITHUB_TOKEN` facultatif,
nécessaire pour un dépôt privé), en cache une heure dans `.heads.json`
([store.md](store.md)). Une tête non résolue rend `main → update` `degraded` quand l'état est scanné ; si aucune tête n'est résolue l'état est `skipped (upstream unavailable)` et la comparaison est indisponible.
`nix flake update` ne déplace pas un input épinglé par rev, un input indirect suit le registre, un input d'un autre hôte n'atteint jamais api.github.com : les trois sont ignorés.
Le repli demande plus d'un input déplacé, `nixpkgs` parmi eux.

Exposition : [exposure.md](exposure.md). Images, caches et temps mesurés :
[images.md](images.md).

## urgent

```fish
tabularium urgent
tabularium urgent skitarii
tabularium urgent --notify
```

Calcule tout le parc depuis les exports cve du store et écrit un export
d'urgence. Quelques secondes, sans `nix`.

Une CVE est `urgent` quand un déploiement ou une mise à jour la corrige et
que :

| Raison | Condition |
|---|---|
| Exploitée | listée dans CISA KEV |
| Sévère et exposée | sévérité 9 ou plus, sur un paquet ou un conteneur exposé |

| Colonne | Contenu |
|---|---|
| `urgent` | CVE qui répondent à la règle |
| `severe, not exposed` | sévérité 9 ou plus, corrigée, paquet non exposé, hors KEV |
| `severe, no image fix` | sévérité 9 ou plus sur un conteneur exposé, que l'image de `main` ne corrige pas |
| `exploited, no fix` | entrées KEV de l'état déployé que rien ne corrige |
| `excepted` | entrées écartées par une exception, `[N expired]` |
| `scanned` | date du scan, `[N images not scanned]` |

Avec `<host>` : chaque liste en entier, `via` (les entrées exposées qui
atteignent le paquet), le tableau d'exposition, la ligne des conteneurs, la
liste `excepted`.

| Ligne ou option | Effet |
|---|---|
| `since <date>:` | Avant `export:`, une ligne par changement depuis le lancement précédent (`+` en mal, `-` résolu, `?` inconnu), ou `since <date>: no change`. Absente au premier lancement |
| `--notify` | Avant ou après `<host>`. Envoie les changements en mal aux canaux de `notify.json`, pour tout le parc. Rien n'est envoyé sans elle |

Événements, canaux et `notify.json` : [notify.md](notify.md).

| Code | Sens |
|---|---|
| 0 | Rien d'urgent |
| 10 | Quelque chose d'urgent |
| 11 | Quelque chose d'inconnu : pas de catalogue KEV, un hôte non couvert par un scan, une comparaison inconnue, un fichier d'exceptions illisible |
| 12 | Avec `--notify` : ni 10 ni 11, et une livraison a échoué |
| 1 | Rien d'enregistré, ou pas d'enregistrement pour `<host>`. Avec `--notify` : `notify.json` absent, illisible ou invalide, avant tout calcul |

Seul `urgent` donne 10. Les trois autres listes ne changent jamais le code de
sortie, les images non scannées non plus.

Le noyau ne compte que par KEV.

## status

```fish
tabularium status
tabularium status skitarii
```

Ne lit que des exports, environ 0,5 s. Rien n'est calculé : les chiffres
viennent des derniers exports `freshness`, `cve` et `urgency`.

| Colonne | Contenu |
|---|---|
| `deployed` | date du dernier enregistrement |
| `nixpkgs` | date du nixpkgs dont le toplevel déployé est issu |
| `behind main` | retard du nixpkgs déployé sur celui de `main` |
| `urgent` | chiffre du dernier export d'urgence |
| `CVE fixed by deploy`, `by update` | compteurs par niveau, `[degraded]`, `[+N uncertain]` |
| `scanned` | date de l'export cve, `[main moved since scan]` |

Sous le tableau : retard de `main` sur l'amont, la ligne `urgency:` (date,
version de KEV), et jusqu'à 5 CVE corrigées par déploiement pour chaque hôte.
Avec `<host>` : toutes les CVE corrigées par niveau, les montées de version,
et les lignes `severe, not exposed`, `severe, no image fix` et `excepted`.

| Cellule | Sens | Remède |
|---|---|---|
| `?` | inconnu | lancer la commande manquante |
| `stale` | export plus vieux que le dernier déploiement | `tabularium freshness`, `tabularium cve <host>` |
| `outdated (tabularium urgent)` | rescanné, ou date de revue passée, depuis le dernier `urgent` | `tabularium urgent` |
| `urgency: not computed (tabularium urgent)` | pas d'export d'urgence | `tabularium urgent` |
| `no CVE scan (tabularium cve <host>)` | pas d'export cve | `tabularium cve <host>` |

## except

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --container web --later 2027-03-01 --reason 'upstream image due in February'
tabularium except skitarii --list
```

Écrit une déclaration OpenVEX sur une CVE d'un hôte. `urgent` l'applique à son
prochain lancement. Options, refus et fichier : [exceptions.md](exceptions.md).

## notify

```fish
tabularium notify --test
tabularium notify --test team
```

Envoie un message de test à chaque canal de `notify.json`, ou à celui nommé.
Affiche une ligne par canal : `<name>  <type>  delivered` ou `failed (<why>)`.
Ne lit que `notify.json` : aucun export, aucun état vu. Envoyer de vraies
nouvelles, c'est `tabularium urgent --notify`. Canaux et fichier :
[notify.md](notify.md).

| Code | Sens |
|---|---|
| 0 | Tout est livré |
| 12 | Une livraison a échoué |
| 1 | `notify.json` absent, illisible ou invalide, ou un canal absent du fichier |

## web

```fish
tabularium web
tabularium web --out ~/fleet-site
```

Site statique du store : parc, hôtes (tableaux des images et des exceptions),
CVE, paquets, inventaire SBOM. Pas de serveur : ouvrir dans un navigateur le
`site: <out>/index.html` affiché.

| Point | Comportement |
|---|---|
| Sortie par défaut | `$TABULARIUM_STORE/.web` |
| Périmètre | Tous les dépôts du store |
| Refusé, code 1 | Un répertoire non vide que le site n'a pas écrit (pas de marqueur `.tabularium-web`), un `--out` explicite dans un checkout git, un chemin avec `..` ou sans nom final |
| Écriture | Le site entier est écrit à côté, puis échangé |

Le site montre des données de vulnérabilité : ne pas le publier.

## Codes de sortie

| Code | Commande | Sens |
|---|---|---|
| 0 | toutes | Fait. Pour `freshness` et `cve` : un export est écrit, peut-être partiel |
| 1 | toutes | Pas d'enregistrement, pas de `main`, pas de `flake.lock` sur `main`, fichier illisible, `notify.json` absent ou invalide (`urgent --notify`, `notify`), répertoire de sortie refusé, hors d'un checkout git ou pas de clé utilisable (`web` excepté), le store de ce dépôt encore sous son ancien nom de répertoire ([store.md](store.md)) |
| 2 | `record`, `sbom` | Arbre dirty, enregistrement dirty |
| 3 | `record` | Le fichier existe déjà |
| 4 | `record` | L'arbre a changé pendant le déploiement, pas enregistré |
| 5 | `sbom` | Le toplevel évalué n'est pas celui de l'enregistrement |
| 6 | `sbom` | Toplevel absent du store local, relancer avec `--build` |
| 10 | `urgent` | Quelque chose d'urgent |
| 11 | `urgent` | Quelque chose d'inconnu |
| 12 | `urgent --notify`, `notify` | Une livraison a échoué (10 et 11 l'emportent) |
| 64 | toutes | Usage |
| autre | `record` | Le code de sortie de la commande de déploiement |

## Limites

| Limite | Effet |
|---|---|
| Déployé ne veut pas dire démarré | Après un `switch` l'ancien noyau tourne jusqu'au redémarrage ; tabularium ne peut pas le savoir |
| Store indexé par le remote `origin` | Renommer ou déplacer le dépôt, ou un alias d'hôte ssh, change la clé : historique vide jusqu'à un `mv` ou `TABULARIUM_REPO` ([store.md](store.md)) |
| État `update` | Les inputs qui ne sont pas `github` restent tels que verrouillés ; un dépôt privé demande `GITHUB_TOKEN` ; construit plus souvent que l'état de `main` |
| `freshness` | Inputs nixpkgs racine uniquement ; branches `nixpkgs-unstable` et `-small` non gérées |
| Images construites par Nix, registres privés | Non scannés |
| Changements faits sur un hôte hors de la commande de déploiement | Non vus |
