# Images de conteneurs

`tabularium cve <host>` scanne les images que chaque état déclare
(`virtualisation.oci-containers.containers`) et juge leurs CVE avec la règle
de [exposure.md](exposure.md).

## Ce qui est scanné

| Image | Scannée | `reason` sinon |
|---|---|---|
| `name@sha256:<64 hex>` ou `name:tag@sha256:…` | oui, inventaire mis en cache | |
| Tag seul | oui, au digest du jour, jamais mis en cache ; `deployed → main` `degraded` (`[degraded: image <name> not pinned]`) | |
| `imageFile` ou `imageStream` (construite par Nix), pas de chaîne `image` | non | `built by Nix` |
| Registre privé, registre injoignable, inventaire qui n'est pas du CycloneDX | non | `registry unreadable` |
| grype échoue (code de sortie, rapport illisible, rapport sans `matches`) | non | `scan failed` |
| `--no-images` | non, rien n'est téléchargé | `skipped` |
| État `skipped` ou `failed`, ou conteneurs qui ne s'évaluent pas | `images` null | |
| État `update` | jamais (`images`, `imagesDb` null) : `main → update` ne compare pas les images | |
| Conteneurs hors de `virtualisation.oci-containers` | non | |
| Une image plus récente dans un registre | pas recherchée (c'est le travail de Renovate) ; c'est la déclaration de `main` qui est jugée | |

Une image non scannée est nommée, jamais comptée comme saine. Une image en
échec ne fait jamais échouer `cve` : export écrit, code de sortie 0, les 20
dernières lignes de l'outil sur stderr (`<state>: <container>: …`), jamais
dans l'export.

## Fichiers et réseau

| Quoi | Où | Taille |
|---|---|---|
| Inventaire (syft, CycloneDX) | `$TABULARIUM_STORE/.images/<hex>.<platform>.cdx.json`, `<platform>` vaut `linux_amd64`, `linux_arm64` ou `any` | par image |
| Base grype | `$TABULARIUM_STORE/.grype/` | 1.2 GB téléchargés, 4.3 GB sur disque |
| Travail d'un lancement (cache syft, configuration Docker vide, home) | répertoire temporaire | supprimé à la fin |

| Ce qui sort de la machine | Vers |
|---|---|
| Récupération des images déclarées depuis leur registre (syft) | le registre de chaque image |
| Base grype, un `grype db update` par lancement | la base publique de grype |

Rien n'est envoyé au sujet du parc. syft et grype tournent avec un
environnement vidé (`env -i`) : `PATH`, un `HOME` à l'intérieur du lancement,
`TMPDIR`, les variables de proxy et de certificats de l'appelant, plus les
réglages propres aux outils : `SYFT_CHECK_FOR_APP_UPDATE` et
`GRYPE_CHECK_FOR_APP_UPDATE` (`false`), et `GRYPE_DB_CACHE_DIR`,
`SYFT_CACHE_DIR`, `DOCKER_CONFIG`, `REGISTRY_AUTH_FILE`, `XDG_RUNTIME_DIR`,
ces chemins étant tous dans le store ou dans le lancement. Aucun identifiant
de registre n'est lu, même s'il en existe un sur la machine (docker, podman,
`SYFT_REGISTRY_*`). La vérification de mise à jour des deux outils est
désactivée. La plateforme demandée est celle de l'hôte
(`nixpkgs.hostPlatform`, sinon le système du `pkgs` évalué).

Un inventaire a pour clé le digest et la plateforme : un digest épinglé est
souvent un index multi-architecture. Il est écrit une fois et jamais
recalculé :

```fish
rm $TABULARIUM_STORE/.images/<hex>.linux_amd64.cdx.json
```

## Durées

| Étape | Mesuré |
|---|---|
| grype, un scan | 112 s (il lit toute sa base à chaque démarrage) |
| grype, deux scans en parallèle | 113 s |
| Base, premier téléchargement | 3 à 6 min |
| syft, petite image publique | 4 s |
| syft, grosse image | 77 s |

Un digest est scanné une fois par lancement, quels que soient les états ou
les conteneurs qui le nomment. Les résultats de grype ne sont pas mis en cache
(la base bouge tous les jours). `grype db update` tourne une fois par
lancement, au premier état qui a un inventaire à scanner : les deux côtés de
`deployed → main` sont confrontés à la même base. Une mise à jour en échec
n'est pas fatale (pas de nouvel essai dans le lancement) et affiche
`<state>: grype db update: …` sur stderr. Les scans tournent 4 à la fois,
mise à jour automatique désactivée.

| Lancement | Ce qui tourne | Mesuré |
|---|---|---|
| Le tout premier | téléchargement de la base, syft sur chaque image, scans grype | téléchargement 3 à 6 min, puis comme ci-dessous |
| Un suivant | scans grype (inventaires en cache), 4 à la fois, par état ayant des images | environ 2 min par lot de 4 |
| Image épinglée déjà scannée dans le lancement | rien | 0 |
| Image à tag seul déjà scannée dans le lancement | syft de nouveau (le digest n'est connu que du registre), pas de grype quand le digest est le même | le temps de syft |

Mesuré sur un hôte avec 9 images, toutes épinglées (2026-12-20, poste de travail, `cve` avec builds) :

| Lancement | Total | État `deployed` | `main` | `update` | Pic mémoire |
|---|---|---|---|---|---|
| Premier (téléchargement de la base, 9 inventaires) | 35 min 00 s | 26 min 24 s | 3 min 53 s | 3 min 30 s | 962 MiB |
| Deuxième (inventaires en cache, base à jour) | 17 min 40 s | 10 min 20 s | 3 min 39 s | 3 min 27 s | 735 MiB |

| Chiffre | Valeur |
|---|---|
| Images, chaque lancement suivant | environ 6 min 30 s (3 lots de grype) |
| Images, premier lancement seulement | environ 16 min de plus (base, syft) |
| `.images` | 6.5 MiB |
| `.grype` | 4.1 GiB (1.2 GiB sur un système de fichiers qui compresse) |

Rien n'est affiché pendant la lecture des images d'un état.

## Ce que montrent les commandes

| Commande | Images |
|---|---|
| `tabularium cve <host>` | pour `deployed → main` seulement, quand la comparaison a des images, `images: fixed N, new N, remaining N` plus `, added: …`, `, removed: …`, `, not compared: …` ; `[degraded: image <name>]` (partial), `[degraded: image <name> not pinned]` ; `<state>: image <name> not scanned (<reason>)` |
| `tabularium urgent` | colonne `severe, no image fix` (une par CVE et par conteneur, quel que soit le nombre de paquets qui la nomment, moins celles que la distribution ne corrigera pas) ; `[N images not scanned]` après la date du scan (`[1 image not scanned]` pour une seule) |
| `tabularium urgent <host>` | `<container>: <package>` sur les entrées d'image, liste `severe, no image fix` (par conteneur une ligne `<container>: N (fix upstream N, no fix known N, fix unknown N)`, puis une ligne par CVE avec ses paquets ; le correctif une seule fois quand ils concordent, par paquet sinon ; une CVE dont tous les paquets sont `wont-fix` dans grype est comptée à part : en-tête `(N; M the distribution will not fix)`, `<container>: N (…; M will not fix)`, non listée), `containers: N images, M scanned, K not scanned (<name>: <reason>)`, lignes `main: <name>: <reason>` (indentées) |
| `tabularium status <host>` | ligne `severe, no image fix` (`?` quand aucune image n'est scannée) |
| `tabularium web` | colonne du parc et marqueur ; page d'hôte : tableau des images (nom, image, épinglée, statut, nombre de CVE) et la liste |

## Comparaison (`deployed → main`, par nom de conteneur)

| Cas | Résultat |
|---|---|
| Même digest, les deux scannées | `same` : ses CVE sont `remaining` |
| Digests différents, les deux scannées | `changed` : `fixed`, `new`, `remaining` par `(id, package)` |
| Un seul côté scanné | `partial` : rien de corrigé ni de nouveau ; comparaison `degraded` |
| Une image scannée nommée par un tag seul, d'un côté ou de l'autre | comparaison `degraded` (`image <name> not pinned`) : l'hôte fait peut-être tourner une autre image que celle scannée |
| Aucun côté scanné | `not scanned` : rien n'est affirmé, pas `degraded` ; nommée dans `not compared` |
| Seulement dans `deployed` | `removed` : ses CVE ne sont dans aucune liste |
| Seulement dans `main` | `added` : ses CVE sont `new` |

`main → update` ne touche pas aux images.

## Règle

Une CVE d'image est jugée sur l'état déployé, rapprochée de l'exposition par
le nom du conteneur (`openssl` dans une image n'est pas `openssl` sur l'hôte).
Une exposition inconnue est jugée exposée.

| Cas | Classe |
|---|---|
| Corrigée par le déploiement, dans KEV | `urgent`, action `deploy` |
| Corrigée par le déploiement, sévérité ≥ 9, conteneur exposé | `urgent`, raison `severity`, `via` le conteneur |
| Corrigée par le déploiement, sévérité ≥ 9, conteneur non exposé | `severe, not exposed` |
| Non corrigée par le déploiement, dans KEV | `exploited, no fix` |
| Non corrigée par le déploiement, sévérité ≥ 9, conteneur exposé, pas dans KEV | `severe, no image fix` |
| Non corrigée par le déploiement, sévérité ≥ 9, conteneur exposé, pas dans KEV, grype `wont-fix` sur chaque paquet de la CVE | comptée à part (`will not fix`), hors du chiffre ; l'export et la liste du site la gardent |
| Non corrigée par le déploiement, sévérité ≥ 9, conteneur non exposé | non listée |
| Mise en exception par le propriétaire (`tabularium except <host> <CVE> --container <name> …`) | quitte sa liste pour `excepted`, voir [exceptions.md](exceptions.md) |
| Conteneur supprimé par `main` | non listée |
| Image déployée non scannée | rien n'est affirmé ; `[N images not scanned]` |
| Images déclarées, aucune scannée (`--no-images`, toutes les images en échec) | `severe, no image fix` vaut `?`, `urgent <host>` affiche `severe, no image fix: ? (no image scanned)` ; une seule image scannée suffit à garder le chiffre |
| Image de `main` non scannée, ou pas d'entrée de comparaison pour le conteneur | les CVE dans KEV et les CVE sévères exposées restent dans leur liste « no fix », marquées `fix unknown` |

`severe, no image fix` ne change pas le code de sortie de `urgent` (10
seulement pour `urgent`) ; une CVE d'image urgente donne 10. Les images non
scannées ne changent jamais le code de sortie (ni 10 ni 11). Une seule source
(grype) : pas de niveau.

| Texte du correctif | Signification |
|---|---|
| `fix upstream` | grype connaît une version corrigée ; l'éditeur de l'image est en retard |
| `no fix known` | grype n'en connaît aucune |
| `fix unknown` | l'image de `main` n'a pas été scannée, ou la comparaison de déploiement n'a pas d'entrée pour le conteneur |

## Déclarer un conteneur non exposé

Un conteneur est exposé sauf si le propriétaire dit le contraire, avec une
raison, dans la même option que les services. Une correction de paquet
(`tabularium.exposure.curl`) n'atteint pas les images.

```nix
{
  # Déduit comme exposé (un conteneur déclaré), mais aucun port publié.
  tabularium.exposure.redis = {
    exposed = false;
    reason = "no published port, reached by the application only";
  };
}
```

Rescanner après le commit sur `main` : `tabularium cve <host>`, puis
`tabularium urgent`.

## Limites

| Limite | Effet |
|---|---|
| Deux `tabularium cve` en même temps | partagent `.grype` ; au pire `scan failed` |
| Un lancement interrompu | laisse des répertoires temporaires, des fichiers `.images/.new.*` et jusqu'à 4 processus grype qui se terminent d'eux-mêmes |
| Images construites par Nix, registres privés | non scannés |
| Une seule source (grype) | pas de niveau `solid`/`triage` |
| Les ports ne sont pas lus | un sidecar sans port publié est exposé tant qu'il n'est pas déclaré |
| Un scan fait avant les images | chaque image déclarée compte comme non scannée |
