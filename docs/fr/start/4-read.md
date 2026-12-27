---
time: "quelques secondes"
needs: "un scan de l'hôte"
---

# Lire le résultat

`tabularium urgent` répond à la question : une mise à jour est-elle urgente ?
Il lit les scans de l'étape 3 et donne sa réponse dans un tableau et dans son
code de sortie.

```fish
tabularium urgent
echo $status
```

Il affiche une ligne par hôte, un résumé, le catalogue KEV utilisé, puis
`export: <path>`. Exemple : les en-têtes et la forme des lignes sont réels, les
chiffres non.

```text
host      urgent  severe, not exposed  severe, no image fix  exploited, no fix  excepted  scanned
skitarii  1       2                    0                     0                  0         2026-11-08 10:27

urgent: 1 host (tabularium urgent <host>)
KEV catalogue: 2026.12.04
export: <path>
```

À partir du deuxième lancement, `urgent` affiche aussi ce qui a changé depuis
le lancement précédent, juste au-dessus de `export:` : une ligne
`since <date>:` suivie d'une ligne par changement, ou `since <date>: no change`.

Une CVE est `urgent` quand un déploiement ou une mise à jour la corrige et
qu'elle est soit listée dans CISA KEV (exploitée), soit de sévérité 9 ou plus
sur un paquet ou un conteneur exposé.

| Colonne | Contenu |
|---|---|
| `urgent` | CVE qui répondent à la règle |
| `severe, not exposed` | sévérité 9 ou plus, corrigée, paquet non exposé, hors KEV |
| `severe, no image fix` | sévérité 9 ou plus sur un conteneur exposé, que l'image de `main` ne corrige pas |
| `exploited, no fix` | entrées KEV de l'état déployé que rien ne corrige |
| `excepted` | entrées écartées par une exception ([étape 5](5-except.md)) |
| `scanned` | date du scan |

| Code | Sens |
|---|---|
| 0 | Rien d'urgent |
| 10 | Quelque chose d'urgent |
| 11 | Quelque chose d'inconnu |

Nommez un hôte pour voir chaque liste en entier, avec `via` (les entrées
exposées qui atteignent le paquet, voir [exposure.md](../exposure.md)) et le tableau d'exposition :

```fish
tabularium urgent skitarii
```

## La vue d'ensemble

```fish
tabularium status
tabularium web
```

`status` montre, pour chaque hôte, la date du déploiement, le retard de
nixpkgs sur `main`, le chiffre `urgent` et les CVE qu'un déploiement ou une
mise à jour corrigerait. `web` écrit un site statique du même store et affiche
`site: <out>/index.html` : ouvrez-le dans un navigateur. Le site montre des
données de vulnérabilité : ne le publiez pas.

| Commande | Coût | Réseau |
|---|---|---|
| `urgent` | quelques secondes | un téléchargement public (CISA KEV), en cache 24 h |
| `status` | environ 0,5 s | aucun |
| `web` | quelques secondes | aucun |

Aucune des trois n'a besoin de `nix` : elles ne lisent que ce que `freshness`
et `cve` ont exporté. Relancez-les à volonté.

## Les cellules à connaître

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

## En cas de refus

| Ce que vous voyez | Que faire |
|---|---|
| Code 1, `tabularium: nothing recorded yet` | Enregistrez d'abord un déploiement ([étape 2](2-record.md)) |
| Code 11 | Quelque chose est inconnu : pas de catalogue KEV (`tabularium: KEV catalogue unavailable` sur stderr), un hôte sans scan de son état déployé, une comparaison inconnue, un fichier d'exceptions illisible. Cherchez les cellules `?`, lancez la commande manquante, puis `tabularium urgent` à nouveau |

Chaque colonne et chaque code de sortie : [commands.md](../commands.md#urgent).

> [!TIP]
> C'est bon quand `tabularium urgent` se termine par `export: <path>` et que
> `echo $status` affiche 0, 10 ou 11.

> [!NOTE]
> Pourquoi `?` et le code 11 plutôt que `0` ? Un chiffre dont tabularium ne
> peut pas se porter garant n'est jamais présenté comme une bonne nouvelle. Un script
> qui teste le code de sortie ne peut pas prendre un inconnu pour « rien
> d'urgent ».

> [!NOTE]
> Seul `urgent` donne le code 10. Les autres listes sont là pour être lues, et
> ne changent jamais le code de sortie.
