# Exceptions sur une CVE

`tabularium except` enregistre le jugement du propriétaire sur une CVE d'un
hôte, sous la forme d'une déclaration OpenVEX. `tabularium urgent` l'applique :
la CVE quitte sa liste, reste comptée et listée comme `excepted`, et revient
quand le jugement prend fin. Rien n'est supprimé, rien n'est rescanné (ni
`nix`, ni réseau).

## Les deux gestes

| Geste | OpenVEX | Obligatoire | Fin |
|---|---|---|---|
| « Ne nous concerne pas » | `status: not_affected`, `justification` | la justification | jamais, tant que la déclaration n'est pas retirée du fichier |
| « Vu, plus tard » | `status: under_investigation`, `status_notes: review by YYYY-MM-DD: <reason>` | une date de revue, une raison | le lendemain de la date de revue (UTC) |

Justifications de `not_affected` : `component_not_present`,
`vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`.

Les déclarations `affected` et `fixed` sont lues et ignorées.

## La commande

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --container web --container cache --later 2027-03-01 --reason 'upstream image due in February'
tabularium except skitarii CVE-2026-13 --container web --package openssl --not-affected vulnerable_code_not_in_execute_path
tabularium except skitarii --list
tabularium urgent skitarii
```

| Point | Comportement |
|---|---|
| Sans `--container` | La déclaration porte sur les entrées propres de l'hôte (pas sur ses conteneurs : un conteneur est un autre produit) |
| `--container` | Répétable : une déclaration, plusieurs conteneurs |
| `--package` | Un paquet, par son nom seul ; absent : tous les paquets |
| Identifiant | `CVE-N-N` uniquement : une entrée dont l'identifiant n'en est pas un (grype se rabat sur des identifiants GHSA ou de distribution) ne peut être exceptée qu'en éditant le fichier |
| `--reason` | Facultatif avec `--not-affected`, obligatoire avec `--later` ; une ligne |
| Refusé (code de sortie 64), rien n'est écrit | Justification inconnue, date qui n'en est pas une ou déjà passée (aujourd'hui est accepté), `--later` sans raison ou avec une raison sans caractère visible (caractères de contrôle et U+200B retirés ; U+00A0, U+3000 seuls), raison contenant un saut de ligne, les deux gestes ou aucun, identifiant qui n'a pas la forme `CVE-N-N`, hôte vide, `.`, `..`, commençant par `-` ou contenant `/`, toute déclaration que le lecteur listerait comme invalide (le nouveau document est lu avant d'être écrit) |
| Code de sortie 1 | Aucun déploiement enregistré pour l'hôte ; document de l'hôte illisible (`tabularium: exceptions of <host> unreadable`) ; document impossible à construire (`tabularium: exceptions of <host> not written`, fichier intact) |
| Sortie | `<CVE>  <where>  <package>  <gesture>`, puis `rerun: tabularium urgent <host>` |
| Avertissement (stderr) | `tabularium: nothing matches <CVE> on <where> in the last urgent export`, un par produit ; la déclaration est écrite quand même (une faute de frappe dans un nom de conteneur doit se voir) |
| `--list` | Une ligne par déclaration, sans en-tête : index, CVE, où, paquet, geste, raison, date de revue, état ; `no exception` sans document |
| `--list`, colonne paquet | Les paquets de tous les produits, sans doublon ; `any package` quand un produit n'en a aucun |
| `--list`, états | `active`, `expired`, `matches nothing` (jugé sur l'export `urgent` le plus récent ; sans export, ou s'il est illisible, une déclaration valide est `active`), `invalid (<why>)` |

La déclaration n'atteint pas la règle tant que `tabularium urgent` n'est pas
relancé. `TABULARIUM_NOW` remplace l'horloge (tests uniquement).

## Le fichier

`$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json` : un document OpenVEX par
hôte (`@context` `https://openvex.dev/ns/v0.2.0`), `author` tiré de
`git config user.name` (sinon `tabularium`), `version` incrémentée à chaque
écriture, déclarations ajoutées à la suite, écrit à côté puis renommé. Jamais
commité : ce sont des données de vulnérabilité.

| Ce qu'une déclaration nomme | Valeur |
|---|---|
| CVE | `vulnerability.name`, correspondance exacte |
| Hôte | produit `@id` `https://github.com/gfriloux/tabularium/products/host/<host>`, l'hôte du fichier |
| Conteneur | produit `@id` `…/products/host/<host>/container/<name>` |
| Paquet | `products[].subcomponents[].@id` `pkg:generic/<name>`, facultatif, par produit |

| Plusieurs produits | Correspondance |
|---|---|
| `web` + `curl`, `db` + `openssl` | `curl` dans `web`, `openssl` dans `db` ; pas `openssl` dans `web` |
| `web` + `curl`, `db` seul | `curl` dans `web`, tous les paquets de `db` |

Retirer une déclaration, ou en modifier une, se fait en éditant le fichier : à
la main, ou avec `vexctl` (il conserve `status_notes`, où se trouve la date de
revue).

```fish
$EDITOR $TABULARIUM_STORE/github.com+o+web/vex/skitarii.openvex.json
tabularium except skitarii --list
tabularium urgent skitarii
```

## Ce que fait la règle

| Entrée | Devient |
|---|---|
| Couverte par une déclaration active | Quitte `urgent`, `severe, not exposed`, `severe, no image fix` ou `exploited, no fix`, entre dans `excepted` avec son exception (`kind`, `justification`, `reason`, `reviewBy`, `from` : la liste qu'elle a quittée) |
| Couverte uniquement par des déclarations expirées | Reste dans sa liste, marquée `exceptionExpired: <date de revue la plus tardive>` |
| Non couverte | Inchangée |

| Plusieurs déclarations couvrent une entrée | L'emporte |
|---|---|
| `not_affected` et `later` | `not_affected` |
| Même geste | Le `timestamp` le plus récent (celui du document quand une déclaration n'en a pas), puis la dernière du fichier |

Les chiffres et le code de sortie sont calculés après le déplacement : une CVE
exceptée ne donne plus 10, entrée KEV comprise (elle reste visible dans
`excepted`). Les comptes sont des entrées, dans l'unité de la liste dont elles
viennent (une entrée d'image, une fois par CVE et par conteneur).

## Cas

| Cas | Comportement |
|---|---|
| Pas de fichier | Aucune exception, rien n'est dit, `excepted` vaut `0` |
| Pas du JSON, pas un document OpenVEX (`@context` commençant par `https://openvex.dev/ns`, tableau `statements`), plusieurs documents | Rien n'est excepté ; stderr `tabularium: exceptions of <host> unreadable` (pour un hôte couvert uniquement) ; `excepted` vaut `?` ; code de sortie 11 (10 quand quelque chose est urgent). Les autres cellules gardent leurs chiffres |
| Une déclaration invalide | Elle n'excepte rien, les autres s'appliquent ; `exceptions: statement <n> invalid (<why>) <CVE>` dans `urgent <host>` ; code de sortie inchangé |
| Expirée | La CVE est de retour dans sa liste, `[exception expired <date>]` ; comptée `[N expired]` dans la cellule `excepted` ; une CVE que la distribution ne corrigera pas est listée sous son conteneur avec le marqueur, comptes inchangés |
| Ne correspond à rien (CVE disparue, faute de frappe) | Comptée nulle part ; `except --list` dit `matches nothing` |

Raisons d'une déclaration invalide : `unknown status`, `no vulnerability name`,
`unknown justification`, `no review date` (notes ne commençant pas par
`review by YYYY-MM-DD: `, ou date qui n'existe pas, ou pas de raison),
`unknown product` (pas l'IRI de cet hôte, pas une IRI d'hôte ou de conteneur,
aucun produit), `unknown package` (un sous-composant qui n'est pas
`pkg:generic/<name>`).

## Ce qui est affiché

| Où | Quoi |
|---|---|
| `tabularium urgent` | Colonne `excepted` après `exploited, no fix` : nombre, `[N expired]`, `?` quand le fichier est illisible |
| `tabularium urgent <host>` | Après `exploited, no fix` : `excepted (N):`, une ligne par CVE (et par conteneur, paquets regroupés) : sévérité, CVE, `<container>:`, paquets, `not affected (<justification>)` ou `later until <date>`, la raison ; les lignes `exceptions:`. `excepted: ? (exceptions unreadable)` |
| `tabularium status <host>` | Ligne `excepted: N [N expired]` (seulement quand l'export `urgency` est à jour) |
| `tabularium status` | Pas de colonne |
| `tabularium web` | Colonne `excepted` du parc (lien vers le tableau de l'hôte) ; page de l'hôte : tableau `excepted` (sévérité, CVE, conteneur, paquet, geste, raison, date de revue), les lignes `exceptions:`, le marqueur d'expiration dans les autres tableaux |

Export `urgency`, par hôte couvert : `excepted` (`[]` sans exception) et
`exceptions` `{file, unreadable, statements, invalid: [{index, vulnerability, why}], nextReview}`.
`statements` vaut 0 sans document, null quand il est illisible. `nextReview`
est la date de revue la plus proche d'un `later` qui excepte une entrée. Un
export antérieur aux exceptions se lit comme « aucune exception ».

## Limites

| Limite | Effet |
|---|---|
| Une date de revue passe après le dernier `urgent` | `status` et le site comparent `exceptions.nextReview` à la date du jour : une fois dépassée, les chiffres d'urgence de l'hôte affichent `outdated (tabularium urgent)` (`-` sur le site). Relancer `tabularium urgent` |
| Le fichier est édité après le dernier `urgent` | Pas vu tant que `tabularium urgent` n'est pas relancé |
| Aucune commande ne retire une déclaration | Éditer le fichier |
| Deux `tabularium except` en même temps | Une mise à jour peut être perdue |
| Par CVE, conteneur et paquet uniquement | Pas d'exception par lot (toutes les CVE d'un paquet, d'une sévérité) |
| Pas transmises aux scanners | Appliquées par `urgent` sur ses listes ; les exports `cve` et `grype` ne sont pas touchés |
