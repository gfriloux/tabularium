# Changements et notifications

`tabularium urgent` affiche ce qui a changé depuis le lancement précédent. Avec
`--notify`, il envoie les changements en mal aux canaux déclarés à la main.
Rien n'est planifié et rien n'est envoyé sans `--notify`. Spec :
[2026-12-24-notify-design.md](../superpowers/specs/2026-12-24-notify-design.md).

## Événements

Un événement concerne un hôte ; il est calculé à partir de l'export `urgency`
et d'un état vu (ce qu'un lecteur a déjà appris). Règle : `src/jq/events.jq`.

| Type | Quand | Envoyé |
|---|---|---|
| `unknown` | Hôte inconnu (couverture autre que `covered`, `comparison unknown`, `exceptions unreadable`), ou pas de catalogue KEV (sans hôte) | oui |
| `urgent` | Une clé de `urgent` absente de l'état | oui |
| `exploited` | La même chose pour `exploitedNoFix` | oui |
| `expired` | Une entrée de `severeNotExposed` ou `severeNoImageFix` dont l'exception a expiré, nouvelle pour l'état | oui |
| `resolved` | Une clé de `urgent` ou `exploited` de l'état, disparue de l'export | jamais (terminal seulement) |

- Clé d'une entrée : `[id, image, null]`, ou `[id, null, package]` sans image ; la version n'en fait pas partie.
- Le `list` d'un événement porte les noms du prédicat : `urgent`, `exploitedNoFix`, `severeNotExposed`, `severeNoImageFix`.
- Un hôte dont les listes ne sont pas fiables (pas `covered`, ou pas de catalogue KEV) garde les clés de son état : rien n'est perdu, rien n'est répété quand il est de nouveau couvert.
- Un hôte couvert avec une comparaison inconnue (`unknown` non vide, par exemple `update` sauté par `cve --no-build`) : les nouvelles clés sont annoncées et ajoutées, aucun `resolved`, aucune clé ne quitte l'état ; les clés disparues sont résolues quand la comparaison revient.
- Une exception qui expire sur une entrée de `urgent` ou `exploitedNoFix` donne un événement de ce type, avec la date.

## États vus

| Lecteur | Fichier (sous `$TABULARIUM_STORE/<repo>/notify/`) | Réécrit |
|---|---|---|
| Le terminal | `.terminal.json` | À chaque lancement de `urgent` |
| Un canal | `<name>.json` | Quand une livraison vers lui a réussi, ou qu'il n'y avait rien à envoyer |

- Pas d'état, ou un fichier qui n'est pas un état : le terminal n'affiche aucune ligne `since` ; un canal part d'un état vide, donc tout ce qui est urgent maintenant est nouveau pour lui.
- Un état édité à la main avec une entrée d'hôte invalide est lu comme une absence d'état pour cet hôte.
- Pour qu'un canal réentende tout, supprimez son fichier.

```fish
rm $TABULARIUM_STORE/<repo>/notify/team.json
```

## Le terminal

Après le tableau (ou le détail de l'hôte), avant `export:` :

```text
since 2026-12-20 16:33:
  alpha     - urgent     CVE-2026-1  openssl
  alpha     - exploited  CVE-2026-24  web
  beta      ? unknown    stale
  skitarii  + urgent     9.8  CVE-2026-1  openssl  deploy
  skitarii  + expired    CVE-2026-22  web: curl  (2027-01-15, severe, no image fix)
```

- En-tête : le `generatedAt` de l'état du terminal, en UTC, à la minute ; `no change` quand rien n'a bougé.
- `urgent <host>` montre les événements de cet hôte et celui sans hôte ; seuls l'entrée de cet hôte et le `kev` de l'état changent (`generatedAt`, `export` et les autres hôtes restent), donc le `urgent` suivant montre encore les changements des autres hôtes. Sans état utilisable : écrit en entier.
- État non écrit : `tabularium: seen state not written` sur stderr, code de sortie inchangé.

## `notify.json`

`${TABULARIUM_NOTIFY:-$TABULARIUM_STORE/<repo>/notify.json}`, écrit à la main,
jamais commité. Il doit contenir exactement un document JSON (un fichier vide
ou plusieurs documents sont invalides).

```json
{"channels": [
  {"name": "me", "type": "mail", "to": ["owner@example.org"], "detail": "full"},
  {"name": "team", "type": "webhook", "urlFile": "/run/secrets/tabularium-webhook"},
  {"name": "desktop", "type": "command", "command": ["/home/owner/bin/notify"], "detail": "full"}
]}
```

| Champ | Règle |
|---|---|
| `name` | Obligatoire, unique, `[A-Za-z0-9][A-Za-z0-9._-]*` (il nomme un fichier d'état) |
| `type` | `mail`, `webhook` ou `command` |
| `detail` | `none` (par défaut) ou `full` |
| `mail` : `to`, `from` | `to` : tableau non vide d'adresses ; `from` facultatif. Ni caractère de contrôle, ni virgule, ni espace |
| `webhook` : `url` ou `urlFile` | Exactement un des deux. `http://` ou `https://` ; une `url`, ou la première ligne d'un `urlFile`, contenant un guillemet double, une barre oblique inverse, un blanc ou un caractère de contrôle est refusée (fichier invalide pour `url`, `failed (url unreadable)` pour `urlFile`). Un `urlFile` absent ou vide est une livraison en échec, pas un fichier invalide |
| `command` : `command` | Tableau non vide de chaînes, lancé tel quel, sans shell ; un élément contenant un caractère de contrôle est refusé |
| Tout le reste | Champ ou type inconnu : le fichier est invalide |

`"channels": []` est valide et n'envoie rien.

## Canaux

Un message par canal et par lancement, construit à partir des événements en mal
depuis l'état vu du canal ; s'il n'y en a aucun, rien n'est envoyé.

| Canal | Livraison | Succès |
|---|---|---|
| `mail` | `sendmail -t -i` pris dans le `PATH` de l'appelant ; texte brut UTF-8, 8 bits ; sujet `tabularium: news on N hosts` (`1 host` pour un seul), `tabularium: test message` pour `--test` | code de sortie 0 ; sinon `exit <n>`, `sendmail not found`, `message not built` |
| `webhook` | `curl -q --globoff` en POST (pas de `~/.curlrc`, pas de motif d'URL), `application/json`, 20 s, pas de redirection ; l'URL arrive à curl sur stdin (`-K -`), jamais sur sa ligne de commande, jamais affichée | 2xx ; sinon `HTTP <code>`, `no answer`, `timeout` |
| `command` | Le contenu sur stdin, sa sortie standard vers le stderr de tabularium, l'environnement de l'appelant, 60 s | code de sortie 0 ; sinon `exit <n>`, `timeout` |

`detail`, contenu envoyé par `webhook` (corps) et `command` (stdin) :

| `detail` | Contenu |
|---|---|
| `none` | `{"source": "tabularium", "detail": "none", "text": "tabularium: news on 2 hosts. Run: tabularium urgent", "hosts": 2}` : aucun nom d'hôte, de dépôt, de CVE ni de paquet |
| `full` | La même chose plus `repository`, `generatedAt`, `since` (ou `null`), `events` ; `text` porte les lignes du terminal sans les `resolved` |

Une notification de bureau, comme le canal `desktop` de l'exemple ci-dessus (le contenu est sur stdin) :

```fish
#!/usr/bin/env fish
# /home/owner/bin/notify
notify-send tabularium (jq -r .text)
```

## Commandes

| Commande | Effet |
|---|---|
| `tabularium urgent [<host>] [--notify]` | `--notify` avant ou après `<host>` ; notifie pour tout le parc. Un argument commençant par `-` autre que `--notify` est une erreur d'usage (64) |
| `tabularium notify --test [<name>]` | Envoie `{"source": "tabularium", "detail": "none", "text": "tabularium: test message", "test": true}` à chaque canal ou à celui nommé ; une ligne par canal (`<name>  <type>  delivered` ou `failed (<why>)`) ; ne lit que `notify.json`, ne touche à aucun état |

Les canaux sont livrés dans l'ordre du fichier ; l'échec de l'un n'arrête pas
les autres. Un échec affiche `tabularium: notify <name> failed (<why>)` sur
stderr, jamais l'URL ni le corps d'une réponse, et laisse l'état du canal tel
quel : le `--notify` suivant envoie tout ce qui s'est passé depuis.

| Code de sortie | `urgent --notify` | `notify --test` |
|---|---|---|
| 0 | Rien d'urgent ni d'inconnu, toutes les livraisons faites | Tout livré |
| 10, 11 | Quelque chose d'urgent, d'inconnu (l'emportent sur 12) | |
| 12 | Ni l'un ni l'autre, et une livraison a échoué | Une a échoué |
| 1 | `notify.json` absent, illisible ou invalide (rien n'est calculé ni écrit) | La même chose, ou un canal absent du fichier |
| 64 | Usage | Usage |

## Limites connues

- Un chemin répète un message : la livraison a été faite, puis l'état du canal n'a pas pu être écrit. C'est une livraison en échec (`seen state not written`, code de sortie 12), donc le `--notify` suivant renvoie les mêmes nouvelles.
- Une erreur pendant le calcul du message d'un canal (`payload not computed`, `channel unreadable`) est une livraison en échec pour ce canal : rien n'est envoyé, son état n'est pas touché.
- Un canal `command` ne peut pas utiliser le terminal : sa sortie standard part sur stderr, et Ctrl-C l'atteint au plus tard à la fin du délai.
- Deux `urgent --notify` lancés en même temps peuvent livrer tous les deux les mêmes nouvelles.
- Sans catalogue KEV, les nouvelles des listes (`urgent`, `exploited`, `expired`, `resolved`) sont retenues jusqu'à son retour.
- `notify --test` n'a tourné jusqu'ici que contre des faux (`curl`, `sendmail`, une commande) : un premier vrai `tabularium notify --test` est la façon de vérifier un canal.
- Pas de planification, pas de nouvel essai dans un même lancement, pas de contenu propre à une messagerie, pas d'en-tête d'authentification : `command` couvre ces besoins.
