---
time: "facultatif"
needs: "une CVE listée par tabularium urgent"
---

# Écarter une CVE

Certaines CVE ne vous concernent pas, ou peuvent attendre. `tabularium except`
note votre jugement sur une CVE d'un hôte, et `tabularium urgent` l'applique à
son prochain lancement. La CVE passe dans `excepted`, toujours comptée et
listée.

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --later 2027-03-01 --reason 'fix due in February'
tabularium urgent skitarii
```

| Geste | Veut dire | Fin |
|---|---|---|
| `--not-affected <justification>` | « ne nous concerne pas » | jamais, tant que vous ne retirez pas la déclaration du fichier |
| `--later <YYYY-MM-DD> --reason <text>` | « vu, plus tard » | le lendemain de la date de revue (UTC) : la CVE revient dans sa liste |

La justification est l'une de `component_not_present`,
`vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`. La raison est facultative avec
`--not-affected` et obligatoire avec `--later`.

`except` affiche la déclaration écrite et la commande à lancer ensuite.
Exemple pour la première ligne ci-dessus :

```text
CVE-2026-11  skitarii  any package  not affected (component_not_present)
rerun: tabularium urgent skitarii
```

Sans `--container`, la déclaration porte sur les paquets propres de l'hôte.
Pour une CVE d'une image de conteneur, nommez le conteneur avec
`--container web` (répétable). `--package openssl` la restreint à un paquet.

Une CVE écartée ne compte plus dans le code de sortie, une entrée KEV
comprise : elle reste visible dans `excepted`. Les déclarations vivent dans
`$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json`, un fichier jamais
commité.
`tabularium except skitarii --list` les liste, avec leur état (`active`,
`expired`, `matches nothing`, `invalid (<why>)`). Aucune commande n'en retire une : éditez le
fichier.

## En cas de refus

| Ce que vous voyez | Que faire |
|---|---|
| Code 64, l'usage, rien d'écrit | Vérifiez la justification, la date (aujourd'hui ou plus tard), la raison (obligatoire avec `--later`), un seul geste, un identifiant de la forme `CVE-N-N` |
| Code 1, `tabularium: no deployment recorded for skitarii` | L'hôte n'a pas d'enregistrement ([étape 2](2-record.md)) |
| `tabularium: nothing matches CVE-2026-11 on skitarii in the last urgent export` | Écrite quand même. Vérifiez la CVE et le nom du conteneur : une faute de frappe ne correspond à rien |

Chaque option, refus et cas : [exceptions.md](../exceptions.md).

> [!TIP]
> C'est bon quand `tabularium urgent skitarii` liste la CVE sous
> `excepted (N):`, avec `not affected (component_not_present)` ou
> `later until 2027-03-01`.

> [!NOTE]
> Pourquoi garder une CVE écartée en vue ? Une exception est un jugement, et un
> jugement peut être faux ou se périmer. La CVE reste listée avec sa raison, et
> un `later` revient dans sa liste une fois sa date passée.
