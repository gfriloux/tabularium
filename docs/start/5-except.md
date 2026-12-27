---
time: "optional"
needs: "a CVE listed by tabularium urgent"
---

# Set a CVE aside

Some CVEs do not concern you, or can wait. `tabularium except` writes down
your judgement on one CVE of one host, and `tabularium urgent` applies it at
its next run. The CVE moves to `excepted`, still counted and listed.

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --later 2027-03-01 --reason 'fix due in February'
tabularium urgent skitarii
```

| Gesture | Means | Ends |
|---|---|---|
| `--not-affected <justification>` | does not concern us | never, until you edit the statement out |
| `--later <YYYY-MM-DD> --reason <text>` | seen, later | the day after the review date (UTC): the CVE is back in its list |

The justification is one of `component_not_present`,
`vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`. The reason is optional with
`--not-affected` and mandatory with `--later`.

`except` prints the statement it wrote and the command to run next. Example
for the first line above:

```text
CVE-2026-11  skitarii  any package  not affected (component_not_present)
rerun: tabularium urgent skitarii
```

Without `--container`, the statement covers the host's own packages. For a CVE
of a container image, name the container with `--container web` (repeatable).
`--package openssl` narrows it to one package.

An excepted CVE no longer counts in the exit code, a KEV entry included: it
stays visible in `excepted`. The statements live in
`$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json`, never committed.
`tabularium except skitarii --list` lists them, with their state (`active`,
`expired`, `matches nothing`, `invalid (<why>)`). No command removes one: edit the file.

## If it refuses

| What you see | What to do |
|---|---|
| Exit 64, the usage, nothing written | Check the justification, the date (today or later), the reason (mandatory with `--later`), one gesture only, an identifier shaped `CVE-N-N` |
| Exit 1, `tabularium: no deployment recorded for skitarii` | The host has no record ([step 2](2-record.md)) |
| `tabularium: nothing matches CVE-2026-11 on skitarii in the last urgent export` | Written anyway. Check the CVE and the container name: a typo matches nothing |

Every option, refusal and case: [exceptions.md](../exceptions.md).

> [!TIP]
> Done when `tabularium urgent skitarii` lists the CVE under `excepted (N):`,
> with `not affected (component_not_present)` or `later until 2027-03-01`.

> [!NOTE]
> Why keep an excepted CVE in view? An exception is a judgement, and a
> judgement can be wrong or go out of date. The CVE stays listed with its
> reason, and a `later` comes back to its list once its date has passed.
