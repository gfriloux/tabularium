# Exceptions on one CVE — design

Status: approved by the owner (2026-12-20), built; amended where the build
taught something (last section). Piece C of
`docs/superpowers/specs/2026-12-15-exposure-design.md` (A exposure, done;
B images, done; C this document).

## Intent

Piece B made the fleet's real state visible: on the host with 9 images,
`severe, no image fix` lists 232 CVEs (one per CVE and container). Of them,
152 have a fix upstream for at least one package (the image is late), 41
are CVEs the image's distribution has decided not to fix, 39 have no fix. Nobody reads 232 lines
at each run, so the list hides the few that deserve a decision.

Piece C lets the owner record a judgement on one CVE, so that it leaves the
lists, stays counted, and comes back when the judgement ends. The owner
asked to follow the practice of the trade rather than invent one.

## What the trade does (basis of the choices)

| Principle | Source |
|---|---|
| A judgement is about one vulnerability and one product, with a reason from a closed list | VEX; OpenVEX `not_affected` requires a `justification` or an `impact_statement` (spec v0.2.0, read 2026-12-20) |
| "Later" is a risk acceptance: a reason and a review date | scanners and risk management practice; OpenVEX has no expiry field (same reading) |
| A judgement removes nothing: the line moves and stays traceable | Dependency-Track (analysis state apart from suppression), VEX |
| What the distribution already judged is not judged again | Debian marks CVEs it will not fix; grype reports `wont-fix` |
| Fix the cause before excepting; no exception by lot | common practice |

## Goals

1. CVEs the distribution will not fix are counted apart from
   `severe, no image fix`, with nothing to write.
2. The owner records "does not concern us" on one CVE: permanent, with a
   justification from OpenVEX's list.
3. The owner records "seen, later" on one CVE: a reason and a review date,
   both mandatory.
4. An excepted CVE leaves `urgent` and the other lists, and is counted and
   listed as `excepted`, with its reason. The exit code no longer counts it.
5. A review date in the past brings the CVE back in its list, marked.
6. An exceptions file that cannot be read never hides a CVE and never
   passes unnoticed.

## Non-goals

- Exceptions by lot: every CVE of a package, of a container, of a severity.
- Judging for the owner: no automatic `not_affected`.
- EPSS, a new prioritisation.
- `grype --vex`: it would apply at scan time, to images only, and a new
  exception would need a rescan.
- Sharing or publishing the statements. They are vulnerability data.
- Removing a statement by a command (edit the file, see "The file").

## Anti-goals

- A "later" that becomes permanent because nobody set or reread a date.
- A CVE hidden by a file the tool read wrongly.
- A figure that drops with no trace of why.

## Constraints

- Statements are OpenVEX files in the store, never in a repository (owner,
  2026-12-06).
- The rule is in `src/jq/urgency.jq` only; `status` and the site read the
  `urgency` export.
- Applied by `tabularium urgent`: no `nix`, no rescan, seconds.
- No new runtime dependency: the file is written and read with `jq`.

## Approaches

| # | Approach | Trade-off |
|---|---|---|
| 1 | OpenVEX files, written by a `tabularium except` command | The command enforces the reason and the date; one more command |
| 2 | OpenVEX written by hand with `vexctl`, no command | No code of ours; product identifiers typed by hand; nothing enforces the review date |
| 3 | OpenVEX for "does not concern us", a format of ours for "later" | OpenVEX stays untouched; two formats, two places to look |

**Owner picked 1** (2026-12-20), in two deliveries: the `wont-fix` split
first, then the exceptions.

Amended after a spike (my call): approach 1 was presented with the review
date in a field of our own. `vexctl` 0.4.1 drops unknown fields on `merge`
and `add` (tried 2026-12-20), so a date kept there would vanish the day the
file goes through `vexctl`. The date lives in `status_notes`, a standard
free-text field that `vexctl` keeps, in a fixed form (see "Seen, later").
The documents stay plain OpenVEX.

## Delivery 1: what the distribution will not fix

grype's fix state is already in the `cve` export (`fix`: `fixed`,
`not-fixed`, `wont-fix`, `unknown`) and on each `severeNoImageFix` entry.
Today `wont-fix` is printed as `no fix known`.

| Point | Behaviour |
|---|---|
| Unit | A CVE in a container (as the figure counts today) is "will not fix" when every one of its package entries has `fix: "wont-fix"` and none has `fixUnknown` |
| Figure `severe, no image fix` | No longer counts them, in `urgent`, `status <host>` and the site |
| `urgent <host>`, header | `severe, no image fix (191; 41 the distribution will not fix):`; the second part absent when 0 |
| `urgent <host>`, container line | The states still add up to the first figure; the excluded ones follow a semicolon: `uptime-kuma: 145 (fix upstream 125, no fix known 20; 9 will not fix)`. A container with nothing else: `db: 0 (3 will not fix)` |
| `urgent <host>`, CVE lines | Those CVEs are not printed |
| A CVE with mixed states | Stays counted and printed; a `wont-fix` package reads `will not fix` in its parenthesis |
| Export | Unchanged: the entries stay in `severeNoImageFix` with their `fix` |
| Site, host page | The rows stay in the table, fix column `will not fix`; the heading carries both figures |
| `exploited, no fix` | Unchanged: a KEV entry is always shown |

The count is defined once in `urgency.jq` (next to `no_fix_count`) and
mirrored in `web/src/view.rs`, under the parity test of `tests/web.nix`.

## Delivery 2: exceptions

### The two statements

| Gesture | OpenVEX | Mandatory | Ends |
|---|---|---|---|
| Does not concern us | `status: not_affected`, `justification` | the justification, one of OpenVEX's five labels | never (until the statement is edited out) |
| Seen, later | `status: under_investigation`, `status_notes` | a review date and a reason | at the review date |

Justification labels: `component_not_present`,
`vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`.

#### Seen, later

`status_notes` starts with `review by YYYY-MM-DD:`, a space, then the reason.
An `under_investigation` statement whose notes do not start that way, or
whose date is not a real date, excepts nothing and is reported as invalid
(see "A file that is wrong"). The date is compared in UTC with the time of
the `urgent` run (`TABULARIUM_NOW` in tests); the statement is expired the
day after the date.

`affected` and `fixed` statements are read and ignored: they except nothing.

### What a statement is about

| OpenVEX field | Value | Matches |
|---|---|---|
| `vulnerability.name` | the CVE identifier | entries with that `id`, exactly |
| `products[].@id` | `https://github.com/gfriloux/tabularium/products/host/<host>` | the host's own entries (no `image`) |
| `products[].@id` | `…/products/host/<host>/container/<name>` | the entries of that container |
| `products[].subcomponents[].@id` | `pkg:generic/<package name>`, optional | entries of that package, by name alone, as the rule matches exposure; absent: every package |

A statement may name several products (one CVE in four containers: one
statement). The host of the IRI must be the host of the file; another one
is invalid.

When several valid statements match an entry, `not_affected` wins over
`under_investigation`, then the newest `timestamp`.

### The file

`$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json`: one OpenVEX document
per host, `@context` `https://openvex.dev/ns/v0.2.0`, `author` from
`git config user.name` (else `tabularium`), `version` incremented at each
write, statements appended. Written aside then renamed, never partial. The
owner may edit it by hand or with `vexctl`; removing a statement is such an
edit.

### The command

```fish
tabularium except <host> <CVE> [--container <name>]… [--package <name>] --not-affected <justification> [--reason <text>]
tabularium except <host> <CVE> [--container <name>]… [--package <name>] --later <YYYY-MM-DD> --reason <text>
tabularium except <host> --list
```

| Point | Behaviour |
|---|---|
| Without `--container` | The product is the host |
| `--reason` with `--not-affected` | Goes to `status_notes` |
| Refused, exit 64 | Unknown justification, a date that is not a date or is past, `--later` without `--reason`, both gestures, a CVE identifier not shaped `CVE-N-N` |
| A statement that matches nothing in the newest `urgency` export | Written, with a warning naming what did not match (a typo in a container name must be seen) |
| Output | The statement in one line, and `rerun: tabularium urgent <host>` |
| `--list` | One line per statement: CVE, where, package, gesture, reason, review date, state (`active`, `expired`, `invalid`, `matches nothing`) |
| No `nix`, no network | It reads the store only |

### In the rule

`tabularium urgent` hands the host's document to `urgency.jq`. After the
four lists are computed, each entry is matched against the valid, unexpired
statements.

| Entry | Becomes |
|---|---|
| Matched by an active statement | Leaves its list, enters `excepted` with `exception: {kind, justification, reason, reviewBy, from}` (`kind`: `not_affected` or `later`; `from`: the list it left) |
| Matched only by an expired statement | Stays in its list, with `exceptionExpired: "<date>"` |
| Not matched | Unchanged |

Consequences, by construction: the figures and the exit code are computed
on the lists after the move, so an excepted CVE no longer gives 10. This
includes a KEV entry: the owner's dated or justified word is the point of
the piece (my call; the entry stays visible in `excepted` with `KEV` in its
reasons).

`excepted` is counted like the list an entry left: image entries once per
CVE and container.

### A file that is wrong

| Case | Behaviour |
|---|---|
| No file | No exception; nothing said |
| Not JSON, not an OpenVEX document (`@context`, `statements` array) | Nothing excepted; stderr `tabularium: exceptions of <host> unreadable`; the host carries `exceptions.unreadable: true`, its `excepted` cell is `?`, `urgent <host>` says `excepted: ? (exceptions unreadable)`, and the exit class is 11. `unknown` (comparison names) is not touched: the other cells keep their figures |
| One statement invalid (no `vulnerability.name`, `not_affected` without a known justification, `under_investigation` without the dated notes, a product of another host or of an unknown shape) | That statement excepts nothing; the others apply; it is listed in `exceptions.invalid` and `urgent <host>` prints one line per entry of that list; the exit code does not move |

### What is shown

| Where | What |
|---|---|
| `urgent`, fleet table | A column `excepted` after `exploited, no fix`: the count, then `[N expired]` when some are, `?` when the file is unreadable |
| `urgent <host>` | After `exploited, no fix`: `excepted (N):`, one line per CVE and place: severity, CVE, `<container>:` if any, packages, `not affected (<justification>)` or `later until <date>`, the reason; expired entries carry `[exception expired <date>]` in their own list; `exceptions: N invalid` lines |
| `status <host>` | A line `excepted: N` then `[N expired]` |
| Site, fleet | A column `excepted` |
| Site, host page | A table `excepted` (severity, CVE, container, package, gesture, reason, review date) and the expired marker in the other tables |

### Export

`urgency` predicate, per covered host: `excepted` (array, `[]` when the
host has no file) and `exceptions`:

| Field | Value |
|---|---|
| `file` | basename of the document, null without one |
| `unreadable` | true when the document could not be read |
| `statements` | number of statements read |
| `invalid` | `[{index, vulnerability, why}]`: position in `statements` (from 0), the CVE named or null, the reason |
| `nextReview` | earliest review date among the statements that except an entry, null without one |

Every count shown is a count of entries, in the unit of the list they come
from: `excepted` is the length of that list (image entries once per CVE and
container), `[N expired]` the entries of the other lists that carry
`exceptionExpired`. A statement that matches nothing (the CVE is gone) is
counted nowhere; `except --list` shows it. The predicate type stays `v0.1`; a reader that does
not know the fields sees shorter lists. `status` and the site treat an
export without `excepted` as "no exception".

Staleness, two cases:

| Case | Behaviour |
|---|---|
| The file is edited after the export | Not seen until `tabularium urgent` runs again; `except` says so (`rerun: …`) |
| A review date passes after the export | `status` (the shell's day: `TABULARIUM_NOW`, else `date -u`, passed to jq) and the site (its generation time, `utc_now`) compare `exceptions.nextReview` with today: once it is past, the host's urgency figures read `outdated (tabularium urgent)` (`-` on the site), as for a host scanned again since. An expired "later" is never shown as still excepted |

## Tests

| Test | Covers |
|---|---|
| `tests/urgency-rule.nix` | The `wont-fix` count; matching (CVE, host, container, package); the two gestures; expiry at the day boundary; precedence; invalid statements; a KEV entry excepted; exit class |
| `tests/urgent.nix` | The printed lines of both deliveries; unreadable file → exit 11; `status <host>` |
| `tests/except.nix` (new) | The command: the document written, appended, the refusals, `--list`, the warning for a statement that matches nothing |
| `web/tests/*`, `tests/web.nix` | The columns, the table, parity of the figures with `status` |

## Docs

`docs/exceptions.md` (new, terse: the two gestures, the command, the file,
the cases), `CLAUDE.md`, `docs/design.md`, `docs/images.md` (the `wont-fix`
split).

## Left to the builder

- The exact wording of warnings and of the `--list` columns.
- Where the matching sits in `urgency.jq` and how the document reaches it
  (a file argument, as the KEV catalogue).
- The site's markup for the new column and table.
- Whether `except` shares the store-reading helpers of `urgent`.

## My calls, to check when reading

| Call | Why |
|---|---|
| The review date in `status_notes`, fixed form | Survives `vexctl`; no field outside the standard |
| "Later" is `under_investigation`, not `affected` | "Not yet decided" is what the owner means; `affected` asks for a remediation |
| Product IRIs under the project's GitHub namespace, packages as `pkg:generic/<name>` | Same namespace as the predicate types; the rule matches by name alone |
| A host statement does not reach the host's containers | A container is another product; one statement can name several |
| An excepted KEV entry leaves `urgent` | Else "does not concern us" could never silence a false alarm |
| A past review date is refused at writing | A statement born expired is a typo |
| No `--remove` | Editing a JSON file is enough for a first version |
| An unreadable file gives exit 11, an invalid statement does not | The first hides an unknown number of judgements; the second is one line, shown |
| A passed review date makes the stored figures outdated in `status` and on the site | The first anti-goal: a "later" must not outlive its date because nobody reran `urgent` |
| Counts are entries, not statements | The figures sit next to lists of entries |
| A CVE with mixed fix states stays counted | One package of it can still be fixed |

## Amended while building

Documented as built in [exceptions.md](../../exceptions.md).

| Spec | Built |
|---|---|
| `exceptions.statements`: number of statements read | 0 for a host without document, null for an unreadable one |
| `urgent <host>`, `excepted (N):`: one line per CVE and place | A host entry is one line per entry (a package and version each); image entries are one line per CVE and container, the packages joined (unless their exceptions differ) |
| `--list`: CVE, where, package, gesture, reason, review date, state | A leading column, the statement's index in the document, no header; an invalid statement shows `invalid (<why>)`; `matches nothing` needs an `urgent` export covering the host, else a valid statement is `active` |
| `except` refuses only bad arguments (64) | Also exit 1 when no deployment is recorded for the host and when the host's document is unreadable; a reason with a newline is refused (64); today is a valid review date |
| Warning for a statement that matches nothing | `tabularium: nothing matches <CVE> on <container or host> in the last urgent export`, one per product, only when the export covers the host |
| `src/jq/vex.jq` free to share helpers | jq 1.8.2 aborts (`expand_call_arglist: Unknown function type`) when a module reached only through another module (`status.jq` → `urgency.jq` → `vex.jq`, not also included by the main program) has a top-level function calling another top-level function of its own: `vex_statements` spells the host IRI prefix itself, no call between the top-level definitions. `text.jq` (`table` calls `clean`) is fine: programs include it directly |
| Plan, Task 3: subcomponents of all products merged, matched as places × packages | Wrong: products `web`+`curl` and `db`+`openssl` excepted `openssl` in `web`; a bare product next to one with packages excepted every package of both. Matched per product: a statement keeps `targets: [{place, packages}]`, one per product (`[]`: every package of that place); `places` stays (the targets' places). `--list` shows the packages of all targets, de-duplicated, or `any package` when one target has none |
| `except` checks its arguments in the shell | The new document is built, then read by `vex_statements`: refused (64, nothing written) when the new statement is invalid; the shell keeps the date shape, the past date, the newline. Also refused (64): a `--later` reason with no visible character once control characters and U+200B are removed (U+00A0, U+3000 pass jq's `\s`, not bash's); a host that is empty, `.`, `..`, starts with `-` or holds `/` |
| A jq failure while building the document | `tabularium: exceptions of <host> not written`, exit 1, file untouched |
| `--list` with an unreadable newest `urgency` export | Read as no export: `active`, no warning on the write path |
| Fixtures of `tests/urgent.nix` | Shared with `tests/except.nix` in `tests/urgent-prelude.nix` |
| `tests/vex-jq.nix` not planned | `src/jq/vex.jq` alone |
| `status` and the site show the same cells | The `status` overview has no `excepted` column (a line of `status <host>`, a column of `urgent`); the fleet page of the site has one |

Known limits kept: no command removes a statement; two concurrent `except`
runs can lose an update (read, append, rename).
