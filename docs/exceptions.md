# Exceptions on one CVE

`tabularium except` records the owner's judgement on one CVE of one host, as an
OpenVEX statement. `tabularium urgent` applies it: the CVE leaves its list,
stays counted and listed as `excepted`, and comes back when the judgement ends.
Nothing is removed, nothing is rescanned (no `nix`, no network).

## The two gestures

| Gesture | OpenVEX | Mandatory | Ends |
|---|---|---|---|
| Does not concern us | `status: not_affected`, `justification` | the justification | never, until the statement is edited out |
| Seen, later | `status: under_investigation`, `status_notes: review by YYYY-MM-DD: <reason>` | a review date, a reason | the day after the review date (UTC) |

`not_affected` justifications: `component_not_present`,
`vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`.

`affected` and `fixed` statements are read and ignored.

## The command

```fish
tabularium except skitarii CVE-2026-11 --not-affected component_not_present --reason 'not built in'
tabularium except skitarii CVE-2026-12 --container web --container cache --later 2027-03-01 --reason 'upstream image due in February'
tabularium except skitarii CVE-2026-13 --container web --package openssl --not-affected vulnerable_code_not_in_execute_path
tabularium except skitarii --list
tabularium urgent skitarii
```

| Point | Behaviour |
|---|---|
| Without `--container` | The statement is about the host's own entries (not its containers: a container is another product) |
| `--container` | Repeatable: one statement, several containers |
| `--package` | One package, by name alone; absent: every package |
| Identifier | `CVE-N-N` only: an entry whose id is not one (grype falls back to GHSA or distribution ids) can be excepted only by editing the file |
| `--reason` | Optional with `--not-affected`, mandatory with `--later`; one line |
| Refused (exit 64), nothing written | Unknown justification, a date that is not a date or is past (today is allowed), `--later` without a reason or with a reason without a visible character (control characters and U+200B removed; U+00A0, U+3000 alone), a reason with a newline, both gestures or neither, an identifier not shaped `CVE-N-N`, a host that is empty, `.`, `..`, starts with `-` or holds `/`, any statement the reader would list as invalid (the new document is read before it is written) |
| Exit 1 | No deployment recorded for the host; the host's document unreadable (`tabularium: exceptions of <host> unreadable`); the document could not be built (`tabularium: exceptions of <host> not written`, file untouched) |
| Output | `<CVE>  <where>  <package>  <gesture>`, then `rerun: tabularium urgent <host>` |
| Warning (stderr) | `tabularium: nothing matches <CVE> on <where> in the last urgent export`, one per product; the statement is written anyway (a typo in a container name must be seen) |
| `--list` | One line per statement, no header: index, CVE, where, package, gesture, reason, review date, state; `no exception` without document |
| `--list` package column | The packages of all products, de-duplicated; `any package` when one product has none |
| `--list` states | `active`, `expired`, `matches nothing` (judged on the newest `urgent` export; without one, or when it does not read, a valid statement is `active`), `invalid (<why>)` |

The statement does not reach the rule until `tabularium urgent` runs again.
`TABULARIUM_NOW` overrides the clock (tests only).

## The file

`$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json`: one OpenVEX document per
host (`@context` `https://openvex.dev/ns/v0.2.0`), `author` from
`git config user.name` (else `tabularium`), `version` incremented at each
write, statements appended, written aside then renamed. Never committed: it is
vulnerability data.

| What a statement names | Value |
|---|---|
| CVE | `vulnerability.name`, matched exactly |
| Host | product `@id` `https://github.com/gfriloux/tabularium/products/host/<host>`, the host of the file |
| Container | product `@id` `…/products/host/<host>/container/<name>` |
| Package | `products[].subcomponents[].@id` `pkg:generic/<name>`, optional, per product |

| Several products | Match |
|---|---|
| `web` + `curl`, `db` + `openssl` | `curl` in `web`, `openssl` in `db`; not `openssl` in `web` |
| `web` + `curl`, `db` bare | `curl` in `web`, every package of `db` |

Removing a statement, or changing one, is an edit of the file: by hand, or
with `vexctl` (it keeps `status_notes`, where the review date lives).

```fish
$EDITOR $TABULARIUM_STORE/github.com+o+web/vex/skitarii.openvex.json
tabularium except skitarii --list
tabularium urgent skitarii
```

## What the rule does

| Entry | Becomes |
|---|---|
| Matched by an active statement | Leaves `urgent`, `severe, not exposed`, `severe, no image fix` or `exploited, no fix`, enters `excepted` with its exception (`kind`, `justification`, `reason`, `reviewBy`, `from` the list it left) |
| Matched only by expired statements | Stays in its list, marked `exceptionExpired: <latest review date>` |
| Not matched | Unchanged |

| Several statements match one entry | Wins |
|---|---|
| `not_affected` and `later` | `not_affected` |
| Same gesture | The newest `timestamp` (the document's when a statement has none), then the last in the file |

The figures and the exit code are computed after the move: an excepted CVE no
longer gives 10, a KEV entry included (it stays visible in `excepted`).
Counts are entries, in the unit of the list they come from (an image entry
once per CVE and container).

## Cases

| Case | Behaviour |
|---|---|
| No file | No exception, nothing said, `excepted` is `0` |
| Not JSON, not an OpenVEX document (`@context` starting `https://openvex.dev/ns`, `statements` array), several documents | Nothing excepted; stderr `tabularium: exceptions of <host> unreadable` (for a covered host only); `excepted` is `?`; exit 11 (10 when something is urgent). The other cells keep their figures |
| One statement invalid | It excepts nothing, the others apply; `exceptions: statement <n> invalid (<why>) <CVE>` in `urgent <host>`; exit code unchanged |
| Expired | The CVE is back in its list, `[exception expired <date>]`; counted `[N expired]` in the `excepted` cell; a CVE the distribution will not fix is listed under its container with the marker, counts unchanged |
| Matches nothing (CVE gone, typo) | Counted nowhere; `except --list` says `matches nothing` |

Invalid statement reasons: `unknown status`, `no vulnerability name`,
`unknown justification`, `no review date` (notes not starting `review by
YYYY-MM-DD: `, or not a real date, or no reason), `unknown product` (not this
host's IRI, not a host or container IRI, no product), `unknown package` (a
subcomponent that is not `pkg:generic/<name>`).

## What is shown

| Where | What |
|---|---|
| `tabularium urgent` | Column `excepted` after `exploited, no fix`: count, `[N expired]`, `?` when the file is unreadable |
| `tabularium urgent <host>` | After `exploited, no fix`: `excepted (N):`, one line per CVE (and per container, packages joined): severity, CVE, `<container>:`, packages, `not affected (<justification>)` or `later until <date>`, the reason; the `exceptions:` lines. `excepted: ? (exceptions unreadable)` |
| `tabularium status <host>` | Line `excepted: N [N expired]` (only when the `urgency` export is current) |
| `tabularium status` | No column |
| `tabularium web` | Fleet column `excepted` (links to the host's table); host page: table `excepted` (severity, CVE, container, package, gesture, reason, review date), the `exceptions:` lines, the expired marker in the other tables |

`urgency` export, per covered host: `excepted` (`[]` without exception) and
`exceptions` `{file, unreadable, statements, invalid: [{index, vulnerability,
why}], nextReview}`. `statements` is 0 without a document, null when it is
unreadable. `nextReview` is the earliest review date of a `later` that
excepts an entry. An export made before exceptions reads as "no exception".

## Limits

| Limit | Effect |
|---|---|
| A review date passes after the last `urgent` | `status` and the site compare `exceptions.nextReview` with today: once it is past, the host's urgency figures read `outdated (tabularium urgent)` (`-` on the site). Rerun `tabularium urgent` |
| The file is edited after the last `urgent` | Not seen until `tabularium urgent` runs again |
| No command removes a statement | Edit the file |
| Two `tabularium except` at once | One update can be lost |
| By CVE, container and package only | No exception by lot (every CVE of a package, of a severity) |
| Not given to the scanners | Applied by `urgent` on its lists; `cve` exports and `grype` are untouched |
