# Exceptions on one CVE Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CVEs the distribution will not fix leave the `severe, no image fix` figure, and the owner can except one CVE ("does not concern us", "seen, later") with OpenVEX statements kept in the store.

**Architecture:** Two deliveries. Delivery 1 (Tasks 1 and 2) changes a count and its display. Delivery 2 (Tasks 3 to 8) adds a reader of OpenVEX documents (`src/jq/vex.jq`), applies the statements inside the rule (`src/jq/urgency.jq`) when `tabularium urgent` runs, adds the `tabularium except` command that writes the documents, and shows `excepted` in `urgent`, `status` and the site, which only read the `urgency` export.

**Tech Stack:** bash (`writeShellApplication`), jq, Nix test derivations with fakes (`tests/lib.nix`), Rust for the site (`web/`).

**Spec:** `docs/superpowers/specs/2026-12-20-exceptions-design.md`. Read it first; `CLAUDE.md` is the project context.

## Global Constraints

- The rule lives in `src/jq/urgency.jq` only; `status` and the site read the `urgency` export.
- No new runtime dependency: documents are read and written with `jq`.
- `tabularium urgent` and `tabularium except` run no `nix` and no network (apart from the KEV cache `urgent` already has).
- Statements live in `$TABULARIUM_STORE/<repo>/vex/<host>.openvex.json`, never in a repository.
- Never `0` for something unknown (`?`), never an old figure (`outdated (tabularium urgent)`).
- Every text of an export or of a document that is printed goes through `clean` (`src/jq/text.jq`).
- Large JSON never goes through a command-line argument: files, `--slurpfile`, stdin.
- Tests: never a bare `! cmd` (use `absent <pattern> <file>` or `if …; then exit 1; fi`), never assign `$out`.
- Fixtures, tests, docs and commit messages hold invented names only: no host, container, image or CVE of a real fleet. Never read `~/.tabularium` nor `../nixos`.
- Commits are GPG-signed by the main session: implementers stage (`git add`), they do not commit.
- Docs are terse: tables and commands, fish syntax.
- `nix flake check` passes at the end of every task (markdown seal: `nix run nixpkgs#rumdl -- check -d MD013,MD033 <file>`; no leading or trailing space inside a code span).

## Review Focus

1. A document edited by hand with a statement shape the tool did not write (a `products` entry that is a string, `subcomponents` missing, a `vulnerability` that is a string): the statement is invalid and listed, `urgent` never fails. Test in Task 3.
2. One CVE in two packages of a container, a statement naming one package: only that package's entry is excepted, and the CVE still counts once in `severe, no image fix`. Test in Task 4.
3. A review date equal to today: still active; the day after: expired. Test in Task 3 and Task 4.
4. A host whose document is unreadable next to a host without document: only the first gets `?` and exit 11. Test in Task 5.
5. `except` run twice with the same arguments: two statements, the document still valid, `version` 2, the lists unchanged. Test in Task 6.

---

## Delivery 1

### Task 1: the `wont-fix` split in the rule and the CLI

**Files:**

- Modify: `src/jq/urgency.jq` (next to `no_fix_count`), `src/jq/urgent-report.jq` (`fix_text`, `no_fix_lines`, the header line)
- Test: `tests/urgency-rule.nix`, `tests/urgent.nix`

**Interfaces:**

- Produces, in `urgency.jq`, on a host entry:
  - `def wont_fix_groups`: the `[image, id]` pairs of `severeNoImageFix` whose every entry has `.fix == "wont-fix"` and `.fixUnknown != true`
  - `def wont_fix_count`: their number
  - `def no_fix_count`: the distinct `[image, id]` pairs minus `wont_fix_count`
- `no_fix_cell` keeps its name and uses the new `no_fix_count`.
- [ ] **Step 1: failing rule tests** in `tests/urgency-rule.nix`, with a host whose `severeNoImageFix` comes from one container `web` holding: CVE-2026-31 in `a` and `b` both `wont-fix`; CVE-2026-32 in `a` `wont-fix` and `b` `fixed`; CVE-2026-33 in `a` `not-fixed`.

```jq
(.hosts.h | no_fix_count) == 2 and (.hosts.h | wont_fix_count) == 1
and (.hosts.h | no_fix_cell) == "2" and (.hosts.h.severeNoImageFix | length) == 5
```

A second assertion: an entry `wont-fix` with `fixUnknown: true` (main's image not scanned) stays counted (`wont_fix_count == 0`).

- [ ] **Step 2: run** `nix build .#checks.x86_64-linux.<name> -L`; expected: fails, `wont_fix_count` not defined.
- [ ] **Step 3: implement** the three definitions.
- [ ] **Step 4: failing CLI test** in `tests/urgent.nix`: extend `image_scan` with CVE-2026-26 `wont-fix` in package `libw` of `web` and CVE-2026-27 `wont-fix` in package `liby` of a new scanned container `old` that has nothing else. Expected lines of `urgent skitarii`:

```text
severe, no image fix (3; 2 the distribution will not fix):
  cache: 1 (fix unknown 1)
  old: 0 (1 will not fix)
  web: 2 (fix upstream 2; 1 will not fix)
```

No line names CVE-2026-26 or CVE-2026-27 (`absent`). The fleet row keeps `3`. A CVE with mixed states prints `(will not fix)` for its `wont-fix` package. With no `wont-fix` entry the header is `severe, no image fix (3):`, as today.

- [ ] **Step 5: implement** in `urgent-report.jq`: `fix_text` returns `will not fix` for `wont-fix` (after `fixUnknown`), the header carries the second part only when `wont_fix_count > 0`, a container line lists the three counted states then `; N will not fix`, and the CVE lines of `wont_fix_groups` are skipped.
- [ ] **Step 6: run** `nix flake check`; expected `all checks passed!`. Other tests that asserted counts of `image_scan` are updated to the new fixture.
- [ ] **Step 7: stage** (`git add`); commit message for the main session: `feat: CVEs the distribution will not fix leave severe, no image fix`.

### Task 2: the split on the site, parity, docs

**Files:**

- Modify: `web/src/view.rs` (`no_fix_count`, new `wont_fix_count`), `web/src/pages/urgency.rs` (`fix_text`, heading), `docs/images.md`, `CLAUDE.md`
- Test: `web/tests/urgency.rs`, `tests/web.nix`

**Interfaces:**

- Consumes: the definitions of Task 1 (same semantics, mirrored).
- Produces: `pub fn wont_fix_count(list: &[UrgentEntry]) -> usize`; `no_fix_count` excludes those groups.
- [ ] **Step 1: failing tests** in `web/tests/urgency.rs`: add to `image_host` one CVE `wont-fix` in one package of the first container. Fleet cell stays `3`; heading `<h3 id="no-image-fix">severe, no image fix (3; 1 the distribution will not fix)</h3>`; its row is in the table with `will not fix` in the fix column.
- [ ] **Step 2: run** `nix build .#checks.x86_64-linux.web_crate -L`; expected: fails.
- [ ] **Step 3: implement.**
- [ ] **Step 4: parity** in `tests/web.nix`: the `imaged` host gets one `wont-fix` CVE; the existing equality between `status`, `urgent` and the site holds with the new figure.
- [ ] **Step 5: docs**: `docs/images.md` (the row of `tabularium urgent <host>` and the rule table), `CLAUDE.md` (`urgent` row and the `urgent` rule bullet: `will not fix`, the figure excludes them, the export keeps them).
- [ ] **Step 6: run** `nix flake check`; stage. Commit message: `feat: the site counts apart what the distribution will not fix`.

**Owner gate after Task 2:** the owner runs `tabularium urgent <host>` on the measured host and confirms the figure. Delivery 2 starts after that.

---

## Delivery 2

### Task 3: reading OpenVEX documents (`src/jq/vex.jq`)

**Files:**

- Create: `src/jq/vex.jq`, `tests/vex-jq.nix`
- Modify: `checks/default.nix` (import the new test file, as `tests/images-jq.nix`), `flake.nix` only if `src/jq` files are listed there

**Interfaces:**

- Produces (`include "vex";`):
  - `def vex_product($host; $container)`: `https://github.com/gfriloux/tabularium/products/host/<host>` when `$container` is null, else that plus `/container/<name>`
  - `def vex_package($name)`: `pkg:generic/<name>`
  - `def vex_readable`: true for an object whose `@context` is a string starting with `https://openvex.dev/ns` and whose `statements` is an array
  - `def vex_statements($host; $today)`: on a readable document, `{statements: [S], invalid: [{index, vulnerability, why}]}` where `S` is `{index, id, kind, justification, reason, reviewBy, expired, timestamp, places, packages}`:
    - `kind`: `"not_affected"` or `"later"`
    - `places`: array of container names, `null` standing for the host itself
    - `packages`: array of package names, `[]` meaning every package
    - `expired`: `kind == "later" and $today > reviewBy` (`$today` and `reviewBy` are `YYYY-MM-DD` strings)
  - `def vex_match($s)`: on an entry `{id, package, image?}`, is it matched by `$s`? (`id` equal, `image // null` in `places`, `packages == []` or `package` in it)

Validity, per statement (index from 0 in `statements`):

| Case | Result |
|---|---|
| `status` `affected` or `fixed` | ignored: neither in `statements` nor in `invalid` |
| `vulnerability.name` not a string | invalid, `why: "no vulnerability name"`, `vulnerability: null` |
| `status` `not_affected`, `justification` not one of the five labels of the spec | invalid, `why: "unknown justification"` |
| `status` `under_investigation`, `status_notes` not matching `^review by ([0-9]{4}-[0-9]{2}-[0-9]{2}): (.+)` or a date that is not a real date | invalid, `why: "no review date"` |
| another `status` | invalid, `why: "unknown status"` |
| `products` not a non-empty array of objects with a string `@id`, or an `@id` that is not `vex_product($host; …)` (another host included) | invalid, `why: "unknown product"` |
| a subcomponent whose `@id` is not `pkg:generic/<name>` | invalid, `why: "unknown package"` |

`reason`: for `later`, the text after the date; for `not_affected`, `status_notes` or null. `timestamp`: the statement's, else the document's, else `""`. Subcomponents are read from every product and merged; products without subcomponents next to products with some: `packages` is `[]` (every package).

- [ ] **Step 1: failing tests** in `tests/vex-jq.nix` (helper shaped as `check` in `tests/images-jq.nix`), one derivation per row of the table above, plus:
  - a valid `not_affected` on two containers and one package gives `places == ["a", "b"]`, `packages == ["tar"]`, `kind == "not_affected"`
  - `review by 2027-03-01: waiting for the image` with `$today` `2027-03-01` gives `expired == false`, with `2027-03-02` `true`; `review by 2027-02-30: x` is invalid
  - Review Focus 1: `products: ["x"]`, `vulnerability: "CVE-2026-1"`, a statement that is a string: each lands in `invalid`, nothing throws
  - `vex_readable` false for `[]`, `{}`, `{"@context": "x", "statements": []}`
  - `vex_match`: host statement does not match an entry with `image`; container statement does not match a host entry
- [ ] **Step 2: run**; expected: fails, module missing.
- [ ] **Step 3: implement `src/jq/vex.jq`.** A real date: `try ((. + "T00:00:00Z" | fromdateiso8601 | todate)[0:10] == .) catch false`.
- [ ] **Step 4: run** `nix flake check`; stage. Commit message: `feat: read OpenVEX statements of a host`.

### Task 4: exceptions in the rule

**Files:**

- Modify: `src/jq/urgency.jq`
- Test: `tests/urgency-rule.nix`

**Interfaces:**

- Consumes: Task 3.
- Produces:
  - `def urgency($kev; $now; $repo; $vex)`; `$vex` is `{<host>: <document>}`, a host absent has no document, a value that is not `vex_readable` is an unreadable document. `urgency($kev; $now; $repo)` stays and calls it with `{}`.
  - Per covered host: `excepted` (array), `exceptions` (`{file, unreadable, statements, invalid, nextReview}`; `file` is `"<host>.openvex.json"` when `$vex` has the host, else null), `exceptionExpired: "<date>"` on entries.
  - `def excepted_count`: host entries of `excepted` plus distinct `[image, id]` of its image entries.
  - `def expired_count`: the same unit over the entries of `urgent`, `severeNotExposed`, `severeNoImageFix`, `exploitedNoFix` that carry `exceptionExpired`.
  - `def excepted_cell`: `?` when `.coverage != "covered"` or `.exceptions.unreadable`; else `"\(excepted_count)"` plus a space and `[N expired]` when `expired_count > 0`; `"0"` for an export without `excepted`.
  - `exit_class`: 11 also when a selected host has `.exceptions.unreadable == true`.

Rules:

| Point | Value |
|---|---|
| Where | After the four lists are built (and after `$seen` served `exploitedNoFix`), each entry is tested |
| Active match | The entry leaves its list and enters `excepted` as the entry plus `exception: {kind, justification, reason, reviewBy, from}` (`from`: `urgent`, `severeNotExposed`, `severeNoImageFix`, `exploitedNoFix`) |
| Several active matches | `not_affected` first, then the greatest `timestamp`, then the greatest `index` |
| Expired match only | The entry stays, plus `exceptionExpired` (the latest `reviewBy` among them) |
| `excepted` order | `by_severity` |
| `nextReview` | The smallest `reviewBy` among the active `later` statements that moved at least one entry, else null |
| `statements` | Number of elements of the document's `statements` array |
| Unreadable document | `excepted: []`, `exceptions: {file, unreadable: true, statements: null, invalid: [], nextReview: null}`, nothing excepted, `unknown` untouched |
| `$today` | `$now[0:10]` |

- [ ] **Step 1: failing tests** in `tests/urgency-rule.nix` (extend the helper so a test can give `$vex`; default `{}`):
  - a host CVE urgent by KEV, `not_affected` on the host: `urgent == []`, `excepted[0].exception.from == "urgent"`, `exit_class("") == 0`
  - `later` until the day of `$now`: excepted, `exceptions.nextReview` is that date; until the day before: back in `urgent` with `exceptionExpired`, `exit_class("") == 10`, `expired_count == 1`
  - Review Focus 2: CVE-2026-22 in `curl` and `libcurl` of `web`, statement on `web` with package `curl`: `severeNoImageFix` keeps the `libcurl` entry, `no_fix_count` unchanged, `excepted_count == 1`
  - a statement on the host does not except the same CVE in container `web`
  - `not_affected` and an active `later` on the same entry: `exception.kind == "not_affected"`
  - an invalid statement next to a valid one: the valid applies, `exceptions.invalid | length == 1`
  - unreadable document (`$vex.h == []`): lists as without document, `excepted_cell == "?"`, `exit_class("") == 11`, `urgent_cell` unchanged
  - no document: `excepted == []`, `excepted_cell == "0"`, `exceptions.file == null`
- [ ] **Step 2: run**; expected: fails.
- [ ] **Step 3: implement.**
- [ ] **Step 4: run** `nix flake check`; stage. Commit message: `feat: exceptions in the urgency rule`.

### Task 5: `tabularium urgent` and `status` read the documents

**Files:**

- Modify: `src/tabularium.sh` (`urgent`), `src/jq/urgent-report.jq`, `src/jq/status.jq`
- Test: `tests/urgent.nix`, `tests/status.nix` if the status lines are asserted there

**Interfaces:**

- Consumes: Task 4.
- Produces: a shell function `vex_file <host>` printing `$(store)/vex/<host>.openvex.json` (Task 6 uses it).

Behaviour:

| Point | Value |
|---|---|
| Input | `urgent` builds `{<host>: <document>}` for the hosts that have a file; a file that is not JSON goes in as `null` (unreadable); passed with `--slurpfile` |
| stderr | `tabularium: exceptions of <host> unreadable`, once per such host |
| Fleet table | Column `excepted` after `exploited, no fix`: `excepted_cell` |
| `urgent <host>`, expired | The entry's line ends with `[exception expired <date>]`, after two spaces |
| `urgent <host>`, block | After `exploited, no fix`: `excepted (N):` then one line per CVE and place (image entries grouped as `no_fix_lines` groups packages): two spaces, severity, CVE, `<container>:` if any, packages, then `not affected (<justification>)` or `later until <date>`, then the reason when there is one; fields separated by two spaces |
| Unreadable | `excepted: ? (exceptions unreadable)` in place of the block |
| Invalid | After the block, one line per entry of `exceptions.invalid`: `exceptions: statement <index> invalid (<why>)` then a space and the CVE when named |
| `status <host>` | A line `excepted: <excepted_cell>`, indented by two spaces, after `severe, no image fix` |
| `status`, outdated | When `exceptions.nextReview` is before today (UTC; `TABULARIUM_NOW` when set, else the clock), the host's urgency figures read `outdated (tabularium urgent)`, as when the host was scanned again since |

- [ ] **Step 1: failing tests** in `tests/urgent.nix`, writing documents by hand under `$TABULARIUM_STORE/nixos/vex/`:
  - `image_scan` plus `not_affected` on CVE-2026-23 of `cache`: the fleet row has `1` in the `excepted` column and one less in `severe, no image fix`; `urgent skitarii` prints `excepted (1):` and, indented by two spaces, `9.4  CVE-2026-23  cache: libx 1  not affected (component_not_present)`
  - `later` with a reason: `later until 2027-03-01  waiting for the image`
  - expired `later` on the urgent CVE-2026-20: exit 10 and its line ends with `[exception expired 2026-11-01]`
  - Review Focus 4: an unreadable file for `skitarii` and a second recorded host without file: stderr line, `?` only on the first row, `excepted: ? (exceptions unreadable)`, exit 11
  - invalid statement: `exceptions: statement 0 invalid (no review date) CVE-2026-23`, exit code unchanged
  - a control character in a reason is printed as `?`
  - `status skitarii` prints the line `excepted: 1` (indented by two spaces); with `TABULARIUM_NOW` after the review date and no new `urgent` run, `status` prints `outdated (tabularium urgent)`
- [ ] **Step 2: run**; expected: fails.
- [ ] **Step 3: implement.**
- [ ] **Step 4: run** `nix flake check`; stage. Commit message: `feat: urgent and status show the exceptions`.

### Task 6: `tabularium except`

**Files:**

- Modify: `src/tabularium.sh` (usage text, dispatch, new function `except`)
- Create: `tests/except.nix`; modify `checks/default.nix`

**Interfaces:**

- Consumes: `vex_file`, `write_new`'s write-aside pattern, `vex_product`, `vex_package`, `vex_statements`, `vex_match`.

```text
tabularium except <host> <CVE> [--container <name>]… [--package <name>] --not-affected <justification> [--reason <text>]
tabularium except <host> <CVE> [--container <name>]… [--package <name>] --later <YYYY-MM-DD> --reason <text>
tabularium except <host> --list
```

| Point | Value |
|---|---|
| Exit 64 | Unknown option, missing value, both or neither gesture, justification not in the five labels, `--later` date that is not a real date or is before today (UTC, `TABULARIUM_NOW` when set), `--later` without `--reason`, a CVE not matching `^CVE-[0-9]+-[0-9]+$`, an empty container or package name, `--list` with anything else |
| Exit 1 | No record of that host in the store (as `urgent <host>`); an existing document that is not `vex_readable` (never overwritten): `tabularium: exceptions of <host> unreadable` |
| New document | `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://github.com/gfriloux/tabularium/vex/<repo>/<host>", "author": <git config user.name, else "tabularium">, "timestamp": <now>, "version": 1, "statements": [S]}` |
| Existing document | `S` appended, `version` + 1, `last_updated` set to now; the other fields kept as they are |
| `S` | `vulnerability: {name}`, `products: [{"@id": vex_product, "subcomponents": [{"@id": vex_package}]}]` (no `subcomponents` key without `--package`), `status`, `timestamp`; `not_affected`: `justification`, `status_notes` when `--reason`; `under_investigation`: `status_notes: "review by <date>: <reason>"` |
| Write | Aside in the same directory, then `mv` over the document; the directory is created |
| Output | One line: `<CVE>  <host or container names joined by ", ">  <package or "any package">  <not affected (<justification>) or later until <date>>`, then `rerun: tabularium urgent <host>` |
| Warning (stderr), exit 0 | When the newest `urgency` export has this host covered and the new statement matches no entry of its four lists nor of `excepted`: `tabularium: nothing matches <CVE> on <place> in the last urgent export`, once per place; no export or host not covered: no warning |
| `--list` | One line per statement of the document, in order: index, CVE, places, package, gesture, reason, review date, state. State: `invalid` (with the `why`), `expired`, `matches nothing` (same test as the warning), else `active`. No document: prints `no exception` |

- [ ] **Step 1: failing tests** in `tests/except.nix` (`mkTest`-style, a recorded host, an `urgency` export made by running `urgent` on the `image_scan`-like store; share helpers with `tests/urgent.nix` rather than copying them):
  - a first `--not-affected` writes a document that `jq -e 'include "vex"; vex_readable'` accepts and whose statement is valid for `vex_statements`
  - Review Focus 5: the same command twice gives `version == 2`, two statements, and `urgent` prints the same lists as after one
  - two `--container` give one statement with two products
  - each row of "Exit 64", and the unreadable existing document (exit 1, file untouched: compare `sha256sum`)
  - a statement on an unknown container prints the warning and still writes
  - `--list` shows `active`, `expired` (document written by hand with a past date), `invalid`, `matches nothing`
  - after `except … --later`, `urgent <host>` shows the entry under `excepted`
- [ ] **Step 2: run**; expected: fails (`except` is not a command: exit 64).
- [ ] **Step 3: implement.**
- [ ] **Step 4: run** `nix flake check`; stage. Commit message: `feat: tabularium except writes OpenVEX statements`.

### Task 7: the site

**Files:**

- Modify: `web/src/model.rs`, `web/src/store.rs`, `web/src/view.rs`, `web/src/pages/fleet.rs`, `web/src/pages/urgency.rs`
- Test: `web/tests/urgency.rs`, `web/tests/fleet.rs`, `web/tests/store.rs`, `tests/web.nix`

**Interfaces:**

- Consumes: the export fields of Task 4.
- Produces: `pub fn excepted_cell(repo: &Repo, host: &Host) -> String`, mirror of `excepted_cell` in `urgency.jq`; the outdated test also true when `exceptions.nextReview` is before the generation date (`now`, already passed to `site::generate`).

| Point | Value |
|---|---|
| Model | `HostUrgency` gains `excepted: Vec<UrgentEntry>`, `exceptions` (`unreadable`, `invalid: Vec<(usize, Option<String>, String)>`, `next_review: Option<String>`); `UrgentEntry` gains `exception` (`kind`, `justification`, `reason`, `review_by`, `from`) and `exception_expired: Option<String>`. An export without the fields: empty list, no exception |
| Fleet | Column `excepted` after `exploited, no fix`, linking to `#excepted` on the host page; `-` when outdated |
| Host page | `<h3 id="excepted">excepted (N)</h3>` and a table (severity, CVE, container, package, gesture, reason, review date); `excepted: ? (exceptions unreadable)` instead when unreadable; one paragraph per invalid statement; `[exception expired <date>]` after the package and a space in the other tables |
| Escaping | Every reason and name through `esc` |

- [ ] **Step 1: failing tests**: fleet cell and link; table rows for both gestures; expired marker; unreadable sentence; an export without `excepted` renders `0`; a reason holding `<script>` is escaped; generation date after `nextReview` gives `-` in the urgency cells.
- [ ] **Step 2: run** `nix build .#checks.x86_64-linux.web_crate -L`; expected: fails.
- [ ] **Step 3: implement.**
- [ ] **Step 4: parity** in `tests/web.nix`: one host with an excepted entry; `status`, `urgent` and the site show the same `excepted` figure.
- [ ] **Step 5: run** `nix flake check`; stage. Commit message: `feat: the site shows the exceptions`.

### Task 8: docs

**Files:**

- Create: `docs/exceptions.md`
- Modify: `CLAUDE.md`, `docs/design.md`, `docs/images.md`, `docs/superpowers/specs/2026-12-20-exceptions-design.md` (status line, and a section "Amended while building" if the build departed from it)
- [ ] **Step 1: write `docs/exceptions.md`**: the two gestures (table), the command (fish examples with invented names), the file, what is shown where, the cases table (unreadable, invalid, expired, matches nothing), how to remove a statement (edit the file), the limit (a date passing is seen by `status` and the site as `outdated`).
- [ ] **Step 2: `CLAUDE.md`**: command table row for `except`, the `excepted` parts of the `urgent`, `status` and `web` rows, a bullet for `vex` (`src/jq/vex.jq`, the file, the validity rules), the `urgent` export fields, the tests table (`tests/vex-jq.nix`, `tests/except.nix`), the "Known differences" table if one appeared, open items (piece C done, next the `update` state with every input).
- [ ] **Step 3: `docs/design.md`**: the line that says VEX is written with `vexctl` and fed to `grype --vex` becomes what was built.
- [ ] **Step 4: run** `nix flake check`; stage. Commit message: `docs: exceptions on one CVE`.

**Owner gate after Task 8:** the owner excepts one real CVE on the measured host, runs `urgent`, and confirms the lines.
