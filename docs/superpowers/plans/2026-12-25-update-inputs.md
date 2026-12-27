# The `update` state with every input: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `tabularium cve` computes its `update` state with every root `github` input of `main`'s `flake.lock` at the head it follows, not `nixpkgs` alone.

**Architecture:** a shell helper lists the root inputs, another resolves a head through `gh_api` behind a one-hour cache in the store; `cve` turns the inputs that moved into `--override-input` pairs for the existing `cve_state`, retries with `nixpkgs` alone when that state fails to build, and writes the inputs to the export. `src/jq/report.jq` prints the `update:` lines.

**Tech Stack:** bash (`writeShellApplication`: errexit, nounset, pipefail), jq 1.8.2, Nix test derivations with fakes (`tests/lib.nix`, `tests/cve.nix`).

**Spec:** `docs/superpowers/specs/2026-12-25-update-inputs-design.md`

## Global Constraints

- No write to the checkout, its `flake.lock` or its index; evaluation stays `git+file://$PWD?rev=<main>`.
- Only api.github.com is contacted, through `gh_api`.
- Predicate type of the `cve` export stays `https://github.com/gfriloux/tabularium/predicates/cve/v0.1`.
- `states.update.nixpkgs` stays `{branch, from, to}`.
- Large JSON never goes through a command-line argument: files, `jq -s`, stdin.
- Every text printed from an export goes through `clean` (`src/jq/text.jq`).
- Tests: never a bare `! cmd`; use `absent <pattern> <file>` or `if …; then exit 1; fi`. Never assign `$out`.
- Docs are terse: tables and commands. Commands in fish syntax. No real host or fleet name in a new example (use `alpha`, `beta`, `web`).
- Do not commit: stage with `git add`, the main session commits (GPG).
- A task is done when `nix flake check` ends with `all checks passed!`.

## Review Focus

- A lock entry with an `owner`, `repo` or `ref` holding a slash, a space or a control character: not sent to the API as is, the input is `unavailable`.
- A heads cache that is empty, not JSON or hand-edited: read as absent, never a crash.
- An API answer that is not an object with a 40-hex `sha`: the input is `unavailable`, nothing is cached.
- A lock without `nixpkgs` but with other `github` inputs: the state is still computed, `nixpkgs` is `{branch: "", from: "", to: null}`.
- The state built with every input is `skipped` (`--no-build`): no fallback, the inputs are still exported.

---

### Task 1: root inputs and their heads

**Files:**

- Modify: `src/tabularium.sh` (next to `nixpkgs_inputs` and `gh_api`)
- Modify: `tests/lib.nix` (fake `curl` logs API paths)
- Modify: `tests/cve.nix` (helpers `lock_inputs`, `head_of`)
- Test: `tests/cve.nix`

**Interfaces:**

- Produces: `root_inputs <commit>`: prints one JSON document, `{taken: [{name, owner, repo, ref, from}], skipped: [{name, reason}]}`, both in name order; `ref` is `original.ref` or `""`; `skipped` holds root inputs whose node is their own and whose `locked.type` is not `github` (`reason: "not github"`); an input that follows another (lock value not a string) is in neither. No `flake.lock`: `{taken: [], skipped: []}`.
- Produces: `input_head <owner> <repo> <ref>`: prints the 40-hex sha of `repos/<owner>/<repo>/commits/<ref or HEAD>`, exit 1 when unknown. `owner`, `repo`, `ref` must match `^[A-Za-z0-9._-]+$` (`ref` also `/`, never `..`, may be empty), else exit 1 without a request.
- Produces: heads cache `$TABULARIUM_STORE/.heads.json`, `{"<owner>/<repo>@<ref>": {sha, at}}` (`at` epoch seconds, from `TABULARIUM_NOW` when set, else `date -u +%s`), an entry reused while younger than 3600 s, written aside then renamed, unreadable cache treated as `{}`.
- Produces (tests): fake `curl` appends the API path of each GitHub request to `$TMPDIR/gh.log`; `head_of <owner> <repo> <ref or HEAD> <sha>` writes `$FAKE_GH/repos/<owner>/<repo>/commits/<ref>` as `{"sha":"<sha>"}`; `lock_inputs` writes a `flake.lock` with several root inputs (the builder picks its arguments) including one that follows and one of type `git`.
- A debug door for the tests: `TABULARIUM_TEST_CALL` is not allowed. Test the two helpers through Task 2's behaviour when a direct call is not possible; in this task, test them through `tabularium cve` where the `update` state already depends on them (the `nixpkgs` head now comes from `input_head`).

**Steps:**

- [ ] **Step 1: failing tests** in `tests/cve.nix`. The existing `upstream <sha>` helper now writes `repos/NixOS/nixpkgs/commits/nixos-unstable`. New tests:

```nix
cve_heads_cache = mkCve "cve-heads-cache" ''
  ${deployedThenMain}
  upstream ${A}
  vulnx ${D}
  vulnx ${M}
  TABULARIUM_NOW=20270101T000000Z tabularium cve clochette >stdout
  test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 1
  TABULARIUM_NOW=20270101T003000Z tabularium cve clochette >stdout
  test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 1
  TABULARIUM_NOW=20270101T013001Z tabularium cve clochette >stdout
  test "$(grep -c 'repos/NixOS/nixpkgs/commits/' $TMPDIR/gh.log)" -eq 2
'';

cve_heads_cache_broken = mkCve "cve-heads-cache-broken" ''
  ${deployedThenMain}
  upstream ${A}
  vulnx ${D}
  vulnx ${M}
  mkdir -p $TABULARIUM_STORE && echo 'not json' >$TABULARIUM_STORE/.heads.json
  tabularium cve clochette >stdout
  jq -e '.predicate.states.update.status == "scanned"' $export_file
  jq -e 'type == "object"' $TABULARIUM_STORE/.heads.json
'';

cve_head_not_a_sha = mkCve "cve-head-not-a-sha" ''
  ${deployedThenMain}
  upstream 'not a sha'
  vulnx ${D}
  vulnx ${M}
  tabularium cve clochette >stdout
  jq -e '.predicate.states.update | .status == "skipped" and .reason == "upstream unavailable"' $export_file
  if [ -e $TABULARIUM_STORE/.heads.json ] && jq -e 'length > 0' $TABULARIUM_STORE/.heads.json; then exit 1; fi
'';
```

- [ ] **Step 2:** `nix build .#checks.x86_64-linux.cve_heads_cache` fails (helper missing).
- [ ] **Step 3:** write `root_inputs` and `input_head`; in `cve`, the `nixpkgs` head comes from `input_head NixOS nixpkgs "$branch"` (the rest of the `update` block unchanged in this task).
- [ ] **Step 4:** `nix flake check` → `all checks passed!`.
- [ ] **Step 5:** `git add` the files.

### Task 2: the state with every input, the export, the `update:` lines

**Files:**

- Modify: `src/tabularium.sh` (`cve`, the block "main with its root nixpkgs input moved")
- Modify: `src/jq/report.jq` (new `update_lines`), `cve_summary` in `src/tabularium.sh`
- Modify: `tests/lib.nix` (fake `nix` logs overrides)
- Test: `tests/cve.nix`, `tests/cve-diff.nix` or the test of `report.jq` that exists

**Interfaces:**

- Consumes: `root_inputs`, `input_head` (Task 1).
- Produces: `states.update.inputs` = `[{name, owner, repo, ref, from, to, status}]` in name order, `status` `moved` (`to` ≠ `from`), `current`, `unavailable` (`to` null); `states.update.inputsSkipped` = `[{name, reason}]`; `states.update.fallback` = null. All three on every `update` state, `skipped` and `failed` included.
- Produces: one `--override-input <name> github:<owner>/<repo>/<to>` per `moved` input, in name order, handed to `cve_state`.
- Produces: one warning per `unavailable` input in `states.update.warnings`, `input <name>: upstream unavailable` (the comparison is then `degraded` by the existing rule of `src/cve.jq`); added on a copy of `main`'s state too, never on `states.main`.
- Produces: `update_lines` (`src/jq/report.jq`), input the `update` state, output 0 to 2 strings, printed by `cve_summary` after the comparison lines:
  - `update: N inputs, M moved (a, b, c)`; `update: N inputs, none moved` when M is 0; `update: 1 input, …` for one; nothing when the state has no `inputs` array (an older export).
  - `update: not moved: a (upstream unavailable), b (not github)` when there is one, `unavailable` inputs first, each group in name order.
- Produces (tests): fake `nix` appends, per call that has overrides, one line to `$TMPDIR/nix-overrides.log`: the subcommand, then each `name=ref` pair in argument order, space separated.
- Cases of the state: the table of the spec ("The state"). `nixpkgs` stays `{branch, from, to}` from the `nixpkgs` entry, `{branch: "", from: "", to: null}` without one.

**Steps:**

- [ ] **Step 1: failing tests.** In `tests/cve.nix` (lock with inputs `alpha` (ref `stable`), `beta` (no ref), `nixpkgs`, `delta` (type `git`), `echo` (follows `nixpkgs`)):

```nix
cve_update_inputs = mkCve "cve-update-inputs" ''
  # alpha and nixpkgs moved, beta current
  …
  tabularium cve clochette >stdout
  grep -qx 'build --override-input alpha=github:o/alpha/${B} nixpkgs=github:NixOS/nixpkgs/${B}' \
    <(sed 's/ --dry-run//' $TMPDIR/nix-overrides.log | sort -u | grep '^build')
  absent 'beta=' $TMPDIR/nix-overrides.log
  absent 'echo=' $TMPDIR/nix-overrides.log
  jq -e '.predicate.states.update
    | (.inputs | map([.name, .status])) == [["alpha","moved"],["beta","current"],["nixpkgs","moved"]]
      and .inputsSkipped == [{name: "delta", reason: "not github"}]
      and .fallback == null
      and .nixpkgs == {branch: "nixos-unstable", from: "${A}", to: "${B}"}' $export_file
  grep -qx 'update: 3 inputs, 2 moved (alpha, nixpkgs)' stdout
  grep -qx 'update: not moved: delta (not github)' stdout
  jq -e '.predicate.comparisons.update.status == "ok"' $export_file
'';
```

The exact form of the log line is the builder's, the assertions follow it. Also, one test each, same style:

- `cve_update_input_unavailable`: `beta` has no head fixture → `status: "unavailable"`, `to: null`, the others moved, `comparisons.update.status == "degraded"`, line `update: not moved: beta (upstream unavailable), delta (not github)`.
- `cve_update_inputs_current`: every head equals its lock → `states.update.toplevel == states.main.toplevel`, no line in `nix-overrides.log`, `update: 3 inputs, none moved`.
- `cve_update_no_ref`: `beta` resolved through `commits/HEAD` (`grep -q 'repos/o/beta/commits/HEAD' $TMPDIR/gh.log`).
- `cve_update_no_nixpkgs`: lock without `nixpkgs`, `alpha` moved → state `scanned`, `nixpkgs == {branch: "", from: "", to: null}`.
- `cve_update_no_input`: lock with only `delta` → `skipped`, `no root input to update`.
- `cve_update_bad_lock_names`: `alpha` with `repo: "a b"` → `unavailable`, no request naming it in `gh.log`.
- `cve_update_no_build`: `FAKE_NIX_TO_BUILD` set, `--no-build` → `update` `skipped`, `inputs` present, `fallback == null`.
- `update_lines` alone (in the jq test file that covers `report.jq`): the three sentence forms, the singular, an older state without `inputs` (no line), a name with a control character printed as `?`.

**Then:**

- [ ] **Step 2:** the new checks fail.
- [ ] **Step 3:** implement. The existing tests `cve_update_diff`, `cve_update_up_to_date`, `cve_offline` keep passing unchanged in their assertions.
- [ ] **Step 4:** `nix flake check` → `all checks passed!`.
- [ ] **Step 5:** `git add` the files.

### Task 3: fallback on `nixpkgs` alone

**Files:**

- Modify: `src/tabularium.sh` (`cve`), `src/jq/report.jq` (`update_lines`)
- Modify: `tests/lib.nix` (fake `nix` can fail for an input)
- Test: `tests/cve.nix`, the jq test of `report.jq`

**Interfaces:**

- Consumes: Task 2's state and `update_lines`.
- Produces: when the state built with every moved input is `{status: "failed", reason: "build failed"}`, the `nixpkgs` input is `moved` and another input is `moved` too: `cve_state` runs again with the `nixpkgs` override alone; the state kept is that one, with `fallback: "nixpkgs"`, the other moved inputs `status: "kept"` (`to` stays the head), warning `every input: build failed, nixpkgs only` in `states.update.warnings`. No second run otherwise (a `vulnxscan` failure, `skipped`, nixpkgs not moved, nixpkgs the only one moved).
- Produces: third line of `update_lines`, `update: all inputs failed (build), nixpkgs only`, when `fallback` is `"nixpkgs"`; the first line then counts `moved` only (`kept` inputs are named in the second line as `a (kept)`).
- Produces (tests): `FAKE_NIX_FAIL_INPUT=<name>`: the fake `nix build` exits 1 when that input is overridden.

**Steps:**

- [ ] **Step 1: failing tests.**

```nix
cve_update_fallback = mkCve "cve-update-fallback" ''
  # alpha and nixpkgs moved; any build overriding alpha fails
  …
  export FAKE_NIX_FAIL_INPUT=alpha
  tabularium cve clochette >stdout 2>err
  jq -e '.predicate.states.update
    | .status == "scanned" and .fallback == "nixpkgs"
      and (.inputs | map([.name, .status])) == [["alpha","kept"],["beta","current"],["nixpkgs","moved"]]' $export_file
  jq -e '.predicate.comparisons.update.status == "degraded"' $export_file
  grep -qx 'update: 3 inputs, 1 moved (nixpkgs)' stdout
  grep -qx 'update: all inputs failed (build), nixpkgs only' stdout
'';
```

Also: `cve_update_fallback_none` (`FAKE_NIX_FAIL_INPUT=nixpkgs`, both moved → the second run fails too: state `failed`, `fallback == "nixpkgs"`, `comparisons.update == {status: "unavailable"}`); `cve_update_fail_nixpkgs_only` (only `nixpkgs` moved and it fails → one build attempt with overrides, `fallback == null`); `update_lines` with a fallback.

- [ ] **Step 2:** the new checks fail.
- [ ] **Step 3:** implement.
- [ ] **Step 4:** `nix flake check` → `all checks passed!`.
- [ ] **Step 5:** `git add` the files.

### Task 4: docs

**Files:**

- Modify: `CLAUDE.md` (the `cve` row, a `update` state bullet, the fakes, open items: the `update` state done, limits kept open)
- Modify: `docs/commands.md` (lines 130, 135, 298 area: the `update` state, what `main → update` answers, the limit removed), `docs/store.md` (`.heads.json`), `docs/design.md` if it names the nixpkgs-only limit
- Modify: `docs/superpowers/specs/2026-12-25-update-inputs-design.md` (status "built", section "Amended while building" for every ruling of the ledger)
- Modify: `docs/fr/` counterparts when a page changed there has one

**Steps:**

- [ ] **Step 1:** write the changes; limits to state: non-`github` inputs kept, private repositories need `GITHUB_TOKEN`, `freshness` still nixpkgs only, not tried on a real host with several overrides.
- [ ] **Step 2:** `nix run nixpkgs#rumdl -- check -d MD013,MD033 <each file>` → `Success`.
- [ ] **Step 3:** `nix flake check` → `all checks passed!`.
- [ ] **Step 4:** `git add` the files.
