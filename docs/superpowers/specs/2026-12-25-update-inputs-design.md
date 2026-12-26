# The `update` state with every input

Status: approved by the owner (2026-12-25), built; amended, see the last section.

## Intent

`tabularium cve` answers "what would an update fix?" with the `update` state.
Today that state is `main` with the root `nixpkgs` input alone at the head of
its branch. The consumer updates with `nix flake update`, which moves every
input: a CVE fixed by a newer release of another input is shown nowhere as
fixable. The `update` state must be what the owner's update gesture would give.

## Goals, non-goals, anti-goals

| | |
|---|---|
| Goal | `update` = `main` with every root input at the head it follows |
| Goal | The export says, per input, where it started and where it went |
| Goal | One broken input does not cost the whole `main → update` view |
| Non-goal | Inputs that are not `github` (kept as locked, named) |
| Non-goal | `freshness` (still root nixpkgs inputs only) |
| Non-goal | Images of the `update` state (still none) |
| Anti-goal | Touching the checkout, its `flake.lock` or its index |
| Anti-goal | A new network recipient: only api.github.com, as today |

## Approaches

| Approach | Trade-off | |
|---|---|---|
| A. Resolve each root input's head through the GitHub API, one `--override-input <name> github:<owner>/<repo>/<sha>` per input that moved | Pinned revisions, recorded in the export, same mechanism as today; one API call per input | chosen |
| B. `nix flake update` in a copy of `main`'s tree, evaluate the copy | Closest to the gesture, every input type; a copy of the tree per scan, the revisions are only known by reading the lock back | rejected |
| C. Keep nixpkgs alone | Nothing to build; the gap stays | rejected |

The owner handed the technique to the builder (2026-12-25); A is the
builder's pick, approved with the design.

## Design

### Inputs taken

Root inputs of `flake.lock` on `main` whose node is its own (the lock value is
a string; an input that follows another is not a node of its own), with
`original.type` and `locked.type` `github`, no `original.rev`, no
`original.host` or `locked.host` other than `github.com`, and string fields.
The others are skipped, reason in this order: `not github` (another type, an
indirect input, a field that is not a string), `other host`, `pinned`.

| Field | Source |
|---|---|
| `name` | Key in the root's `inputs` |
| `owner`, `repo` | `locked.owner`, `locked.repo` |
| `ref` | `original.ref`, else none (the repository's default branch) |
| `from` | `locked.rev` |

### Heads

`repos/<owner>/<repo>/commits/<ref or HEAD>` through `gh_api`, `.sha`.

- Cache: `$TABULARIUM_STORE/.heads.json`, one entry per `owner/repo@ref`
  (`{sha, at}`), reused for 1 hour, written aside then renamed. A cache that
  is not readable is treated as absent.
- Reason of the cache: 60 unauthenticated requests per hour, one request per
  input and host otherwise.

### The state

| Case | `update` |
|---|---|
| No root `github` input | `skipped`, `no root input to update` |
| No head resolved at all | `skipped`, `upstream unavailable` |
| Every resolved head equals its locked revision | Copy of `main`'s state, images null (as today) |
| Else | `main` evaluated with one `--override-input` per input whose head differs |
| That state is `failed` | Fallback, below |

Fallback: when the state with every input is `failed` and the root `nixpkgs`
input moved, the state is computed again with the `nixpkgs` override alone.
The state kept is the fallback's, with `fallback: "nixpkgs"`. No second try
when nixpkgs was the only input that moved, or did not move.

### Export

On `states.update`, next to what exists (predicate type stays `v0.1`):

| Field | Content |
|---|---|
| `inputs` | `[{name, owner, repo, ref, from, to, status}]` in name order; `status`: `moved`, `current`, `unavailable` (head not resolved, `to` null), `kept` (moved upstream, left out by the fallback) |
| `inputsSkipped` | `[{name, reason}]`: root inputs not taken (`not github`, `other host`, `pinned`) |
| `fallback` | `"nixpkgs"` or null |
| `nixpkgs` | `{branch, from, to}`, kept as today for older readers |

The `main → update` comparison is `degraded` when an input is `unavailable`
or `fallback` is set.

### Output of `cve`

After the `main → update` block:

```text
update: 12 inputs, 4 moved (alpha, beta, nixpkgs, web)
update: not moved: gamma (upstream unavailable), delta (kept), epsilon (not github)
update: all inputs failed (build), nixpkgs only
```

No first line when no input is taken. The second line only when something is
not moved, in this order: unavailable, kept, skipped, each in name order. The
third only with a fallback. Names go through `clean`.

### Readers

`urgent`, `status` and the site read the comparison, not the inputs: no change
there. An `update` action now means the owner's whole update, the docs say so.

## Constraints

- No write to the checkout; evaluation of `git+file://…?rev=<main>` as today.
- Nothing new is sent: public API calls naming public repositories. A root
  input on a private GitHub repository is resolved only with `GITHUB_TOKEN`,
  else `unavailable`.
- Large JSON never through a command-line argument.

## Tests

`tests/cve.nix`, with the fake `nix` (it logs `--override-input`) and the fake
`curl` (`$FAKE_GH`):

- several inputs moved: one override each, none for a `current` input;
- an input that follows another, a non-`github` input: no override, listed;
- one head unavailable: the others move, comparison `degraded`;
- every head current: copy of `main`;
- state `failed` with every input: second run with nixpkgs alone, `fallback`;
- heads cache: second run within the hour makes no API call, a later one does;
- input without `ref`: `commits/HEAD`.

## Left to the builder

- Shape of the helper that lists inputs (a sibling of `nixpkgs_inputs`).
- How the fake `nix` fails for one set of overrides.
- Wording of docs (`CLAUDE.md`, `docs/commands.md`, `docs/design.md`).

## Known costs

- The `update` toplevel differs from `main`'s more often: more local builds,
  a longer `cve` (or `skipped` under `--no-build`).
- A fallback costs one more evaluation.

## Amended while building

| What changed | Why |
|---|---|
| `root_inputs` and its test came with the state (Task 2), not with `input_head` (Task 1) | Code with no consumer nor test is a review finding; Task 1 delivers `input_head`, the cache, the fake `curl` log, `head_of` |
| Second `update:` line lists unavailable, then kept, then skipped, each in name order | The plan gave the first and last only |
| An input without a ref, `nixpkgs` included, resolves through `commits/HEAD` | The spec wins over the former `no root nixpkgs input` on an empty branch |
| Inputs taken only when `original` is `github`, without `rev`, on github.com; an unreadable lock gives no input; a cache that is not one JSON object is rewritten | Found by the whole-branch review: `nix flake update` does not move a pinned input, an indirect input follows the registry, an enterprise repository name must never reach api.github.com |
| Fallback line says `(build)`, not `(evaluation)` | The state's reason is `build failed`; an evaluation error surfaces there too |
| No `update: 0 inputs, none moved` line when no input is taken; the `not moved` line stays when inputs were skipped | A state skipped for lack of inputs has nothing to count; pinned in a fix round of Task 2 |
| `gh_api` follows one redirect, by hand, only to another `api.github.com` path | Found by the first real run (2026-12-25): a repository renamed upstream answers 301, the input came out `unavailable` while `nix` follows the rename; `curl -L` could leave the host |
