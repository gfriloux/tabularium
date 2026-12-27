# The store key

Status: approved by the owner (2026-12-26), built; amended, see the last section.

## Intent

The store keeps one directory per repository, named after the checkout's
directory. Two checkouts of one repository under two names (a worktree, a
second clone) give two stores; two repositories of one name give one. A
collecting API needs a key that names the same repository on every machine.
The owner picked the address of the `origin` remote (2026-12-26).

## Goals, non-goals, anti-goals

| | |
|---|---|
| Goal | One key per repository, the same in every clone and worktree, with nothing to configure |
| Goal | The key is written in every export (`repository`) |
| Goal | A store written before this change is never silently left behind |
| Non-goal | The collecting API itself |
| Non-goal | Rewriting exports already in the store |
| Anti-goal | A credential of the remote URL reaching the store, an export or the terminal |
| Anti-goal | A key that leads outside the store (`..`, absolute path) |
| Anti-goal | A network call: the key comes from the local git configuration |

## Approaches

| Approach | Trade-off | |
|---|---|---|
| 1. Address of the `origin` remote, normalised (`github.com/o/web`) | Same in every clone and worktree, nothing to configure, the way in-toto and SLSA name a source; changes when the repository is renamed or moved | chosen by the owner |
| 2. A name declared in a committed file | Survives a rename; a change in every consumer, two repositories can pick one name | rejected |
| 3. Hash of the root commit | Intrinsic; unreadable, a fork has the same key | rejected |

## Design

### The key

| Source, in order | Key |
|---|---|
| `TABULARIUM_REPO` set | Its value, validated; invalid: exit 1 |
| `git config --get remote.origin.url` is a network address | Normalised, below; not valid once normalised: exit 1 |
| Anything else (no `origin`, a local path) | Directory name of the main checkout, below |

The raw configured value is read (`git config`), not `git remote get-url`:
`insteadOf` rewrites differ between machines.

Network address, as git tells them apart:

| Form | Test |
|---|---|
| URL | Starts with `ssh://`, `git://`, `http://`, `https://`, `git+ssh://` or `ssh+git://` |
| scp | Not a URL, and a `:` comes before the first `/` (`[user@]host:path`) |

Normalisation:

| Step | Example |
|---|---|
| scp form → host, path | `git@github.com:o/Web.git` |
| URL form `scheme://[userinfo@]host[:port]/path`: userinfo and port dropped | `https://u:secret@github.com/o/web/` |
| Leading and trailing `/` of the path, then one trailing `.git`, dropped | |
| Lowercased whole | `github.com/o/web` |

Valid key: one or more segments joined by `/`, each matching
`[A-Za-z0-9_-][A-Za-z0-9._-]*` (no empty segment, none starting with a dot),
256 characters at most. A network address that does not give a valid key
(an IPv6 host, `~user`, `%`, a space, a query) stops the command, exit 1:
`tabularium: the origin remote gives no usable key, set TABULARIUM_REPO`.
Nothing of the address is printed.

Directory name of the main checkout: the parent of
`git rev-parse --path-format=absolute --git-common-dir` when that directory
is named `.git`, else the root of the working tree. A linked worktree gets
the main checkout's name. Not checked more than today.

Outside a git checkout, a command that needs the repository's store stops,
exit 1, `tabularium: not in a git checkout`. `web` does not need it.

The key is computed once per run, by one function (`repo_key`); the store
path and the `repository` field of every export use it (today the path reads
the root's name and the field the current directory's).

### The store

One directory per repository at the root of the store, as today:
`$TABULARIUM_STORE/<key with each / written +>/…`
(`~/.tabularium/github.com+o+web/cve/…`). `+` cannot appear in a key. What
sits under that directory does not change, `notify.json` included;
`TABULARIUM_NOTIFY` stays an explicit path.

The site (`web/`) keeps its rule: every directory of the root not starting
with a dot is a repository. Its name, for display, is the directory's with
`+` written `/`.

### A store of the old shape

The old directory of this repository is `$TABULARIUM_STORE/<name>` for two
candidate names, in this order: the directory name of the root of the working
tree, then the name of the main checkout (the one `repo_key` falls back on;
they differ in a linked worktree). A candidate counts when it is not the key's
directory and the first record of its `deployments/` that names a commit
(`predicate.gitCommit`, 40 hex characters), walked from the newest file name
down, names a commit that exists in this clone (`git cat-file -e`). A file that
is not a record is skipped. A directory without such a record, or whose commit
is unknown here, belongs to another repository and is left alone. The first
candidate recognised is the one named; the second is reported at the next run,
once the first is moved.

When there is one, every command that reads or writes the repository's
store stops, exit 1, at the dispatch, before the command's own checks, usage
errors included (`record`: before the wrapped command):

```text
tabularium: the store of this repository moved
  from: /home/u/.tabularium/web
  to:   /home/u/.tabularium/github.com+o+web
  run:  mv /home/u/.tabularium/web /home/u/.tabularium/github.com+o+web
```

When the new directory already exists, the last line (indented as the
others) is `merge the first into the second by hand, then remove it`.
tabularium moves nothing itself.

### Exports

`repository` holds the key in new exports, and so in the payload of a
notification. Exports already written keep the directory name; no reader
compares it with anything. The `@id` of a new OpenVEX document uses the key;
a document already written keeps its own. Predicate types stay `v0.1`.

## Constraints

- No credential: userinfo is dropped before anything is printed or written;
  no message prints the raw address.
- Tests: `mkTest` repositories have no remote, so their key stays `nixos`.

## Tests

- `repo_key`: scp form with and without user, absolute scp path, `ssh://`
  with port, `https://` with userinfo (the secret appears nowhere), `.git`,
  trailing `/`, uppercase, a GitLab subgroup (three segments), no remote,
  local paths (`/x`, `../x`, `x`, `file://`), `TABULARIUM_REPO`, addresses
  and values with no usable key (`..`, leading dot, empty segment, `~`,
  IPv6, control character), a linked worktree with and without `origin`,
  outside a checkout.
- `record` then `last`, `status` with a remote: files under the `+`
  directory, `repository` is the key, from a subdirectory of the checkout too.
- Old store: refusal with its lines, the wrapped command of `record` not
  run; the merge wording when both exist; no refusal once moved, for a
  directory of another repository, or without a record.
- `web`: a `+` directory and an old one side by side, both listed, the
  first shown with `/`.

## Left to the builder

- Where the refusal is called from (one place for every command).
- Wording of docs (`CLAUDE.md`, `docs/store.md`, `docs/commands.md`, `docs/fr/`).

## Known costs

- A repository renamed or moved to another host changes key: a new, empty
  store. The move is one `mv`; nothing detects it.
- An ssh alias as host (`Host gh-perso` in `~/.ssh/config`) gives a key per
  alias, and `extensions.worktreeConfig` lets a worktree have its own
  `origin`: `TABULARIUM_REPO` is the answer to both.
- Two servers on one host name but different ports share keys.
- Lowercasing merges two repositories that differ by case only.
- Site paths are slugs of the name, as today: two names can give one slug.
- The owner's store has to be moved once, and a second old directory of the
  same repository merged into it.
- Worktrees of a bare repository without `origin` each key by their own
  directory name; only a normal clone gives them the main checkout's name.
- A directory name is not validated: a checkout named with a `+` and no
  `origin` is shown by the site with a `/` in its place.
- Only userinfo and port are dropped from the address: a secret placed in its
  path is not detected and becomes part of the key (`TABULARIUM_REPO` avoids
  it).

## Amended while building

| Changed | Why |
|---|---|
| The refusal and the key errors come at the dispatch, before a command's own usage checks; an unknown command or no command still exits 64 | The key is computed in the main shell (`need_key`) before any command code: a failure inside `$(store)` would only leave the subshell |
| `notify --test` with `TABULARIUM_NOTIFY` set computes no key and is not refused; it still needs a checkout (its own `cd` to the root, as before this piece) | It reads no store; the file is an explicit path |
| Outside a checkout the command stops (`tabularium: not in a git checkout`) even when `TABULARIUM_REPO` is set | The store is the checkout's; `web` alone runs anywhere |
| `TABULARIUM_REPO` is validated as it is, not lowercased; empty counts as unset; own message `tabularium: TABULARIUM_REPO is not a valid key` | An explicit value is the owner's word; the remote message would blame the wrong thing |
| Validation and lowercasing run under `LC_ALL=C` | Found by the task review: under a UTF-8 locale an accented letter passed the bracket ranges, the same remote gave a key on one machine and a refusal on another |
| `file://` is a local path although a `:` comes before the first `/` | It names a path, not a host: the key is the checkout's name |
| Paths of the `run:` line are single-quoted when they hold a character outside `[A-Za-z0-9_./+-]` | The line is meant to be pasted |
| A newest record that is not JSON, or whose `gitCommit` is not 40 hex characters, counts as another repository's | The old directory is recognised by a commit this clone has; nothing else proves it is ours |
| Two candidates (the working tree's name, then the main checkout's), and the record is the first, from the newest file name down, with a 40 hex `gitCommit`; what `find` printed is kept when it exits non-zero | Found by the whole-branch review: a worktree run missed the main checkout's directory; a stray newest file (`latest.json`) or one unreadable subdirectory silently skipped the refusal |
