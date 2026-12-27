# shellcheck shell=bash
# tabularium: records what is deployed where, from the deploying machine.

usage() {
  cat >&2 <<'USAGE'
usage: tabularium record <host> [--allow-dirty] [--no-sbom] -- <command...>
       tabularium last <host>
       tabularium freshness
       tabularium sbom <host> [--build]
       tabularium cve <host> [--no-build] [--osv] [--no-images]
       tabularium status [<host>]
       tabularium urgent [<host>] [--notify]
       tabularium except <host> <CVE> [--container <name>]... [--package <name>] --not-affected <justification> [--reason <text>]
       tabularium except <host> <CVE> [--container <name>]... [--package <name>] --later <YYYY-MM-DD> --reason <text>
       tabularium except <host> --list
       tabularium notify --test [<name>]
       tabularium web [--out <dir>]
USAGE
  exit 64
}

# What the deploy was built from: HEAD plus any tracked change on top of it.
tree_state() {
  git rev-parse HEAD
  git diff --binary HEAD | sha256sum
}

# Key of the repository, set once per run by need_key: the one name the store directory and the exports use.
REPO_KEY=""

# valid_key <key>: segments joined by /, each starting with [A-Za-z0-9_-], 256 characters at most.
valid_key() {
  local LC_ALL=C # ASCII only, whatever the caller's locale (bracket ranges, ${#1} in bytes)
  [ "${#1}" -le 256 ] &&
    [[ $1 =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]]
}

# repo_key: prints the key of this repository, without a newline.
# TABULARIUM_REPO as it is; else the origin remote when it is a network address (userinfo and port dropped,
# slashes and one .git dropped, lowercased); else the directory name of the main checkout.
# Nothing of the remote is ever printed. Returns 1 with a message on stderr when there is no usable key.
repo_key() {
  local LC_ALL=C common url rest authority host path key # ASCII only: same key in every locale
  if ! common=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null); then
    echo "tabularium: not in a git checkout" >&2
    return 1
  fi
  if [ -n "${TABULARIUM_REPO:-}" ]; then
    if ! valid_key "$TABULARIUM_REPO"; then
      echo "tabularium: TABULARIUM_REPO is not a valid key" >&2
      return 1
    fi
    printf '%s' "$TABULARIUM_REPO"
    return 0
  fi
  url=$(git config --get remote.origin.url 2>/dev/null) || url=""
  host="" path=""
  case "$url" in
    ssh://* | git://* | http://* | https://* | git+ssh://* | ssh+git://*)
      rest=${url#*://}
      authority=${rest%%/*}
      authority=${authority##*@}
      host=${authority%%:*}
      if [[ $rest == */* ]]; then path=${rest#*/}; fi
      ;;
    "")
      url=""
      ;;
    *)
      # Another scheme (file://) is local; the scp form has a : before the first /.
      if [[ $url != *://* && ${url%%/*} == *:* ]]; then
        host=${url%%:*}
        host=${host##*@}
        path=${url#*:}
      else
        url=""
      fi
      ;;
  esac
  if [ -n "$url" ]; then
    while [[ $path == /* ]]; do path=${path#/}; done
    while [[ $path == */ ]]; do path=${path%/}; done
    path=${path%.git}
    key=$host${path:+/$path}
    key=${key,,}
    if ! valid_key "$key"; then
      echo "tabularium: the origin remote gives no usable key, set TABULARIUM_REPO" >&2
      return 1
    fi
    printf '%s' "$key"
    return 0
  fi
  if ! main_checkout_name; then
    echo "tabularium: not in a git checkout" >&2
    return 1
  fi
}

# main_checkout_name: prints the directory name of the main checkout (the parent of a .git common directory,
# else the working tree's own name), without a newline. Returns 1 outside a checkout.
main_checkout_name() {
  local common top
  common=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || return 1
  if [ "$(basename "$common")" = .git ]; then
    printf '%s' "$(basename "$(dirname "$common")")"
  elif top=$(git rev-parse --show-toplevel 2>/dev/null); then
    printf '%s' "$(basename "$top")"
  else
    return 1
  fi
}

# need_key: computes the key in this shell (a failure in $(store) would only leave the subshell) and stops the run on none.
need_key() {
  [ -n "$REPO_KEY" ] || REPO_KEY=$(repo_key) || exit 1
  old_store_check
}

store() {
  printf '%s/%s' "${TABULARIUM_STORE:-$HOME/.tabularium}" "${REPO_KEY//\//+}"
}

# quote_path <path>: the path as a shell reads it back, in single quotes only when it needs them.
quote_path() {
  if [[ $1 =~ ^[A-Za-z0-9_./+-]+$ ]]; then
    printf '%s' "$1"
  else
    printf "'%s'" "${1//\'/\'\\\'\'}"
  fi
}

# old_store_candidate <dir>: succeeds when <dir> is a store directory of this repository, i.e. the newest record
# of its deployments (walked from the newest name down) that names a commit this clone has.
old_store_candidate() {
  local file commit
  [ -d "$1/deployments" ] || return 1
  while IFS= read -r file; do
    commit=$(jq -r '.predicate.gitCommit // empty | strings' "$file" 2>/dev/null) || continue
    [[ $commit =~ ^[0-9a-f]{40}$ ]] || continue
    git cat-file -e "$commit^{commit}" 2>/dev/null
    return
  done < <(find "$1/deployments" -mindepth 2 -maxdepth 2 -type f -name '*.json' -printf '%f\t%p\n' 2>/dev/null | sort -r | cut -f2- || true)
  return 1
}

# old_store_check: stops the run (exit 1) while the store of this repository still sits under a checkout's name:
# the working tree's, then the main checkout's. A directory counts only when old_store_candidate recognises it.
old_store_check() {
  local root old new top name
  root=${TABULARIUM_STORE:-$HOME/.tabularium}
  new=$(store)
  top=$(git rev-parse --show-toplevel 2>/dev/null) || return 0
  for name in "$(basename "$top")" "$(main_checkout_name || true)"; do
    old=$root/$name
    [ -n "$name" ] && [ "$old" != "$new" ] || continue
    old_store_candidate "$old" || continue
    {
      echo "tabularium: the store of this repository moved"
      echo "  from: $old"
      echo "  to:   $new"
      if [ -e "$new" ]; then
        echo "  merge the first into the second by hand, then remove it"
      else
        echo "  run:  mv $(quote_path "$old") $(quote_path "$new")"
      fi
    } >&2
    exit 1
  done
}

# sha256 (hex) of the NAR of a valid store path.
nar_sha256() {
  local nar_hash
  nar_hash=$(nix path-info --json --json-format 2 "$1" | jq -r --arg p "${1#/nix/store/}" '.info[$p].narHash') || return 1
  [[ $nar_hash == sha256-* ]] || return 1
  printf '%s' "${nar_hash#sha256-}" | base64 -d | od -An -tx1 | tr -d ' \n'
}

# nix path-info exits 0 for a path missing from the store and reports it as null.
in_store() {
  nix path-info --json --json-format 2 "$1" 2>/dev/null |
    jq -e --arg p "${1#/nix/store/}" '.info[$p] != null' >/dev/null
}

# Written aside then hard-linked: the file appears whole or not at all, and ln
# refuses to replace one written meanwhile.
write_new() {
  local dir tmp
  dir=$(dirname "$1")
  mkdir -p "$dir"
  tmp=$(mktemp "$dir/.new.XXXXXX")
  cat >"$tmp"
  if ! ln "$tmp" "$1" 2>/dev/null; then
    rm -f "$tmp"
    echo "tabularium: $1 already exists" >&2
    exit 3
  fi
  rm -f "$tmp"
}

record() {
  local host="${1:-}" allow_dirty=false with_sbom=true
  [ -n "$host" ] && [ "$host" != "--" ] || usage
  shift
  while [ "${1:-}" != "--" ]; do
    case "${1:-}" in
      --allow-dirty) allow_dirty=true ;;
      --no-sbom) with_sbom=false ;;
      *) usage ;;
    esac
    shift
  done
  shift
  [ "$#" -gt 0 ] || usage

  cd "$(git rev-parse --show-toplevel)"

  local dirty=false
  if ! git diff --quiet HEAD; then
    dirty=true
    if [ "$allow_dirty" = false ]; then
      echo "tabularium: working tree is dirty, refusing to deploy (use --allow-dirty to record it as dirty)" >&2
      exit 2
    fi
  fi

  local commit ts dir file
  commit=$(git rev-parse HEAD)
  ts="${TABULARIUM_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
  dir="$(store)/deployments/$host"
  file="$dir/$ts.json"
  if [ -e "$file" ]; then
    echo "tabularium: $file already exists" >&2
    exit 3
  fi

  # Evaluated before the deploy: an unknown host fails here, not after a
  # successful deploy, and the out path matches the recorded commit.
  local out_path before
  out_path=$(nix eval --raw ".#nixosConfigurations.$host.config.system.build.toplevel.outPath")
  before=$(tree_state)

  # The deploy command keeps the terminal: sudo prompts must reach the user.
  local code=0
  "$@" || code=$?
  [ "$code" -eq 0 ] || exit "$code"

  if [ "$(tree_state)" != "$before" ]; then
    echo "tabularium: the tree changed during the deploy, $out_path cannot be tied to $commit; not recorded" >&2
    exit 4
  fi

  local sha256
  if ! sha256=$(nar_sha256 "$out_path"); then
    echo "tabularium: cannot read the NAR hash of $out_path (not in the local store?); not recorded" >&2
    exit 1
  fi

  local json
  json=$(jq -n \
    --arg path "$out_path" --arg sha256 "$sha256" \
    --arg host "$host" --arg repo "$REPO_KEY" --arg commit "$commit" \
    --argjson dirty "$dirty" \
    --arg at "${ts:0:4}-${ts:4:2}-${ts:6:2}T${ts:9:2}:${ts:11:2}:${ts:13:2}Z" \
    '{
      "_type": "https://in-toto.io/Statement/v1",
      subject: [{name: $path, digest: {sha256: $sha256}}],
      predicateType: "https://github.com/gfriloux/tabularium/predicates/deployment/v0.1",
      predicate: {
        host: $host, repository: $repo, gitCommit: $commit,
        dirty: $dirty, deployedAt: $at, command: $ARGS.positional
      }
    }' --args -- "$@")
  printf '%s\n' "$json" | write_new "$file"

  # The toplevel is in the local store now: the one moment its SBOM costs no
  # rebuild. The deployment is done and recorded, so a failure only warns.
  # A dirty tree has no commit that describes it: no SBOM.
  if [ "$with_sbom" = true ] && [ "$dirty" = false ]; then
    echo "sbom: building the inventory of $host, about 2 min (--no-sbom skips it)" >&2
    if ! (sbom "$host"); then
      echo "tabularium: the deployment is recorded, its SBOM is not: rerun tabularium sbom $host" >&2
    fi
  fi
}

# Newest record of <host>, or nothing. Timestamps in file names sort lexically.
latest_record() {
  local dir
  dir="$(store)/deployments/$1"
  [ -d "$dir" ] || return 0
  find "$dir" -maxdepth 1 -name '*.json' | sort | tail -n 1
}

# "<commit>\t<subject>\t<dirty>" of a record, or exit 1 if it is not one.
record_fields() {
  local fields
  if ! fields=$(jq -r '[.predicate.gitCommit, .subject[0].name, .predicate.dirty]
      | if map(type) == ["string", "string", "boolean"] then @tsv else error end' "$1" 2>/dev/null) ||
    [ -z "$fields" ]; then
    echo "tabularium: $1 is not a valid record" >&2
    exit 1
  fi
  printf '%s\n' "$fields"
}

# Newest record of <host> (exit 1 if none), as record_fields.
host_record() {
  local latest
  latest=$(latest_record "$1")
  if [ -z "$latest" ]; then
    echo "tabularium: no deployment recorded for $1" >&2
    exit 1
  fi
  record_fields "$latest"
}

last() {
  local host="${1:-}" latest
  [ -n "$host" ] || usage
  latest=$(latest_record "$host")
  if [ -z "$latest" ]; then
    echo "tabularium: no deployment recorded for $host" >&2
    exit 1
  fi
  if ! jq -er '.predicate | [.gitCommit, .deployedAt] + (if .dirty then ["dirty"] else [] end) | join(" ")' "$latest"; then
    echo "tabularium: $latest is not a valid record" >&2
    exit 1
  fi
}

gh_api() {
  local headers='Accept: application/vnd.github+json'
  # Headers on stdin keep the token out of the process list.
  [ -z "${GITHUB_TOKEN:-}" ] || headers+=$'\n'"Authorization: Bearer $GITHUB_TOKEN"
  # A renamed repository answers 301: followed once, by hand, and only to api.github.com
  # (curl -L would follow anywhere). The status and the redirect come after the body.
  local url="https://api.github.com/$1" answer meta hop
  for hop in 1 2; do
    answer=$(printf '%s\n' "$headers" | curl -sS --max-time 30 -H @- -w '\n%{http_code}\t%{redirect_url}' "$url") || return 1
    meta=${answer##*$'\n'}
    case ${meta%%$'\t'*} in
      200)
        printf '%s\n' "${answer%$'\n'*}"
        return 0
        ;;
      301 | 302 | 307 | 308)
        url=${meta#*$'\t'}
        [[ $hop = 1 && $url == https://api.github.com/* ]] || return 1
        ;;
      *) return 1 ;;
    esac
  done
  return 1
}

# Lag of <to> behind <from>: commits from the API, else status from the dates alone.
lag() {
  if [ "$1" = "$3" ]; then
    echo '{"status":"up-to-date","days":0,"commits":0}'
    return
  fi
  local days json
  days=$((($4 - $2) / 86400))
  days=${days#-}
  if json=$(gh_api "repos/NixOS/nixpkgs/compare/$1...$3") &&
    jq -ce --argjson days "$days" '
      {ahead: "behind", behind: "ahead", identical: "up-to-date", diverged: "diverged"}[.status] as $s
      | select($s)
      | {status: $s, days: $days,
         commits: {ahead: .ahead_by, behind: .behind_by, identical: 0, diverged: .ahead_by}[.status]}' <<<"$json"; then
    return
  fi
  local status=behind
  [ "$4" -ge "$2" ] || status=ahead
  jq -nc --arg s "$status" --argjson days "$days" '{status: $s, days: $days, commits: null}'
}

# name, rev, lastModified, ref of each root input locked on github:nixos/nixpkgs.
nixpkgs_inputs() {
  git cat-file -e "$1:flake.lock" 2>/dev/null || return 0
  git show "$1:flake.lock" | jq -r '
    .nodes as $n
    | $n[.root].inputs // {} | to_entries[]
    | select(.value | type == "string")
    | .key as $k | $n[.value] as $node
    | select($node.locked.type == "github"
        and ($node.locked.owner | ascii_downcase) == "nixos"
        and $node.locked.repo == "nixpkgs")
    | [$k, $node.locked.rev, $node.locked.lastModified, $node.original.ref // ""] | @tsv'
}

# Root inputs of flake.lock at <commit>, as {taken: [{name, owner, repo, ref, from}], skipped: [{name, reason}]},
# both in name order. taken = a node of their own that nix flake update moves along a branch of github.com: original
# of type github, no rev, no other host, fields of the lock strings (ref: original.ref or ""). skipped, reason in
# this order: "not github" (another type, an indirect input, a field that is not a string), "other host", "pinned"
# (original.rev). An input that follows another is in neither; a lock that is unreadable gives neither.
root_inputs() {
  local none='{"taken":[],"skipped":[]}' out
  if ! git cat-file -e "$1:flake.lock" 2>/dev/null; then
    echo "$none"
    return 0
  fi
  out=$(git show "$1:flake.lock" | jq -sc '
    def str: . == null or type == "string";
    def reason:
      if (.node.original | type) != "object" or .node.original.type != "github" or .node.locked.type != "github"
         or ([.node.locked.owner, .node.locked.repo, .node.locked.rev, .node.original.ref] | all(str) | not)
      then "not github"
      elif [.node.original.host, .node.locked.host] | any(. != null and . != "github.com") then "other host"
      elif .node.original.rev != null then "pinned"
      else null end;
    if length != 1 then error("not one document") else .[0] end
    | .nodes as $n
    | [$n[.root].inputs // {} | to_entries[] | select(.value | type == "string") | {name: .key, node: $n[.value]}]
    | map(. + {reason: reason}) as $all
    | {taken: [$all[] | select(.reason == null)
               | {name, owner: (.node.locked.owner // ""), repo: (.node.locked.repo // ""),
                  ref: (.node.original.ref // ""), from: (.node.locked.rev // "")}] | sort_by(.name),
       skipped: [$all[] | select(.reason != null) | {name, reason}] | sort_by(.name)}' 2>/dev/null) || out=$none
  printf '%s\n' "$out"
}

# Head of <ref> (HEAD when empty) of github:<owner>/<repo>, 40 hex, through the API behind a one-hour cache
# ($TABULARIUM_STORE/.heads.json, {"<owner>/<repo>@<ref>": {sha, at}}; unreadable: treated as empty).
# Exit 1 when a name is not plain, or the head is unknown.
input_head() {
  local owner=$1 repo=$2 ref=${3:-} key cache now stamp sha json tmp
  [[ $owner =~ ^[A-Za-z0-9._-]+$ && $repo =~ ^[A-Za-z0-9._-]+$ && $ref =~ ^[A-Za-z0-9._/-]*$ ]] || return 1
  case "$owner$repo$ref" in *..*) return 1 ;; esac
  key="$owner/$repo@$ref"
  cache="${TABULARIUM_STORE:-$HOME/.tabularium}/.heads.json"
  stamp=${TABULARIUM_NOW:-}
  if [ -n "$stamp" ]; then
    now=$(date -u -d "${stamp:0:4}-${stamp:4:2}-${stamp:6:2} ${stamp:9:2}:${stamp:11:2}:${stamp:13:2}" +%s) || return 1
  else
    now=$(date -u +%s)
  fi
  if [ -f "$cache" ] &&
    sha=$(jq -er --arg k "$key" --argjson now "$now" '
      .[$k] | select((.sha | type) == "string" and (.at | type) == "number" and $now - .at < 3600 and $now >= .at) | .sha' "$cache" 2>/dev/null) &&
    [[ $sha =~ ^[0-9a-f]{40}$ ]]; then
    printf '%s\n' "$sha"
    return 0
  fi
  json=$(gh_api "repos/$owner/$repo/commits/${ref:-HEAD}") || return 1
  sha=$(jq -er '.sha' <<<"$json" 2>/dev/null) || return 1
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || return 1
  mkdir -p "$(dirname "$cache")"
  tmp=$(mktemp "$(dirname "$cache")/.heads.XXXXXX")
  if { jq -sce 'if length == 1 and (.[0] | type) == "object" then .[0] else empty end' "$cache" 2>/dev/null || echo '{}'; } |
    jq -c --arg k "$key" --arg s "$sha" --argjson now "$now" '.[$k] = {sha: $s, at: $now}' >"$tmp"; then
    mv "$tmp" "$cache"
  else
    rm -f "$tmp"
  fi
  printf '%s\n' "$sha"
}

freshness() {
  [ "$#" -eq 0 ] || usage
  cd "$(git rev-parse --show-toplevel)"

  local main
  if ! main=$(git rev-parse -q --verify 'refs/heads/main^{commit}'); then
    echo "tabularium: no main branch" >&2
    exit 1
  fi
  if ! git cat-file -e "$main:flake.lock" 2>/dev/null; then
    echo "tabularium: no flake.lock on main" >&2
    exit 1
  fi

  local ts file list refs
  ts="${TABULARIUM_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
  file="$(store)/freshness/$ts.json"
  list=$(nixpkgs_inputs "$main")
  # Upstream heads, and the release branches among them.
  refs=$(gh_api repos/NixOS/nixpkgs/git/matching-refs/heads/nixos-) || refs='[]'

  local releases
  releases=$(jq -c '[.[].ref | ltrimstr("refs/heads/") | select(test("^nixos-[0-9]{2}\\.[0-9]{2}$"))] | sort' <<<"$refs") || releases='[]'

  local inputs='{}' name rev modified branch head head_at json upstream release
  while IFS=$'\t' read -r name rev modified branch; do
    [ -n "$name" ] || continue
    upstream='{"rev":null,"status":"unavailable","days":null,"commits":null}'
    head=""
    release=$(jq -c --arg b "$branch" '
      if length > 0 and index($b) != null
      then {currentStable: .[-1], releasesBehind: (length - 1 - index($b))} else null end' <<<"$releases")
    if [ -n "$branch" ]; then
      head=$(jq -r --arg r "refs/heads/$branch" '.[] | select(.ref == $r) | .object.sha' <<<"$refs") || head=""
    fi
    if [ -n "$head" ]; then
      upstream=$(jq -nc --arg rev "$head" '{rev: $rev, status: "unavailable", days: null, commits: null}')
      if json=$(gh_api "repos/NixOS/nixpkgs/commits/$head") &&
        head_at=$(jq -er '.commit.committer.date | fromdateiso8601' <<<"$json"); then
        upstream=$(lag "$rev" "$modified" "$head" "$head_at" | jq -c --arg rev "$head" '{rev: $rev} + .')
      fi
    fi
    inputs=$(jq -c --arg n "$name" --arg branch "$branch" --arg rev "$rev" \
      --argjson modified "$modified" --argjson upstream "$upstream" --argjson release "$release" '
      .[$n] = {branch: (if $branch == "" then null else $branch end), rev: $rev,
               lastModified: $modified, release: $release, upstream: $upstream}' <<<"$inputs")
  done <<<"$list"

  local hosts='{}' names host record commit deployed host_inputs dname drev dmodified dbranch key
  local -A lags=()
  names=$(nix eval --json "git+file://$PWD?rev=$main#nixosConfigurations" --apply builtins.attrNames |
    jq -r '.[]') || names=""
  while read -r host; do
    [ -n "$host" ] || continue
    record=$(latest_record "$host")
    if [ -z "$record" ]; then
      hosts=$(jq -c --arg h "$host" '.[$h] = {status: "never-recorded"}' <<<"$hosts")
      continue
    fi
    commit=$(jq -r '.predicate.gitCommit // ""' "$record") || commit=""
    deployed=""
    [ -z "$commit" ] || deployed=$(nixpkgs_inputs "$commit")
    host_inputs='{}'
    while IFS=$'\t' read -r name rev modified branch; do
      [ -n "$name" ] || continue
      json='{"rev":null,"status":"unavailable","days":null,"commits":null}'
      while IFS=$'\t' read -r dname drev dmodified dbranch; do
        [ "$dname" = "$name" ] || continue
        if [ "$dbranch" != "$branch" ]; then
          json='{"status":"branch-changed","days":null,"commits":null}'
        else
          key="$drev...$rev"
          [ -n "${lags[$key]:-}" ] || lags[$key]=$(lag "$drev" "$dmodified" "$rev" "$modified")
          json=${lags[$key]}
        fi
        json=$(jq -c --arg rev "$drev" '{rev: $rev} + .' <<<"$json")
      done <<<"$deployed"
      host_inputs=$(jq -c --arg n "$name" --argjson lag "$json" '.[$n] = $lag' <<<"$host_inputs")
    done <<<"$list"
    hosts=$(jq -c --arg h "$host" --slurpfile r "$record" --argjson inputs "$host_inputs" '
      .[$h] = ($r[0].predicate | {status: "recorded", deployedCommit: .gitCommit,
        deployedAt: .deployedAt, dirty: .dirty, inputs: $inputs})' <<<"$hosts")
  done <<<"$names"

  local statement
  statement=$(jq -n \
    --arg blob "$(git rev-parse "$main:flake.lock")" --arg repo "$REPO_KEY" \
    --arg main "$main" --argjson inputs "$inputs" --argjson hosts "$hosts" \
    --arg at "${ts:0:4}-${ts:4:2}-${ts:6:2}T${ts:9:2}:${ts:11:2}:${ts:13:2}Z" \
    '{
      "_type": "https://in-toto.io/Statement/v1",
      subject: [{name: "flake.lock", digest: {gitBlob: $blob}}],
      predicateType: "https://github.com/gfriloux/tabularium/predicates/freshness/v0.1",
      predicate: {
        repository: $repo, mainCommit: $main, generatedAt: $at,
        inputs: $inputs, hosts: $hosts
      }
    }')
  printf '%s\n' "$statement" | write_new "$file"

  jq -r '
    def lag: if .status == "unavailable" or .status == "branch-changed" then .status
      else "\(.status) \(.days // "?")d \(.commits // "?")c" end;
    # Columns padded to their widest cell.
    def table: (transpose | map(map(length) | max + 2)) as $w
      | .[] | [range(length) as $i
          | if $i == length - 1 then .[$i] else .[$i] + " " * ($w[$i] - (.[$i] | length)) end]
      | join("");
    ([["input", "branch", "release", "main→upstream"]]
      + (.predicate.inputs | to_entries | map([.key, .value.branch // "-",
          (.value.release | if . then "\(.releasesBehind) behind (\(.currentStable))" else "-" end),
          (.value.upstream | lag)]))
      | table),
    (.predicate.hosts | select(. != {}) | "",
      ([["host", "input", "deployed→main"]]
        + (to_entries | map(.key as $h | .value
            | if .status == "never-recorded" then [[$h, "-", "never recorded"]]
              else (if .dirty then " dirty" else "" end) as $d
                | .inputs | to_entries | map([$h, .key, (.value | lag) + $d]) end)
          | add // [])
        | table))' <<<"$statement"
  echo
  echo "export: $file"
}

sbom_summary() {
  jq -r '.components // [] | (map(.purl // "" | select(. != "")) | length) as $purl
    | (map(.cpe // "" | select(. != "")) | length) as $cpe
    | (map(.licenses // [] | select(length > 0)) | length) as $licenses
    | "components: \(length)", "purl: \($purl)", "cpe: \($cpe)", "licenses: \($licenses)"' "$1"
  echo
  echo "export: $1"
}

# CycloneDX SBOM (bombon) of the toplevel <host> was last deployed with.
sbom() {
  local host="${1:-}" build=false
  [ -n "$host" ] || usage
  shift
  if [ "${1:-}" = "--build" ]; then
    build=true
    shift
  fi
  [ "$#" -eq 0 ] || usage

  cd "$(git rev-parse --show-toplevel)"

  local fields commit subject dirty file toplevel bom
  fields=$(host_record "$host")
  IFS=$'\t' read -r commit subject dirty <<<"$fields"

  if [ "$dirty" != false ]; then
    echo "tabularium: $host was deployed from a dirty tree, its commit does not describe it" >&2
    exit 2
  fi

  # Keyed by commit: a clean commit always describes the same toplevel.
  file="$(store)/sbom/$host/$commit.cdx.json"
  if [ -e "$file" ]; then
    sbom_summary "$file"
    return
  fi

  if ! git cat-file -e "$commit^{commit}" 2>/dev/null; then
    echo "tabularium: commit $commit is not in this clone" >&2
    exit 1
  fi
  toplevel=$(nix eval --raw "git+file://$PWD?rev=$commit#nixosConfigurations.$host.config.system.build.toplevel.outPath")
  if [ "$toplevel" != "$subject" ]; then
    echo "tabularium: $host at $commit evaluates to $toplevel, the record says $subject" >&2
    exit 5
  fi
  # bombon reads the runtime closure: a missing toplevel means building the host.
  if [ "$build" = false ] && ! in_store "$subject"; then
    echo "tabularium: $subject is not in the local store; rerun with --build to build it" >&2
    exit 6
  fi

  bom=$(nix build --no-link --print-out-paths --impure --file "$TABULARIUM_SBOM_NIX" \
    --argstr repo "$PWD" --argstr rev "$commit" --argstr host "$host" \
    --argstr nixpkgs "$TABULARIUM_NIXPKGS" --argstr bombon "$TABULARIUM_BOMBON")
  write_new "$file" <"$bom"
  sbom_summary "$file"
}

# nix eval, its stderr without the "not writing modified lock file" block: nix
# prints it on every call that overrides an input, the build already showed it.
# The rest of stderr comes out when the evaluation ends.
nix_eval() {
  local err code=0
  err=$(mktemp)
  nix eval "$@" 2>"$err" || code=$?
  sed -E ':w; /^warning: not writing modified lock file /{:a; $d; N; /\n(• |  )[^\n]*$/{s/\n[^\n]*$//; ba}; s/^[^\n]*\n//; bw}' "$err" >&2 || cat "$err" >&2
  rm -f "$err"
  return "$code"
}

# What one state exposes: <toplevel> is its store path, <config> the installable
# of its NixOS system, then extra nix arguments. Prints the exposure JSON, or null
# when the evaluation fails; warnings go to file descriptor 3, one per line.
# Corrections come from $TABULARIUM_CORRECTIONS_FILE (read on main, by cve); the
# evaluated {platform, containers} go to $TABULARIUM_CONTAINERS_FILE (null on failure).
cve_exposure() {
  local toplevel=$1 config=$2 dir i line roots
  shift 2
  dir=$(mktemp -d)
  if ! nix_eval --json --impure "$config" "$@" \
    --apply "s: let e = import $TABULARIUM_NIX/exposure.nix s; in {inherit (e) deduced images containers platform;}" >"$dir/eval.json"; then
    echo null >"${TABULARIUM_CONTAINERS_FILE:-/dev/null}"
    rm -rf "$dir"
    echo null
    return
  fi
  jq -c -L "$TABULARIUM_JQ" --slurpfile c "$TABULARIUM_CORRECTIONS_FILE" \
    'include "exposure"; exposure_entries(.deduced; $c[0]; .containers)' "$dir/eval.json" >"$dir/entries.json"
  # Read by the image scan, which is not part of the exposure.
  jq -c '{platform, containers}' "$dir/eval.json" >"${TABULARIUM_CONTAINERS_FILE:-/dev/null}"
  # A closure holds thousands of paths: it stays in files.
  nix path-info -r "$toplevel" </dev/null >"$dir/paths" || : >"$dir/paths"
  # Per exposed entry: "<index> <roots…>", the roots being its outputs found in the
  # state's paths and the state's paths named as its package.
  jq -r -L "$TABULARIUM_JQ" --rawfile paths "$dir/paths" '
    include "exposure";
    ($paths | split("\n") | map(select(. != ""))) as $p
    | ($p | map({key: ., value: true}) | from_entries) as $in
    | [$p[] | {path: ., name: store_name.name}] as $named
    | to_entries[] | select(.value.exposed == true and .value.kind != "container")
    | .value as $e
    | ([$e.outputs[] | select($in[.] == true)] + [$named[] | select(.name == $e.package) | .path] | unique) as $roots
    | ([.key] + $roots) | map(tostring) | join(" ")' "$dir/entries.json" >"$dir/roots"
  : >"$dir/closures"
  while read -r i line; do
    read -ra roots <<<"$line"
    if [ "${#roots[@]}" -eq 0 ] || ! nix path-info -r "${roots[@]}" </dev/null >"$dir/closure"; then
      jq -nc --argjson i "$i" '{i: $i, closure: null}' >>"$dir/closures"
      continue
    fi
    # The roots stay: their store name may not be the package name (python3.14-searxng).
    jq -Rnc -L "$TABULARIUM_JQ" --argjson i "$i" '
      include "exposure";
      [inputs | select(. != "") | store_name] | unique | {i: $i, closure: .}' <"$dir/closure" >>"$dir/closures"
  done <"$dir/roots"
  jq -c --slurpfile closures "$dir/closures" --slurpfile eval "$dir/eval.json" \
    --arg commit "${TABULARIUM_CORRECTIONS_COMMIT:-}" '
    ($closures | map({key: (.i | tostring), value: .closure}) | from_entries) as $c
    | {corrections: (if $commit == "" then null else $commit end),
       entries: [to_entries[]
                 | if .value.kind == "container" then .value
                   else .value + {closure: (if .value.exposed == true then $c[.key | tostring] else [] end)} | del(.outputs) end],
       images: $eval[0].images}' "$dir/entries.json" >"$dir/exposure.json"
  jq -r '.entries[] | select(.exposed == true and .kind != "container" and .closure == null) | "exposure: no closure for \(.name)"' \
    "$dir/exposure.json" >&3
  if [ "${TABULARIUM_CORRECTIONS_UNREADABLE:-false}" = true ]; then
    echo "exposure: corrections of main unreadable" >&3
  fi
  cat "$dir/exposure.json"
  rm -rf "$dir"
}

# Container images of a state ($TABULARIUM_CONTAINERS_FILE): syft inventories each one from
# its registry, grype matches the inventory. Prints the images array, or null when the
# containers are unknown; the date of grype's database goes to $TABULARIUM_IMAGES_DB_FILE
# (null when no grype result is used). A failing image never fails the state: the end
# of the tool's stderr goes to stderr, never to the export.
cve_images() {
  # grype reads its whole database (GBs) at each start: scans run side by side.
  local IMAGES_JOBS=4
  local state=$1 cache_dir dir platform n i j cname image digest pinned built cache tmp key result f line lnerr pkey db=null running=0
  cache_dir=${TABULARIUM_STORE:-$HOME/.tabularium}/.images
  echo null >"$TABULARIUM_IMAGES_DB_FILE"
  if jq -e '. == null' "$TABULARIUM_CONTAINERS_FILE" >/dev/null; then
    echo null
    return
  fi
  dir=$(mktemp -d)
  platform=$(jq -r -L "$TABULARIUM_JQ" 'include "images"; .platform | oci_platform // empty' "$TABULARIUM_CONTAINERS_FILE")
  local platform_args=()
  [ -z "$platform" ] || platform_args=(--platform "$platform")
  # A digest is often a multi-arch index: the inventory depends on the platform asked.
  pkey=${platform:-any}
  pkey=${pkey//\//_}
  n=$(jq '.containers | length' "$TABULARIUM_CONTAINERS_FILE")

  # Pass 1, one syft at a time (it talks to registries): each container ends with
  # <i>.result.json (known without grype) or <i>.inv (the inventory to match). Files are
  # named by index or digest: a container name never builds a path.
  for ((i = 0; i < n; i++)); do
    jq -c -L "$TABULARIUM_JQ" --argjson i "$i" '
      include "images";
      .containers[$i] | {name, image, built: (.built == true)}
      + (if (.image | type) == "string" then .image | image_ref else {digest: null, pinned: false} end)' \
      "$TABULARIUM_CONTAINERS_FILE" >"$dir/$i.container.json"
    image=$(jq -r '.image // ""' "$dir/$i.container.json")
    digest=$(jq -r '.digest // ""' "$dir/$i.container.json")
    pinned=$(jq -r '.pinned' "$dir/$i.container.json")
    built=$(jq -r '.built' "$dir/$i.container.json")
    if [ "$TABULARIUM_IMAGES" != true ]; then
      echo '{"status":"not scanned","reason":"skipped","cves":null}' >"$dir/$i.result.json"
    elif [ "$built" = true ] || [ -z "$image" ]; then
      echo '{"status":"not scanned","reason":"built by Nix","cves":null}' >"$dir/$i.result.json"
    elif [ -n "$digest" ] && [ -f "$TABULARIUM_IMAGES_RUN/${digest#sha256:}.json" ]; then
      cp "$TABULARIUM_IMAGES_RUN/${digest#sha256:}.json" "$dir/$i.result.json"
    elif [ "$pinned" = true ]; then
      # A digest always names the same image: its inventory is read once, for the whole store.
      cache=$cache_dir/${digest#sha256:}.$pkey.cdx.json
      if [ -f "$cache" ]; then
        printf '%s\n' "$cache" >"$dir/$i.inv"
      else
        mkdir -p "$cache_dir"
        tmp=$(mktemp "$cache_dir/.new.XXXXXX")
        if ! env -i -C "$dir" "${TABULARIUM_IMAGES_ENV[@]}" syft "registry:$image" "${platform_args[@]}" -q \
          -o "cyclonedx-json=$tmp" </dev/null >/dev/null 2>"$dir/$i.err"; then
          echo '{"status":"not scanned","reason":"registry unreadable","cves":null}' >"$dir/$i.result.json"
        elif ! jq -e '.bomFormat == "CycloneDX"' "$tmp" >/dev/null 2>&1; then
          # Never cached: a cached file is never recomputed.
          echo "syft: not a CycloneDX inventory" >>"$dir/$i.err"
          echo '{"status":"not scanned","reason":"registry unreadable","cves":null}' >"$dir/$i.result.json"
        elif ln -T "$tmp" "$cache" 2>"$dir/$i.ln" || [ -f "$cache" ]; then
          # Another run may have written it meanwhile: same digest and platform, same content.
          printf '%s\n' "$cache" >"$dir/$i.inv"
        else
          # Not cached, still scanned: the inventory of this run is good.
          lnerr=$(tr -d '\n' <"$dir/$i.ln" | LC_ALL=C tr '\000-\037\177' '?')
          echo "tabularium: inventory not cached: $lnerr" >&2
          mv "$tmp" "$dir/$i.cdx.json"
          printf '%s\n' "$dir/$i.cdx.json" >"$dir/$i.inv"
        fi
        rm -f "$tmp"
      fi
    else
      # A tag may name another image tomorrow: never cached; the digest is today's.
      if env -i -C "$dir" "${TABULARIUM_IMAGES_ENV[@]}" syft "registry:$image" "${platform_args[@]}" -q \
        -o "cyclonedx-json=$dir/$i.cdx.json" -o "syft-json=$dir/$i.syft.json" </dev/null >/dev/null 2>"$dir/$i.err"; then
        digest=$(jq -r '.source.metadata.manifestDigest? | strings | select(test("\\Asha256:[0-9a-f]{64}\\z"))' "$dir/$i.syft.json" 2>/dev/null) || digest=""
        jq -c --arg d "$digest" '.digest = (if $d == "" then null else $d end)' "$dir/$i.container.json" >"$dir/$i.container.new"
        mv "$dir/$i.container.new" "$dir/$i.container.json"
        if [ -n "$digest" ] && [ -f "$TABULARIUM_IMAGES_RUN/${digest#sha256:}.json" ]; then
          cp "$TABULARIUM_IMAGES_RUN/${digest#sha256:}.json" "$dir/$i.result.json"
        else
          printf '%s\n' "$dir/$i.cdx.json" >"$dir/$i.inv"
        fi
      else
        echo '{"status":"not scanned","reason":"registry unreadable","cves":null}' >"$dir/$i.result.json"
      fi
    fi
  done

  # Pass 2: one grype per distinct inventory (by digest; an unpinned image without one is
  # its own), at most IMAGES_JOBS at a time; <i>.job names the container whose scan it uses.
  local -A job_of=()
  local jobs=()
  for ((i = 0; i < n; i++)); do
    [ -f "$dir/$i.inv" ] || continue
    digest=$(jq -r '.digest // ""' "$dir/$i.container.json")
    key=${digest:-index $i}
    if [ -z "${job_of[$key]:-}" ]; then
      job_of[$key]=$i
      jobs+=("$i")
    fi
    printf '%s\n' "${job_of[$key]}" >"$dir/$i.job"
  done
  if [ "${#jobs[@]}" -gt 0 ]; then
    # One download of the database per run, not one per job nor per state: both sides of
    # the deploy comparison are matched against the same database. Not fatal: grype works
    # with the database it has; without any, the scans fail as "scan failed".
    if [ ! -e "$TABULARIUM_IMAGES_RUN/db-updated" ]; then
      : >"$TABULARIUM_IMAGES_RUN/db-updated"
      if ! env -i -C "$dir" "${TABULARIUM_IMAGES_ENV[@]}" grype db update -q </dev/null >/dev/null 2>"$dir/db.err"; then
        tail -n 20 "$dir/db.err" | LC_ALL=C tr '\000-\011\013-\037\177' '?' |
          while IFS= read -r f; do printf '%s: grype db update: %s\n' "$state" "$f"; done >&2
      fi
    fi
    for j in "${jobs[@]}"; do
      if [ "$running" -ge "$IMAGES_JOBS" ]; then
        wait -n || true
        running=$((running - 1))
      fi
      (
        code=0
        env -i -C "$dir" "${TABULARIUM_IMAGES_ENV[@]}" GRYPE_DB_AUTO_UPDATE=false grype "sbom:$(cat "$dir/$j.inv")" -q -o json \
          </dev/null >"$dir/$j.grype.json" 2>"$dir/$j.grype.err" || code=$?
        echo "$code" >"$dir/$j.grype.code"
      ) &
      running=$((running + 1))
    done
    wait
    for j in "${jobs[@]}"; do
      if [ "$(cat "$dir/$j.grype.code")" != 0 ] ||
        ! jq -c -L "$TABULARIUM_JQ" '
          include "images";
          # A report without its list of matches says nothing: never 0 CVEs.
          if (.matches | type) != "array" then error("grype: report without matches")
          else {status: "scanned", cves: grype_cves, db: grype_db} end' \
          "$dir/$j.grype.json" >"$dir/$j.result.json" 2>>"$dir/$j.grype.err"; then
        echo '{"status":"not scanned","reason":"scan failed","cves":null}' >"$dir/$j.result.json"
      fi
    done
  fi

  # Pass 3, in container order: stderr tails, run results, entries.
  : >"$dir/entries"
  for ((i = 0; i < n; i++)); do
    result=$dir/$i.result.json
    [ ! -f "$dir/$i.job" ] || result=$dir/$(cat "$dir/$i.job").result.json
    # Names and tool output reach a terminal: control characters become "?".
    cname=$(jq -r -L "$TABULARIUM_JQ" 'include "text"; .name | clean' "$dir/$i.container.json")
    if jq -e '.status != "scanned"' "$result" >/dev/null; then
      for f in "$dir/$i.err" "$dir/$i.grype.err"; do
        [ -s "$f" ] || continue
        tail -n 20 "$f" | LC_ALL=C tr '\000-\011\013-\037\177' '?' | while IFS= read -r line; do printf '%s: %s: %s\n' "$state" "$cname" "$line"; done >&2
      done
    fi
    # Each digest is scanned once per run, whatever container or state names it.
    digest=$(jq -r '.digest // ""' "$dir/$i.container.json")
    if [ -n "$digest" ] && [ ! -f "$TABULARIUM_IMAGES_RUN/${digest#sha256:}.json" ] &&
      jq -e '.reason != "built by Nix" and .reason != "skipped"' "$result" >/dev/null; then
      cp "$result" "$TABULARIUM_IMAGES_RUN/${digest#sha256:}.json"
    fi
    db=$(jq -c --argjson db "$db" '.db // $db' "$result")
    jq -c --slurpfile r "$result" '
      {name, image, digest, pinned, status: $r[0].status}
      + (if $r[0].status == "scanned" then {} else {reason: $r[0].reason} end)
      + {cves: $r[0].cves}' "$dir/$i.container.json" >>"$dir/entries"
  done
  printf '%s\n' "$db" >"$TABULARIUM_IMAGES_DB_FILE"
  jq -sc 'sort_by(.name)' "$dir/entries"
  rm -rf "$dir"
}

# One state of a host, scanned: <toplevel> is a store path or an installable to
# realise, <config> the installable of its NixOS system (or "" when unknown).
# $TABULARIUM_OSV=true lets vulnxscan send the component list to api.osv.dev.
# Prints a state JSON; build and scan problems become "skipped" or "failed".
cve_state() {
  local name=$1 target=$2 config=$3 no_build=$4 n path dir code state important=null
  shift 4
  if [[ $target != /nix/store/* ]]; then
    n=$(nix build --dry-run "$target" "$@" 2>&1 >/dev/null |
      sed -nE 's/^these ([0-9]+) derivations will be built:$/\1/p; s/^this derivation will be built:$/1/p' |
      head -n 1) || n=""
    if [ "${n:-0}" -gt 0 ]; then
      echo "$name: $n derivations to build" >&2
      if [ "$no_build" = true ]; then
        jq -nc --arg r "needs a local build of $n derivations" '{status: "skipped", reason: $r}'
        return
      fi
    fi
    if ! path=$(nix build --no-link --print-out-paths "$target" "$@" | sed '/^$/d' | tail -n 1) || [ -z "$path" ]; then
      jq -nc '{status: "failed", reason: "build failed"}'
      return
    fi
  else
    path=$target
  fi
  if [ -n "$config" ]; then
    important=$(nix_eval --json --impure "$config" "$@" --apply "import $TABULARIUM_NIX/important.nix") || important=null
  fi

  dir=$(mktemp -d)
  echo null >"$dir/exposure.json"
  echo null >"$dir/containers.json"
  TABULARIUM_CONTAINERS_FILE=$dir/containers.json
  TABULARIUM_IMAGES_DB_FILE=$dir/images-db.json
  : >"$dir/exposure-warnings"
  if [ -n "$config" ]; then
    cve_exposure "$path" "$config" "$@" >"$dir/exposure.json" 3>"$dir/exposure-warnings"
  fi
  code=0
  local scan=(vulnxscan "$path" --out "$dir/vulns.csv") all='["grype", "osv", "vulnix"]'
  if [ "${TABULARIUM_OSV:-false}" != true ]; then
    scan+=(--skip-osv)
    all='["grype", "vulnix"]'
  fi
  "${scan[@]}" >"$dir/log" 2>&1 || code=$?
  if [ "$code" -ne 0 ]; then
    # The reason of the failure is only in vulnxscan's output: its end goes to stderr.
    tail -n 20 "$dir/log" | sed "s/^/$name: /" >&2
    rm -rf "$dir"
    jq -nc --arg p "$path" --arg r "vulnxscan exited $code" '{status: "failed", toplevel: $p, reason: $r}'
    return
  fi
  # Only the deploy comparison has images: scanning the update state's would be for nothing.
  if [ "$name" = update ]; then
    echo null >"$dir/images.json"
    echo null >"$TABULARIUM_IMAGES_DB_FILE"
  else
    cve_images "$name" >"$dir/images.json"
  fi
  # A failing scanner only shows as a WARNING (or worse) line in vulnxscan's log.
  grep -E '^(WARNING|ERROR|CRITICAL)' "$dir/log" | jq -Rn '[inputs]' >"$dir/warnings.json" || echo '[]' >"$dir/warnings.json"
  # vulnxscan drops CVEs that a nixpkgs patch file names; its log is where they show.
  sed -nE "s/^[A-Z]+ +([^ ]+) for '([^']+)' is patched with:.*/\1\t\2/p" "$dir/log" |
    jq -Rn '[inputs | split("\t") | {id: .[0], package: .[1]}] | unique' >"$dir/patched.json"
  # mlr prints nothing at all for a CSV without rows.
  if ! state=$({ mlr --icsv --ojson cat "$dir/vulns.csv" && echo; } | jq -sc 'add // []' | jq -c \
    --arg p "$path" --argjson important "$important" --slurpfile patched "$dir/patched.json" \
    --slurpfile warnings "$dir/warnings.json" --argjson all "$all" \
    --slurpfile exposure "$dir/exposure.json" --rawfile exposure_warnings "$dir/exposure-warnings" \
    --slurpfile images "$dir/images.json" --slurpfile images_db "$dir/images-db.json" '
    [.[] | {id: .vuln_id, package: (.package | tostring), version: (.version_local | tostring),
            severity: (.severity | tostring),
            sources: [("grype", "osv", "vulnix") as $s | select(.[$s] | tostring == "1") | $s]}]
    | unique_by([.id, .package]) as $cves
    | {status: "scanned", toplevel: $p,
       sources: [$all[] | . as $s | select($warnings[0] | map(ascii_downcase | contains($s)) | any | not)],
       warnings: ($warnings[0] | map(select(. as $w | $all | map(. as $s | $w | ascii_downcase | contains($s)) | any | not)))
                 + ($exposure_warnings | split("\n") | map(select(. != ""))),
       cves: $cves, patched: $patched[0], important: $important, exposure: $exposure[0],
       images: $images[0], imagesDb: $images_db[0]}'); then
    state=$(jq -nc --arg p "$path" '{status: "failed", toplevel: $p, reason: "unreadable vulnxscan report"}')
  fi
  rm -rf "$dir"
  printf '%s\n' "$state"
}

cve_summary() {
  jq -r -L "$TABULARIUM_JQ" '
    include "report";
    include "exposure";
    include "text";
    .predicate
    | comparison_lines(.states; .comparisons; false),
      (.states.update | update_lines),
      (("deployed", "main") as $s | (.states[$s].images // [])[]
        | select(.status == "not scanned")
        | "\($s): image \(.name | clean) not scanned (\(.reason | clean))"),
      (.states.deployed.exposure | select(type == "object" and (.entries | type) == "array") | "", exposure_lines)' "$1"
  echo
  echo "export: $1"
}

# CVEs a deploy (deployed → main) and a nixpkgs update (main → update) would
# fix, and bumps of important packages.
cve() {
  local host="${1:-}" no_build=false
  [ -n "$host" ] || usage
  shift
  # OSV is off by default: it would receive the host's component list.
  TABULARIUM_OSV=false
  TABULARIUM_IMAGES=true
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --no-build) no_build=true ;;
      --osv) TABULARIUM_OSV=true ;;
      --no-images) TABULARIUM_IMAGES=false ;;
      *) usage ;;
    esac
    shift
  done

  cd "$(git rev-parse --show-toplevel)"

  local fields commit subject dirty main
  fields=$(host_record "$host")
  IFS=$'\t' read -r commit subject dirty <<<"$fields"
  if ! main=$(git rev-parse -q --verify 'refs/heads/main^{commit}'); then
    echo "tabularium: no main branch" >&2
    exit 1
  fi
  if ! git cat-file -e "$main:flake.lock" 2>/dev/null; then
    echo "tabularium: no flake.lock on main" >&2
    exit 1
  fi

  local ts file attr="nixosConfigurations.$host"
  ts="${TABULARIUM_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
  file="$(store)/cve/$host/$ts.json"

  # Corrections of the exposure are the owner's, read from main for every state.
  local work
  work=$(mktemp -d)
  TABULARIUM_CORRECTIONS_FILE=$work/corrections.json
  # Image scans of this run, by digest, shared by the three states.
  TABULARIUM_IMAGES_RUN=$work/images
  mkdir -p "$TABULARIUM_IMAGES_RUN" "$work/syft" "$work/docker" "$work/home" "$work/runtime"
  # syft and grype run under `env -i` with this environment only: no credential of the caller
  # (SYFT_REGISTRY_*, GRYPE_REGISTRY_*), no configuration file of its home (~/.syft.yaml,
  # ~/.docker), an empty Docker configuration (without one, the registry client falls back on
  # podman's auth files), and no check for their own update.
  echo '{}' >"$work/docker/config.json"
  TABULARIUM_IMAGES_ENV=("PATH=$PATH" "HOME=$work/home" "TMPDIR=${TMPDIR:-/tmp}"
    SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
    "GRYPE_DB_CACHE_DIR=${TABULARIUM_STORE:-$HOME/.tabularium}/.grype"
    "SYFT_CACHE_DIR=$work/syft" "DOCKER_CONFIG=$work/docker"
    "REGISTRY_AUTH_FILE=$work/docker/auth.json" "XDG_RUNTIME_DIR=$work/runtime")
  local v
  for v in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy SSL_CERT_FILE SSL_CERT_DIR NIX_SSL_CERT_FILE; do
    [ -z "${!v+x}" ] || TABULARIUM_IMAGES_ENV+=("$v=${!v}")
  done
  TABULARIUM_CORRECTIONS_COMMIT=$main
  TABULARIUM_CORRECTIONS_UNREADABLE=false
  if ! nix eval --json --impure "git+file://$PWD?rev=$main#$attr" \
    --apply "s: (import $TABULARIUM_NIX/exposure.nix s).corrections" >"$TABULARIUM_CORRECTIONS_FILE" 2>"$work/corrections.err"; then
    # Deduced entries only; every state with an exposure says so (its comparisons are degraded).
    echo "tabularium: corrections of main unreadable" >&2
    tail -n 5 "$work/corrections.err" >&2
    echo null >"$TABULARIUM_CORRECTIONS_FILE"
    TABULARIUM_CORRECTIONS_COMMIT=""
    TABULARIUM_CORRECTIONS_UNREADABLE=true
  fi

  # The deployed toplevel is the recorded store path; its config is only known
  # from the commit when the tree was clean.
  local deployed deployed_config=""
  [ "$dirty" != false ] || deployed_config="git+file://$PWD?rev=$commit#$attr"
  if in_store "$subject"; then
    deployed=$(cve_state deployed "$subject" "$deployed_config" "$no_build")
  elif [ "$dirty" = false ]; then
    deployed=$(cve_state deployed "$deployed_config.config.system.build.toplevel" "$deployed_config" "$no_build")
  else
    deployed='{"status":"skipped","reason":"dirty record, toplevel not in the local store"}'
  fi

  local main_state
  main_state=$(cve_state main "git+file://$PWD?rev=$main#$attr.config.system.build.toplevel" \
    "git+file://$PWD?rev=$main#$attr" "$no_build")

  # main with every root github input moved to the head it follows. Lock strings never go through a line-based
  # read: one input at a time, by index, each field decoded alone; a control character anywhere in an input
  # makes it unavailable without a request.
  local update roots overrides=() i name owner repo ref to ok
  roots=$(root_inputs "$main")
  printf '%s\n' "$roots" >"$work/roots.json"
  : >"$work/inputs.ndjson"
  for ((i = 0; i < $(jq '.taken | length' "$work/roots.json"); i++)); do
    ok=$(jq -r --argjson i "$i" '.taken[$i] | [.name, .owner, .repo, .ref, .from] | all(test("[\u0000-\u001f\u007f-\u009f]") | not)' "$work/roots.json")
    to=""
    if [ "$ok" = true ]; then
      owner=$(jq -r --argjson i "$i" '.taken[$i].owner' "$work/roots.json")
      repo=$(jq -r --argjson i "$i" '.taken[$i].repo' "$work/roots.json")
      ref=$(jq -r --argjson i "$i" '.taken[$i].ref' "$work/roots.json")
      to=$(input_head "$owner" "$repo" "$ref") || to=""
    fi
    jq -c --argjson i "$i" --arg to "$to" '
      .taken[$i] + {to: (if $to == "" then null else $to end)}
      | .status = (if .to == null then "unavailable" elif .to == .from then "current" else "moved" end)' "$work/roots.json" >>"$work/inputs.ndjson"
  done
  jq -sc --slurpfile roots "$work/roots.json" '{
    inputs: .,
    inputsSkipped: $roots[0].skipped,
    nixpkgs: ((map(select(.name == "nixpkgs"))[0] // {ref: "", from: "", to: null}) | {branch: .ref, from: .from, to: .to})}' \
    "$work/inputs.ndjson" >"$work/inputs.json"
  for i in $(jq -r '.inputs | to_entries[] | select(.value.status == "moved") | .key' "$work/inputs.json"); do
    name=$(jq -r --argjson i "$i" '.inputs[$i].name' "$work/inputs.json")
    owner=$(jq -r --argjson i "$i" '.inputs[$i].owner' "$work/inputs.json")
    repo=$(jq -r --argjson i "$i" '.inputs[$i].repo' "$work/inputs.json")
    to=$(jq -r --argjson i "$i" '.inputs[$i].to' "$work/inputs.json")
    overrides+=(--override-input "$name" "github:$owner/$repo/$to")
  done
  if [ "$(jq '.inputs | length' "$work/inputs.json")" -eq 0 ]; then
    update='{"status":"skipped","reason":"no root input to update"}'
  elif [ "$(jq '[.inputs[] | select(.status != "unavailable")] | length' "$work/inputs.json")" -eq 0 ]; then
    update='{"status":"skipped","reason":"upstream unavailable"}'
  elif [ "${#overrides[@]}" -eq 0 ]; then
    # The same export as a scan of its own: the update state has no images.
    update=$(jq -c 'if .status == "scanned" then .images = null | .imagesDb = null else . end' <<<"$main_state")
  else
    update=$(cve_state update "git+file://$PWD?rev=$main#$attr.config.system.build.toplevel" \
      "git+file://$PWD?rev=$main#$attr" "$no_build" "${overrides[@]}")
  fi
  # Every moved input failed to build: once more with nixpkgs alone, the other moved inputs kept.
  local fallback=null
  if [ "${#overrides[@]}" -gt 3 ] && [ "$(jq -r '.status + "/" + (.reason // "")' <<<"$update")" = "failed/build failed" ] &&
    [ "$(jq '[.inputs[] | select(.name == "nixpkgs" and .status == "moved")] | length' "$work/inputs.json")" -eq 1 ]; then
    fallback='"nixpkgs"'
    i=$(jq -r '.inputs | to_entries[] | select(.value.name == "nixpkgs") | .key' "$work/inputs.json")
    owner=$(jq -r --argjson i "$i" '.inputs[$i].owner' "$work/inputs.json")
    repo=$(jq -r --argjson i "$i" '.inputs[$i].repo' "$work/inputs.json")
    to=$(jq -r --argjson i "$i" '.inputs[$i].to' "$work/inputs.json")
    jq -c '.inputs |= map(if .status == "moved" and .name != "nixpkgs" then .status = "kept" else . end)' "$work/inputs.json" >"$work/inputs.kept.json"
    mv "$work/inputs.kept.json" "$work/inputs.json"
    update=$(cve_state update "git+file://$PWD?rev=$main#$attr.config.system.build.toplevel" \
      "git+file://$PWD?rev=$main#$attr" "$no_build" --override-input nixpkgs "github:$owner/$repo/$to")
  fi
  update=$(jq -c --slurpfile i "$work/inputs.json" --argjson fb "$fallback" '
    . + $i[0] + {fallback: $fb}
    | if .status == "scanned"
      then .warnings = ((.warnings // []) + [.inputs[] | select(.status == "unavailable") | "input \(.name): upstream unavailable"])
      else . end
    | if $fb != null then .warnings = ((.warnings // []) + ["every input: build failed, nixpkgs only"]) else . end' <<<"$update")

  # States can exceed what one command-line argument may hold: they go
  # through files (printf is a builtin, not subject to that limit).
  local subjects path
  printf '%s\n' "$deployed" >"$work/deployed.json"
  printf '%s\n' "$main_state" >"$work/main.json"
  printf '%s\n' "$update" >"$work/update.json"
  jq -s -L "$TABULARIUM_JQ" --argjson images true -f "$TABULARIUM_CVE_JQ" "$work/deployed.json" "$work/main.json" >"$work/deploy.json"
  jq -s -L "$TABULARIUM_JQ" -f "$TABULARIUM_CVE_JQ" "$work/main.json" "$work/update.json" >"$work/update-cmp.json"

  subjects='[]'
  for path in $(jq -sr '[.[] | select(.status == "scanned") | .toplevel] | unique | .[]' \
    "$work/deployed.json" "$work/main.json" "$work/update.json"); do
    subjects=$(jq -c --arg p "$path" --arg d "$(nar_sha256 "$path" 2>/dev/null || true)" \
      '. + [{name: $p, digest: (if $d == "" then {} else {sha256: $d} end)}]' <<<"$subjects")
  done

  local statement
  statement=$(jq -n --argjson subjects "$subjects" \
    --slurpfile d "$work/deployed.json" --slurpfile m "$work/main.json" --slurpfile u "$work/update.json" \
    --slurpfile cd "$work/deploy.json" --slurpfile cu "$work/update-cmp.json" \
    --arg host "$host" --arg repo "$REPO_KEY" --arg main "$main" \
    --arg at "${ts:0:4}-${ts:4:2}-${ts:6:2}T${ts:9:2}:${ts:11:2}:${ts:13:2}Z" '{
      "_type": "https://in-toto.io/Statement/v1",
      subject: $subjects,
      predicateType: "https://github.com/gfriloux/tabularium/predicates/cve/v0.1",
      predicate: {host: $host, repository: $repo, generatedAt: $at, mainCommit: $main,
                  states: {deployed: $d[0], main: $m[0], update: $u[0]},
                  comparisons: {deploy: $cd[0], update: $cu[0]}}
    }')
  rm -rf "$work"
  printf '%s\n' "$statement" | write_new "$file"
  cve_summary "$file"
}

# Newest *.json of a directory, or nothing.
newest() {
  [ -d "$1" ] || return 0
  find "$1" -maxdepth 1 -name '*.json' | sort | tail -n 1
}

# Export of a host that status shows: the newest one scanned on <subject> with
# a comparison to show, else the newest. A scan that only found derivations to
# build must not hide the last one that compared something.
usable_cve() {
  local dir=$1 subject=$2 f
  [ -d "$dir" ] || return 0
  if [ -n "$subject" ]; then
    while IFS= read -r f; do
      if jq -e --arg s "$subject" '.predicate
          | .states.deployed.toplevel == $s
            and ([.comparisons[]?.status] | map(select(. != null and . != "unavailable")) | length > 0)' \
        "$f" >/dev/null 2>&1; then
        printf '%s\n' "$f"
        return 0
      fi
    done < <(find "$dir" -maxdepth 1 -name '*.json' | sort -r)
  fi
  newest "$dir"
}

# Exactly one JSON object from a file, or null (with a warning) for anything
# else: status_input pairs keys and documents, one line each.
read_export() {
  local doc
  if [ -z "$1" ]; then
    echo null
  elif doc=$(jq -cse 'if length == 1 and (.[0] | type) == "object" then .[0] else error end' "$1" 2>/dev/null); then
    printf '%s\n' "$doc"
  else
    echo "tabularium: $1 is unreadable, skipped" >&2
    echo null
  fi
}

# Exports of the store that status shows, as one document for status.jq. Exports are
# streamed on stdin as (key, document) pairs: they are too large for arguments.
status_input() {
  local dir main freshness host record subject
  dir=$(store)
  main=$(git rev-parse -q --verify 'refs/heads/main^{commit}' 2>/dev/null) || main=""
  freshness=$(read_export "$(newest "$dir/freshness")")
  {
    echo '{"kind":"freshness"}'
    printf '%s\n' "$freshness"
    echo '{"kind":"urgency"}'
    read_export "$(newest "$dir/urgency")"
    for host in $({
      [ ! -d "$dir/deployments" ] || find "$dir/deployments" -mindepth 1 -maxdepth 1 -type d -printf '%f\n'
      jq -r '.predicate.hosts // {} | keys[]' <<<"$freshness" 2>/dev/null || true
    } | sort -u); do
      record=$(latest_record "$host")
      subject=""
      [ -z "$record" ] || subject=$(jq -r '.subject[0].name // empty' "$record" 2>/dev/null) || subject=""
      jq -nc --arg h "$host" '{kind: "record", host: $h}'
      read_export "$record"
      # A record file that does not read keeps the host in `urgent` (as "no record").
      jq -nc --arg h "$host" '{kind: "recorded", host: $h}'
      if [ -n "$record" ]; then echo true; else echo false; fi
      jq -nc --arg h "$host" '{kind: "cve", host: $h}'
      read_export "$(usable_cve "$dir/cve/$host" "$subject")"
    done
  } | jq -nc --arg main "$main" '
    [inputs] as $s
    | reduce range(0; $s | length; 2) as $i
        ({main: (if $main == "" then null else $main end), freshness: null, urgency: null, hosts: {}};
         $s[$i] as $k | $s[$i + 1] as $v
         | if $k.kind == "freshness" then .freshness = $v
            elif $k.kind == "urgency" then .urgency = $v else .hosts[$k.host][$k.kind] = $v end)'
}

# The OpenVEX document of a host: exceptions the owner declares on CVEs (`tabularium except`).
vex_file() { printf '%s/vex/%s.openvex.json\n' "$(store)" "$1"; }

# {<host>: <document>} of the hosts of <input> that have a file; a file that is not JSON is null
# (unreadable). Written to <out>: documents are too large for arguments.
vex_documents() {
  local host
  jq -r '.hosts | keys[]' "$1" | while IFS= read -r host; do
    [ -f "$(vex_file "$host")" ] || continue
    jq -nc --arg h "$host" '{host: $h}'
    jq -cs 'if length == 1 then .[0] else null end' "$(vex_file "$host")" 2>/dev/null || echo null
  done | jq -nc '[inputs] as $s | reduce range(0; $s | length; 2) as $i ({}; .[$s[$i].host] = $s[$i + 1])' >"$2"
}

# Fleet overview, or one host in full, from the stored exports only.
status() {
  [ "$#" -le 1 ] || usage
  local host="${1:-}" input now
  cd "$(git rev-parse --show-toplevel)"
  input=$(status_input)
  if jq -e '.hosts == {} and .freshness == null' <<<"$input" >/dev/null; then
    echo "tabularium: nothing recorded yet" >&2
    exit 1
  fi
  if [ -n "$host" ] && ! jq -e --arg h "$host" '.hosts[$h].record != null' <<<"$input" >/dev/null; then
    echo "tabularium: no deployment recorded for $host" >&2
    exit 1
  fi
  now="${TABULARIUM_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
  jq -r -L "$TABULARIUM_JQ" --arg host "$host" --arg today "${now:0:4}-${now:4:2}-${now:6:2}" \
    -f "$TABULARIUM_JQ/status.jq" <<<"$input"
}

# The reduction of a KEV catalogue, {catalogVersion, ids}, or nothing (jq -e fails) when the file is
# not one: a catalogVersion of [0-9A-Za-z._-] only, the ids that look like CVE ids, at least one.
KEV_REDUCE='
  select(.vulnerabilities | type == "array")
  | {catalogVersion, ids: [.vulnerabilities[] | (.cveID? // empty) | select(type == "string" and test("\\ACVE-[0-9]+-[0-9]+\\z"))]}
  | select((.catalogVersion | type == "string" and test("\\A[0-9A-Za-z._-]+\\z")) and (.ids | length > 0))'

# The KEV catalogue reduced to {catalogVersion, ids}, written in <dir>: prints its path, or nothing
# when no catalogue is available. The raw download is cached for the whole store, refreshed after 24 h
# (or at once when the cache is not a catalogue); it is installed only if its reduction is valid.
kev_catalogue() {
  local dir="${TABULARIUM_STORE:-$HOME/.tabularium}/.kev" cache tmp
  cache=$dir/catalogue.json
  if [ ! -f "$cache" ] || [ -n "$(find "$cache" -mmin +1440)" ] || ! jq -e "$KEV_REDUCE" "$cache" >/dev/null 2>&1; then
    mkdir -p "$dir"
    tmp=$(mktemp "$dir/.new.XXXXXX")
    if curl -fsS --max-time 60 --max-filesize 52428800 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' >"$tmp" &&
      jq -e "$KEV_REDUCE" "$tmp" >/dev/null 2>&1; then
      mv "$tmp" "$cache"
    else
      rm -f "$tmp"
      if [ -f "$cache" ] && jq -e "$KEV_REDUCE" "$cache" >/dev/null 2>&1; then
        echo "tabularium: KEV catalogue not refreshed, using the copy of $(jq -r '.catalogVersion' "$cache")" >&2
      fi
    fi
  fi
  if [ -f "$cache" ] && jq -ce "$KEV_REDUCE" "$cache" >"$1/kev.json" 2>/dev/null; then
    printf '%s\n' "$1/kev.json"
  else
    echo "tabularium: KEV catalogue unavailable" >&2
  fi
}

# Where the seen states of the readers live (the terminal's is .terminal.json).
notify_dir() {
  printf '%s/notify' "$(store)"
}

# Prints what changed since the terminal's last run (events of $work/predicate.json against its seen state), then
# replaces the seen state: whole for the fleet, only the host's entry and `kev` with <host> (`seen_host`). A state
# that is not JSON is as none. Never fails `urgent`.
since_terminal() {
  local work=$1 host=$2 export_name=$3 dir state
  state=$work/state.json
  dir=$(notify_dir)
  if [ -f "$dir/.terminal.json" ] && jq -c . "$dir/.terminal.json" >"$state" 2>/dev/null; then :; else echo null >"$state"; fi
  jq -r -L "$TABULARIUM_JQ" --arg host "$host" --slurpfile state "$state" '
    include "urgency"; include "events";
    since_lines($state[0]; events($state[0]; .); $host)' "$work/predicate.json" || true
  if mkdir -p "$dir" &&
    jq -c -L "$TABULARIUM_JQ" --arg export "$export_name" --arg host "$host" --slurpfile state "$state" '
      include "urgency"; include "events";
      if $host == "" then seen($state[0]; .; $export) else seen_host($state[0]; .; $export; $host) end' \
      "$work/predicate.json" >"$work/state.new" &&
    mv "$work/state.new" "$dir/.terminal.json.new.$$" && mv "$dir/.terminal.json.new.$$" "$dir/.terminal.json"; then :; else
    echo "tabularium: seen state not written" >&2
  fi
}

# Is an update urgent? The rule is src/jq/urgency.jq; the whole fleet is computed and exported.
urgent() {
  local host="" notify=false failed rc work ts file kev arg
  for arg in "$@"; do
    if [ "$arg" = --notify ]; then
      notify=true
    elif [[ $arg == -* ]]; then
      usage
    elif [ -z "$host" ]; then
      host=$arg
    else
      usage
    fi
  done
  cd "$(git rev-parse --show-toplevel)"
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  # the channels first: an invalid file stops everything before anything is written
  if [ "$notify" = true ]; then notify_load "$work/channels.json"; fi
  status_input >"$work/input.json"
  if jq -e '[.hosts[] | select(.record != null)] | length == 0' "$work/input.json" >/dev/null; then
    echo "tabularium: nothing recorded yet" >&2
    exit 1
  fi
  if [ -n "$host" ] && ! jq -e --arg h "$host" '.hosts[$h].record != null' "$work/input.json" >/dev/null; then
    echo "tabularium: no deployment recorded for $host" >&2
    exit 1
  fi
  kev=$(kev_catalogue "$work")
  if [ -z "$kev" ]; then
    kev=$work/null.json
    echo null >"$kev"
  fi
  ts="${TABULARIUM_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
  file=$(store)/urgency/$ts.json
  vex_documents "$work/input.json" "$work/vex.json"
  jq -c -L "$TABULARIUM_JQ" --slurpfile kev "$kev" --slurpfile vex "$work/vex.json" --arg repo "$REPO_KEY" \
    --arg now "${ts:0:4}-${ts:4:2}-${ts:6:2}T${ts:9:2}:${ts:11:2}:${ts:13:2}Z" '
    include "urgency";
    {"_type": "https://in-toto.io/Statement/v1", subject: [],
     predicateType: "https://github.com/gfriloux/tabularium/predicates/urgency/v0.1",
     predicate: urgency($kev[0]; $now; $repo; $vex[0])}' "$work/input.json" >"$work/export.json"
  write_new "$file" <"$work/export.json"
  jq -c '.predicate' "$work/export.json" >"$work/predicate.json"
  jq -r -L "$TABULARIUM_JQ" 'include "text"; .hosts | to_entries[] | select(.value.exceptions.unreadable == true)
    | "tabularium: exceptions of \(.key | clean) unreadable"' "$work/predicate.json" >&2
  jq -r -L "$TABULARIUM_JQ" --arg host "$host" -f "$TABULARIUM_JQ/urgent-report.jq" "$work/predicate.json"
  since_terminal "$work" "$host" "$(basename "$file")"
  failed=false
  if [ "$notify" = true ]; then notify_channels "$work" "$(basename "$file")" || failed=true; fi
  echo "export: $file"
  rc=$(jq -r -L "$TABULARIUM_JQ" --arg host "$host" 'include "urgency"; exit_class($host)' "$work/predicate.json")
  if [ "$rc" = 0 ] && [ "$failed" = true ]; then rc=12; fi
  exit "$rc"
}

# Writes an OpenVEX statement of the owner for one CVE of a host (does not concern us, or seen later),
# or lists the statements of the host's document. Reads the store only; the rule is src/jq/urgency.jq.
except() {
  [ "$#" -ge 2 ] || usage
  local host=$1 cve="" list=false justification="" later="" reason="" has_reason=false package="" now today
  local -a containers=()
  shift
  if [ "$1" = --list ]; then
    [ "$#" -eq 1 ] || usage
    list=true
  else
    cve=$1
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --container | --package | --not-affected | --later | --reason)
          [ "$#" -ge 2 ] && [ -n "$2" ] || { [ "$1" = --reason ] && [ "$#" -ge 2 ]; } || usage
          case "$1" in
            --container) containers+=("$2") ;;
            --package) package=$2 ;;
            --not-affected) [ -z "$justification" ] || usage; justification=$2 ;;
            --later) [ -z "$later" ] || usage; later=$2 ;;
            --reason) reason=$2; has_reason=true ;;
          esac
          shift 2
          ;;
        *) usage ;;
      esac
    done
  fi
  # A plain name: the host names files of the store.
  case "$host" in "" | . | .. | -* | */*) usage ;; esac
  now="${TABULARIUM_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
  today="${now:0:4}-${now:4:2}-${now:6:2}"
  if [ "$list" = false ]; then
    [[ $cve =~ ^CVE-[0-9]+-[0-9]+$ ]] || usage
    [[ $reason != *$'\n'* ]] || usage
    # The justification, the date and the reason are judged by the reader (vex_statements) on the document
    # built; it cannot tell a past date, nor a date followed by more text.
    if [ -n "$justification" ]; then
      [ -z "$later" ] || usage
    else
      [ -n "$later" ] || usage
      [[ $later =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [[ ! $later < $today ]] || usage
    fi
  fi

  cd "$(git rev-parse --show-toplevel)"
  if [ -z "$(latest_record "$host")" ]; then
    echo "tabularium: no deployment recorded for $host" >&2
    exit 1
  fi
  local doc dir work urgency_export
  doc=$(vex_file "$host")
  dir=$(dirname "$doc")
  if [ -e "$doc" ] && ! jq -es -L "$TABULARIUM_JQ" 'include "vex"; length == 1 and (.[0] | vex_readable)' "$doc" >/dev/null 2>&1; then
    echo "tabularium: exceptions of $host unreadable" >&2
    exit 1
  fi
  urgency_export=$(newest "$(store)/urgency")
  # An export that does not read is as no export.
  if [ -n "$urgency_export" ] && ! jq -es 'length == 1 and (.[0].predicate.hosts | type == "object")' "$urgency_export" >/dev/null 2>&1; then
    urgency_export=""
  fi

  if [ "$list" = true ]; then
    if [ ! -e "$doc" ]; then
      echo "no exception"
      return 0
    fi
    jq -r -L "$TABULARIUM_JQ" --arg h "$host" --arg today "$today" --slurpfile x "${urgency_export:-/dev/null}" '
      include "vex"; include "text";
      def entries:
        $x[0].predicate.hosts[$h]? // null
        | if type == "object" and .coverage == "covered"
          then [(.urgent, .severeNotExposed, .severeNoImageFix, .exploitedNoFix, .excepted) | arrays | .[] | objects] else null end;
      def dash: if . == null or . == "" then "-" else . end;
      entries as $entries
      | vex_statements($h; $today) as $v
      | ([$v.statements[] | . as $s
          | {index, row: [(.index | tostring), .id, (.places | map(. // $h) | join(", ")),
              (if any(.targets[]; .packages == []) then "any package" else [.targets[].packages[]] | unique | join(", ") end),
              (if .kind == "not_affected" then "not affected (\(.justification))" else "later" end),
              (.reason | dash), (.reviewBy | dash),
              (if .expired then "expired"
               elif $entries != null and ([$entries[] | select(vex_match($s))] | length) == 0 then "matches nothing"
               else "active" end)]}]
         + [$v.invalid[] | {index, row: [(.index | tostring), (.vulnerability | dash), "-", "-", "-", "-", "-", "invalid (\(.why))"]}])
      | sort_by(.index) | map(.row) | table' "$doc"
    return 0
  fi

  local containers_json now_iso author new
  containers_json=$(jq -nc '$ARGS.positional' --args -- "${containers[@]}")
  now_iso="${now:0:4}-${now:4:2}-${now:6:2}T${now:9:2}:${now:11:2}:${now:13:2}Z"
  author=$(git config user.name 2>/dev/null || true)
  if ! new=$(if [ -e "$doc" ]; then cat "$doc"; else echo null; fi | jq -s -c -L "$TABULARIUM_JQ" --arg host "$host" --arg repo "$REPO_KEY" \
    --arg author "${author:-tabularium}" --arg now "$now_iso" --arg cve "$cve" --argjson containers "$containers_json" \
    --arg package "$package" --arg justification "$justification" --arg later "$later" --arg reason "$reason" --argjson has_reason "$has_reason" '
    include "vex";
    .[0] as $old
    | {vulnerability: {name: $cve},
       products: ((if ($containers | length) == 0 then [null] else $containers end)
         | map({"@id": vex_product($host; .)} + (if $package == "" then {} else {subcomponents: [{"@id": vex_package($package)}]} end))),
       timestamp: $now}
      + (if $later == ""
         then {status: "not_affected", justification: $justification} + (if $has_reason and $reason != "" then {status_notes: $reason} else {} end)
         else {status: "under_investigation", status_notes: "review by \($later): \($reason)"} end) as $s
    | if $old == null
      then {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://github.com/gfriloux/tabularium/vex/\($repo)/\($host)",
            author: $author, timestamp: $now, version: 1, statements: [$s]}
      else $old + {version: (($old.version | if type == "number" then . else 0 end) + 1), last_updated: $now,
                   statements: ($old.statements + [$s])} end'); then
    echo "tabularium: exceptions of $host not written" >&2
    exit 1
  fi
  # Refused when the reader would not read the new statement, or a later's reason shows nothing.
  jq -e -L "$TABULARIUM_JQ" --arg host "$host" --arg today "$today" --arg later "$later" --arg reason "$reason" '
    include "vex";
    (.statements | length - 1) as $i
    | (any(vex_statements($host; $today).invalid[]; .index == $i) | not)
      and ($later == "" or ($reason | gsub("[\\x{0}-\\x{1f}\\x{7f}-\\x{9f}\\x{200b}]"; "") | test("\\S")))' <<<"$new" >/dev/null || usage
  mkdir -p "$dir"
  work=$(mktemp "$dir/.new.XXXXXX")
  printf '%s\n' "$new" >"$work" || {
    rm -f "$work"
    echo "tabularium: exceptions of $host not written" >&2
    exit 1
  }
  mv -f "$work" "$doc"

  jq -nr -L "$TABULARIUM_JQ" --arg host "$host" --arg cve "$cve" --argjson containers "$containers_json" --arg package "$package" \
    --arg justification "$justification" --arg later "$later" 'include "text";
    [$cve, ((if ($containers | length) == 0 then [$host] else $containers end) | join(", ")),
     (if $package == "" then "any package" else $package end),
     (if $later == "" then "not affected (\($justification))" else "later until \($later)" end)]
    | map(clean) | join("  ")'
  echo "rerun: tabularium urgent $host"

  if [ -n "$urgency_export" ]; then
    jq -nr -L "$TABULARIUM_JQ" --slurpfile x "$urgency_export" --arg h "$host" --arg cve "$cve" --argjson containers "$containers_json" \
      --arg package "$package" 'include "vex"; include "text";
      ($x[0].predicate.hosts[$h]? // null) as $x
      | select(($x | type) == "object" and $x.coverage == "covered")
      | [($x.urgent, $x.severeNotExposed, $x.severeNoImageFix, $x.exploitedNoFix, $x.excepted) | arrays | .[] | objects] as $entries
      | (if ($containers | length) == 0 then [null] else $containers end)[] as $p
      | select([$entries[] | select(vex_match({id: $cve, targets: [{place: $p, packages: (if $package == "" then [] else [$package] end)}]}))] | length == 0)
      | "tabularium: nothing matches \($cve) on \($p // $h) in the last urgent export" | clean' >&2 2>/dev/null || true
  fi
}

# The file that declares the notification channels (written by hand, never committed).
notify_file() {
  printf '%s' "${TABULARIUM_NOTIFY:-$(store)/notify.json}"
}

# notify_load <out file>: the validated channels (a JSON array) of notify.json, written to <out file>.
# A file absent, not JSON or invalid: `tabularium: notify: <path>: <why>` and exit 1.
notify_load() {
  local out=$1 file why
  file=$(notify_file)
  if [ ! -f "$file" ]; then
    echo "tabularium: notify: $file: no such file" >&2
    exit 1
  fi
  if ! jq -c -s -L "$TABULARIUM_JQ" 'include "urgency"; include "events"; if length != 1 then {error: "not JSON"} else .[0] | notify_config end' "$file" >"$out.config" 2>/dev/null; then
    echo "tabularium: notify: $file: not JSON" >&2
    exit 1
  fi
  why=$(jq -r '.error // empty' "$out.config")
  if [ -n "$why" ]; then
    echo "tabularium: notify: $file: $why" >&2
    exit 1
  fi
  jq -c '.channels' "$out.config" >"$out"
}

# notify_deliver <channel json file> <payload json file>: delivers the payload through the channel.
# Returns 0, or 1 with the reason in NOTIFY_WHY (never the URL).
notify_deliver() {
  local channel=$1 payload=$2 type rc=0 url code
  local url_re='^https?://[^[:cntrl:][:space:]"\]+$'
  local -a argv
  NOTIFY_WHY=""
  if ! type=$(jq -r '.type' "$channel"); then
    NOTIFY_WHY="channel unreadable"
    return 1
  fi
  case "$type" in
    mail)
      if ! command -v sendmail >/dev/null 2>&1; then
        NOTIFY_WHY="sendmail not found"
        return 1
      fi
      if ! jq -rj --slurpfile p "$payload" '
        "To: \(.to | join(", "))\n",
        (if .from then "From: \(.from)\n" else empty end),
        "Subject: \(if $p[0].test then "tabularium: test message" else "tabularium: news on \($p[0].hosts) host\(if $p[0].hosts == 1 then "" else "s" end)" end)\n",
        "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n",
        $p[0].text, "\n"' "$channel" >"$channel.mail"; then
        NOTIFY_WHY="message not built"
        return 1
      fi
      sendmail -t -i <"$channel.mail" || rc=$?
      if [ "$rc" -ne 0 ]; then
        NOTIFY_WHY="exit $rc"
        return 1
      fi
      ;;
    webhook)
      url=""
      if jq -e 'has("url")' "$channel" >/dev/null; then
        url=$(jq -r '.url' "$channel")
      else
        # first line of the file; a missing or empty file is a failed delivery
        { IFS= read -r url <"$(jq -r '.urlFile' "$channel")"; } 2>/dev/null || true
        url=${url%$'\r'}
      fi
      # The URL sits in a quoted config string: no quote, backslash, space or control character
      if ! [[ $url =~ $url_re ]]; then
        NOTIFY_WHY="url unreadable"
        return 1
      fi
      # The URL goes to curl on stdin, never in its arguments (visible in `ps`); -q first: no ~/.curlrc;
      # --globoff: braces and brackets of the URL are not patterns (two URLs posted)
      code=$(printf 'url = "%s"\n' "$url" | curl -q --globoff -sS -o /dev/null -w '%{http_code}' --max-time 20 --max-redirs 0 \
        -H 'Content-Type: application/json' --data-binary @"$payload" -K - 2>/dev/null) || rc=$?
      if [ "$rc" -eq 28 ]; then
        NOTIFY_WHY="timeout"
        return 1
      elif [ "$rc" -ne 0 ] || [ "$code" = 000 ] || [ -z "$code" ]; then
        NOTIFY_WHY="no answer"
        return 1
      elif [[ ! $code =~ ^2[0-9][0-9]$ ]]; then
        NOTIFY_WHY="HTTP $code"
        return 1
      fi
      ;;
    command)
      mapfile -d '' -t argv < <(jq -j '.command[] | ., "\u0000"' "$channel")
      # its stdout goes to stderr: the stdout of tabularium keeps its shape
      timeout --kill-after=5 "${TABULARIUM_NOTIFY_TIMEOUT:-60}" "${argv[@]}" <"$payload" >&2 || rc=$?
      if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        NOTIFY_WHY="timeout"
        return 1
      elif [ "$rc" -ne 0 ]; then
        NOTIFY_WHY="exit $rc"
        return 1
      fi
      ;;
    *)
      NOTIFY_WHY="channel unreadable"
      return 1
      ;;
  esac
  return 0
}

# notify_channels <work dir> <export name>: for each channel of <work>/channels.json, in file order, delivers what got
# worse since its seen state (events of <work>/predicate.json), then replaces the state. A failed delivery leaves the
# state as it was and prints `tabularium: notify <name> failed (<why>)`. Returns 1 when one failed.
notify_channels() {
  local work=$1 export_name=$2 dir name detail state failed=false channel why
  dir=$(notify_dir)
  while IFS= read -r channel; do
    state=$work/channel-state.json
    why=""
    if ! printf '%s' "$channel" >"$work/channel.json"; then
      name="?"
      why="channel unreadable"
    elif ! name=$(jq -r '.name' "$work/channel.json"); then
      name="?"
      why="channel unreadable"
    fi
    if [ -z "$why" ]; then
      detail=$(jq -r '.detail' "$work/channel.json") || why="channel unreadable"
    fi
    if [ -z "$why" ]; then
      if [ -f "$dir/$name.json" ] && jq -c . "$dir/$name.json" >"$state" 2>/dev/null; then :; else echo null >"$state"; fi
      # an error here is a failed delivery: nothing is sent, the state stays
      if ! jq -c -L "$TABULARIUM_JQ" --arg detail "$detail" --slurpfile state "$state" '
        include "urgency"; include "events";
        payload($state[0]; .; $detail)' "$work/predicate.json" >"$work/payload.json" ||
        ! jq -e 'type == "object" or . == null' "$work/payload.json" >/dev/null 2>&1; then
        why="payload not computed"
      elif [ "$(cat "$work/payload.json")" != null ]; then
        notify_deliver "$work/channel.json" "$work/payload.json" || why=$NOTIFY_WHY
      fi
    fi
    if [ -n "$why" ]; then
      echo "tabularium: notify $name failed ($why)" >&2
      failed=true
    elif mkdir -p "$dir" &&
      jq -c -L "$TABULARIUM_JQ" --arg export "$export_name" --slurpfile state "$state" '
        include "urgency"; include "events";
        seen($state[0]; .; $export)' "$work/predicate.json" >"$work/channel-state.new" &&
      mv "$work/channel-state.new" "$dir/$name.json.new.$$" && mv "$dir/$name.json.new.$$" "$dir/$name.json"; then :; else
      echo "tabularium: notify $name failed (seen state not written)" >&2
      failed=true
    fi
  done < <(jq -c '.[]' "$work/channels.json")
  [ "$failed" = false ]
}

# tabularium notify --test [<name>]: sends a test message to every channel, or to the one named.
notify() {
  [ "${1:-}" = --test ] && [ "$#" -le 2 ] || usage
  local only="${2:-}" work failed=false name type width_name width_type channel
  case "$only" in -*) usage ;; esac
  cd "$(git rev-parse --show-toplevel)"
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  notify_load "$work/channels.json"
  if [ -n "$only" ] && ! jq -e --arg n "$only" 'any(.[]; .name == $n)' "$work/channels.json" >/dev/null; then
    echo "tabularium: notify: no channel named $only" >&2
    exit 1
  fi
  jq -c --arg n "$only" 'map(select($n == "" or .name == $n))' "$work/channels.json" >"$work/selected.json"
  jq -nc -L "$TABULARIUM_JQ" 'include "urgency"; include "events"; test_payload' >"$work/payload.json"
  width_name=$(jq -r '[.[].name | length] | (max // 0)' "$work/selected.json")
  width_type=$(jq -r '[.[].type | length] | (max // 0)' "$work/selected.json")
  while IFS= read -r channel; do
    name=$(jq -r '.name' <<<"$channel")
    type=$(jq -r '.type' <<<"$channel")
    NOTIFY_WHY="channel unreadable"
    if printf '%s' "$channel" >"$work/channel.json" && notify_deliver "$work/channel.json" "$work/payload.json"; then
      printf '%-*s  %-*s  delivered\n' "$width_name" "$name" "$width_type" "$type"
    else
      printf '%-*s  %-*s  failed (%s)\n' "$width_name" "$name" "$width_type" "$type" "$NOTIFY_WHY"
      failed=true
    fi
  done < <(jq -c '.[]' "$work/selected.json")
  # exit, not return: the EXIT trap still sees `work`
  [ "$failed" = false ] || exit 12
  exit 0
}

case "${1:-}" in
  last)
    shift
    need_key
    last "$@"
    ;;
  record)
    shift
    need_key
    record "$@"
    ;;
  freshness)
    shift
    need_key
    freshness "$@"
    ;;
  sbom)
    shift
    need_key
    sbom "$@"
    ;;
  cve)
    shift
    need_key
    cve "$@"
    ;;
  status)
    shift
    need_key
    status "$@"
    ;;
  urgent)
    shift
    need_key
    urgent "$@"
    ;;
  except)
    shift
    need_key
    except "$@"
    ;;
  notify)
    shift
    [ -n "${TABULARIUM_NOTIFY:-}" ] || need_key
    notify "$@"
    ;;
  web)
    shift
    exec tabularium-web --store "${TABULARIUM_STORE:-$HOME/.tabularium}" "$@"
    ;;
  *) usage ;;
esac
