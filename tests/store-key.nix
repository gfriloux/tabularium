# The key of the repository (`repo_key`): the store directory and the `repository` field of the exports.
{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  inherit (import ./store-helpers.nix {inherit pkgs;}) deploy6;
  prelude = import ./urgent-prelude.nix {inherit pkgs;};
  # key_of <origin url or "">: records in an empty store, prints the key of the export, checks it names the directory.
  keyOf = ''
    key_of() {
      rm -rf "$TABULARIUM_STORE"
      git remote remove origin 2>/dev/null || true
      [ -z "$1" ] || git remote add origin "$1"
      tabularium record clochette --no-sbom -- true >/dev/null
      f=$(find "$TABULARIUM_STORE" -path '*/deployments/clochette/*.json')
      [ "$(dirname "$(dirname "$(dirname "$f")")")" = "$TABULARIUM_STORE/$(jq -r .predicate.repository "$f" | tr / +)" ]
      jq -r .predicate.repository "$f"
    }
    # refused <exit code> <stderr line>: the run failed with that code and that one line, nothing was written.
    refused() {
      [ "$rc" = "$1" ]
      [ "$(cat err)" = "$2" ]
      [ "$(find "$TABULARIUM_STORE" -type f 2>/dev/null | wc -l)" = 0 ]
    }
  '';
  mk = name: script:
    mkTest name ''
      ${keyOf}
      ${script}
    '';
in {
  store_key_forms = mk "store-key-forms" ''
    [ "$(key_of git@github.com:o/Web.git)" = github.com/o/web ]
    [ "$(key_of github.com:o/web)" = github.com/o/web ]
    [ "$(key_of git@h.example:/srv/git/web.git)" = h.example/srv/git/web ]
    [ "$(key_of ssh://git@h.example:2222/o/web.git)" = h.example/o/web ]
    [ "$(key_of https://u:secret@github.com/o/web/)" = github.com/o/web ]
    [ "$(key_of https://gitlab.example/g/sub/web.git)" = gitlab.example/g/sub/web ]
    [ "$(key_of git://h.example/o/web)" = h.example/o/web ]
    [ "$(key_of "")" = nixos ]
    for local in /srv/git/web.git ../web web file:///srv/git/web; do
      [ "$(key_of "$local")" = nixos ]
    done
  '';

  store_key_secret = mk "store-key-secret" ''
    key_of https://u:secret@github.com/o/web/ >/dev/null 2>err
    absent secret err
    if grep -rq secret "$TABULARIUM_STORE"; then exit 1; fi
    if find "$TABULARIUM_STORE" -name '*secret*' | grep -q .; then exit 1; fi
    # also in the refusal of an address with no usable key
    git remote set-url origin 'https://u:secret@h.example/o/we b'
    rc=0
    tabularium last clochette 2>err || rc=$?
    [ "$rc" = 1 ]
    absent secret err
    absent 'we b' err
  '';

  store_key_override = mk "store-key-override" ''
    git remote add origin git@github.com:o/web.git
    export TABULARIUM_REPO=example.org/a/b
    tabularium record clochette --no-sbom -- true
    [ -d "$TABULARIUM_STORE/example.org+a+b/deployments/clochette" ]
    f=$(find "$TABULARIUM_STORE" -name '*.json')
    [ "$(jq -r .predicate.repository "$f")" = example.org/a/b ]
    rm -rf "$TABULARIUM_STORE"
    for bad in ../x .x/y a//b a/b/ "$(printf 'a\001b')" "$(printf 'a%.0s' $(seq 257))"; do
      rc=0
      TABULARIUM_REPO=$bad tabularium record clochette --no-sbom -- touch "$TMPDIR/ran" 2>err || rc=$?
      [ "$rc" = 1 ]
      [ ! -e "$TMPDIR/ran" ]
      [ ! -e "$TABULARIUM_STORE" ]
    done
    # a value that is valid as it is stays as it is, uppercase included
    TABULARIUM_REPO=Ex.Org/A tabularium record clochette --no-sbom -- true
    [ -d "$TABULARIUM_STORE/Ex.Org+A" ]
  '';

  store_key_unusable = mk "store-key-unusable" ''
    for bad in 'ssh://[::1]/o/web' 'ssh://h/~u/web' 'https://h/o/we b' 'https://h/o/web?x=1'; do
      rm -rf "$TABULARIUM_STORE"
      git remote remove origin 2>/dev/null || true
      git remote add origin "$bad"
      rc=0
      tabularium record clochette --no-sbom -- touch "$TMPDIR/ran" 2>err || rc=$?
      refused 1 'tabularium: the origin remote gives no usable key, set TABULARIUM_REPO'
      [ ! -e "$TMPDIR/ran" ]
    done
    # the override rescues it
    TABULARIUM_REPO=h.example/o/web tabularium record clochette --no-sbom -- true
    [ -d "$TABULARIUM_STORE/h.example+o+web" ]
  '';

  store_key_subdirectory = mk "store-key-subdirectory" ''
    git remote add origin git@github.com:o/web.git
    tabularium record clochette --no-sbom -- true
    mkdir sub
    cd sub
    tabularium last clochette | grep -q "$(git rev-parse HEAD)"
    git commit -q --allow-empty -m two
    TABULARIUM_NOW=20261108T100000Z tabularium record clochette --no-sbom -- true
    [ "$(ls "$TABULARIUM_STORE")" = github.com+o+web ]
    [ "$(find "$TABULARIUM_STORE" -name '*.json' | wc -l)" = 2 ]
    for f in $(find "$TABULARIUM_STORE" -name '*.json'); do
      [ "$(jq -r .predicate.repository "$f")" = github.com/o/web ]
    done
  '';

  store_key_worktree = mk "store-key-worktree" ''
    git worktree add -q ../wt
    cd ../wt
    [ "$(key_of "")" = nixos ]
    [ "$(key_of git@github.com:o/web.git)" = github.com/o/web ]
  '';

  # The same remote gives the same answer in a UTF-8 locale: non-ASCII is refused, never a key.
  store_key_locale = mk "store-key-locale" ''
    utf8() { env LOCALE_ARCHIVE=${pkgs.glibcLocales}/lib/locale/locale-archive LC_ALL=en_US.UTF-8 "$@"; }
    # the locale is really in effect: bash lowercases É under it
    [ "$(utf8 ${pkgs.bash}/bin/bash -c 'k=É; printf %s "''${k,,}"')" = é ]
    git remote add origin 'https://h.example/o/wéb'
    rc=0
    utf8 tabularium record clochette --no-sbom -- touch "$TMPDIR/ran" 2>err || rc=$?
    refused 1 'tabularium: the origin remote gives no usable key, set TABULARIUM_REPO'
    [ ! -e "$TMPDIR/ran" ]
    git remote remove origin
    rc=0
    utf8 env TABULARIUM_REPO=é/x tabularium record clochette --no-sbom -- touch "$TMPDIR/ran" 2>err || rc=$?
    refused 1 'tabularium: TABULARIUM_REPO is not a valid key'
    [ ! -e "$TMPDIR/ran" ]
  '';

  store_key_outside = mk "store-key-outside" ''
    cd "$TMPDIR"
    rc=0
    tabularium last clochette 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(cat err)" = 'tabularium: not in a git checkout' ]
    rc=0
    TABULARIUM_REPO=a/b tabularium last clochette 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(cat err)" = 'tabularium: not in a git checkout' ]
  '';

  store_key_notify_test = mk "store-key-notify-test" ''
    # notify --test with an explicit file computes no key: a remote that gives none does not stop it
    git remote add origin 'https://h.example/o/we b'
    echo '{"channels":[{"name":"m","type":"mail","to":["a@example.org"],"from":"t@example.org"}]}' >$TMPDIR/notify.json
    rc=0
    TABULARIUM_NOTIFY=$TMPDIR/notify.json tabularium notify --test m >out 2>err || rc=$?
    [ "$rc" = 0 ]
    grep -Eq '^m +mail +delivered$' out
    [ ! -s err ]
    [ ! -e "$TABULARIUM_STORE" ]
    # without the file, the key is needed
    rc=0
    tabularium notify --test m >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(cat err)" = 'tabularium: the origin remote gives no usable key, set TABULARIUM_REPO' ]
  '';

  store_key_freshness = mk "store-key-freshness" ''
    git remote add origin git@github.com:o/web.git
    lock nixpkgs aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1000000 nixos-unstable
    git add flake.lock && git commit -qm lock
    tabularium freshness >out
    f=$(find "$TABULARIUM_STORE/github.com+o+web/freshness" -name '*.json')
    [ "$(jq -r .predicate.repository "$f")" = github.com/o/web ]
  '';

  store_key_cve = mk "store-key-cve" ''
    export FAKE_VULNX=$TMPDIR/vulnx FAKE_NIX_TOPLEVELS=$TMPDIR/top FAKE_NIX_IMPORTANT=$TMPDIR/imp
    export FAKE_NIX_EXPOSURE=$TMPDIR/exposure FAKE_NIX_CLOSURE=$TMPDIR/closure
    mkdir -p $FAKE_VULNX $FAKE_NIX_TOPLEVELS $FAKE_NIX_IMPORTANT $FAKE_NIX_EXPOSURE $FAKE_NIX_CLOSURE
    git remote add origin git@github.com:o/web.git
    lock nixpkgs aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1000000 nixos-unstable
    git add flake.lock && git commit -qm lock
    tabularium record clochette --no-sbom -- true
    git commit -q --allow-empty -m next
    echo /nix/store/22222222222222222222222222222222-nixos-system-clochette >$FAKE_NIX_TOPLEVELS/"$(git rev-parse main)"
    tabularium cve clochette --no-build >out 2>err
    f=$(find "$TABULARIUM_STORE/github.com+o+web/cve/clochette" -name '*.json')
    [ "$(jq -r .predicate.repository "$f")" = github.com/o/web ]
  '';

  store_key_urgent = mkTest "store-key-urgent" ''
    ${prelude}
    git remote add origin git@github.com:o/web.git
    st=$TABULARIUM_STORE/github.com+o+web
    skitarii ${pkgs.lib.escapeShellArg deploy6}
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    run urgent
    [ $rc = 0 ]
    [ "$(jq -r .predicate.repository $st/urgency/20261109T120000Z.json)" = github.com/o/web ]
    [ ! -e $TABULARIUM_STORE/nixos ]
  '';

  store_key_except = mkTest "store-key-except" ''
    ${prelude}
    git remote add origin git@github.com:o/web.git
    st=$TABULARIUM_STORE/github.com+o+web
    skitarii ${pkgs.lib.escapeShellArg deploy6}
    tabularium except skitarii CVE-2026-1 --not-affected component_not_present >/dev/null
    jq -e '."@id" | test("/vex/github.com/o/web/skitarii$")' $st/vex/skitarii.openvex.json
  '';

  # The old directory (named after the checkout) while the key is another: every store command refuses, nothing is moved.
  store_key_old_store = mk "store-key-old-store" ''
    tabularium record clochette --no-sbom -- true
    [ -d "$TABULARIUM_STORE/nixos/deployments/clochette" ]
    git remote add origin git@github.com:o/web.git
    from=$TABULARIUM_STORE/nixos
    to=$TABULARIUM_STORE/github.com+o+web
    want=$(printf '%s\n' 'tabularium: the store of this repository moved' "  from: $from" "  to:   $to" "  run:  mv $from $to")
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ ! -s out ]
    [ "$(cat err)" = "$want" ]
    # the wrapped command of record is not run, nothing is recorded
    rc=0
    tabularium record clochette --no-sbom -- touch "$TMPDIR/ran" >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ ! -e "$TMPDIR/ran" ]
    [ "$(cat err)" = "$want" ]
    [ ! -e "$to" ]
    # every other store command, before its own usage checks
    for args in "freshness" "freshness extra" "sbom clochette" "cve clochette" "status" "urgent" "except clochette --list" "notify --test"; do
      rc=0
      tabularium $args >out 2>err || rc=$?
      [ "$rc" = 1 ]
      [ "$(head -n 1 err)" = 'tabularium: the store of this repository moved' ]
    done
    # a notify --test with an explicit file reads nothing of the store
    echo '{"channels":[{"name":"m","type":"mail","to":["a@example.org"],"from":"t@example.org"}]}' >$TMPDIR/notify.json
    TABULARIUM_NOTIFY=$TMPDIR/notify.json tabularium notify --test m >out 2>err
    grep -Eq '^m +mail +delivered$' out
    # usage errors of the dispatch stay usage errors
    rc=0
    tabularium bogus >out 2>err || rc=$?
    [ "$rc" = 64 ]
    rc=0
    tabularium >out 2>err || rc=$?
    [ "$rc" = 64 ]
    # the site reads the whole root: not refused (tabularium-web is not in this test's PATH)
    tabularium web --out "$TMPDIR/site" >out 2>err || true
    absent moved err
    # after the printed mv: it works
    mv "$from" "$to"
    tabularium last clochette | grep -q "$(git rev-parse HEAD)"
    rc=0
    tabularium freshness extra >out 2>err || rc=$?
    [ "$rc" = 64 ]
  '';

  store_key_old_store_both = mk "store-key-old-store-both" ''
    tabularium record clochette --no-sbom -- true
    git remote add origin git@github.com:o/web.git
    # the new directory exists beside the old one
    mkdir -p "$TABULARIUM_STORE/github.com+o+web/deployments"
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    from=$TABULARIUM_STORE/nixos
    to=$TABULARIUM_STORE/github.com+o+web
    want=$(printf '%s\n' 'tabularium: the store of this repository moved' "  from: $from" "  to:   $to" '  merge the first into the second by hand, then remove it')
    [ "$(cat err)" = "$want" ]
  '';

  store_key_old_store_quoted = mk "store-key-old-store-quoted" ''
    export TABULARIUM_STORE="$TMPDIR/my store"
    tabularium record clochette --no-sbom -- true
    git remote add origin git@github.com:o/web.git
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(sed -n 2p err)" = "  from: $TABULARIUM_STORE/nixos" ]
    [ "$(sed -n 4p err)" = "  run:  mv '$TABULARIUM_STORE/nixos' '$TABULARIUM_STORE/github.com+o+web'" ]
    # the printed command does what it says
    eval "$(sed -n 4p err | sed 's/^  run:  //')"
    tabularium last clochette | grep -q "$(git rev-parse HEAD)"
  '';

  store_key_old_store_none = mk "store-key-old-store-none" ''
    git remote add origin git@github.com:o/web.git
    # another repository of the same directory name: its commit is unknown here
    mkdir -p "$TABULARIUM_STORE/nixos/deployments/clochette"
    jq -n '{predicate: {gitCommit: "0000000000000000000000000000000000000000"}}' >"$TABULARIUM_STORE/nixos/deployments/clochette/20261101T000000Z.json"
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(cat err)" = 'tabularium: no deployment recorded for clochette' ]
    # not a record: no JSON, no commit, a commit that is not 40 hex, not an object
    for body in '{' '{"predicate":{}}' '{"predicate":{"gitCommit":"abc"}}' '{"predicate":{"gitCommit":["x"]}}' '[1]' 'null'; do
      printf '%s' "$body" >"$TABULARIUM_STORE/nixos/deployments/clochette/20261101T000000Z.json"
      rc=0
      tabularium last clochette >out 2>err || rc=$?
      [ "$rc" = 1 ]
      [ "$(cat err)" = 'tabularium: no deployment recorded for clochette' ]
    done
    # no deployments at all
    rm -rf "$TABULARIUM_STORE/nixos/deployments"
    mkdir -p "$TABULARIUM_STORE/nixos/cve"
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(cat err)" = 'tabularium: no deployment recorded for clochette' ]
    # the command went on: a record under the new key works
    tabularium record clochette --no-sbom -- true
    [ -d "$TABULARIUM_STORE/github.com+o+web/deployments/clochette" ]
  '';

  store_key_old_store_samekey = mk "store-key-old-store-samekey" ''
    # no remote: the key is the directory name, there is no old store
    tabularium record clochette --no-sbom -- true
    tabularium last clochette | grep -q "$(git rev-parse HEAD)"
  '';

  store_key_old_store_worktree = mk "store-key-old-store-worktree" ''
    tabularium record clochette --no-sbom -- true
    git worktree add -q ../wt
    mkdir -p "$TABULARIUM_STORE/wt"
    cp -r "$TABULARIUM_STORE/nixos/deployments" "$TABULARIUM_STORE/wt/deployments"
    cd ../wt
    # no origin: the key is the main checkout's (nixos), the old directory is the worktree's name
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(sed -n 2p err)" = "  from: $TABULARIUM_STORE/wt" ]
    [ "$(sed -n 3p err)" = "  to:   $TABULARIUM_STORE/nixos" ]
  '';

  # A linked worktree of a clone with origin: the old directory is the main checkout's name.
  store_key_old_store_worktree_main = mk "store-key-old-store-worktree-main" ''
    tabularium record clochette --no-sbom -- true
    git remote add origin git@github.com:o/web.git
    git worktree add -q ../wt
    cd ../wt
    from=$TABULARIUM_STORE/nixos
    to=$TABULARIUM_STORE/github.com+o+web
    want=$(printf '%s\n' 'tabularium: the store of this repository moved' "  from: $from" "  to:   $to" "  run:  mv $from $to")
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(cat err)" = "$want" ]
    rc=0
    tabularium record clochette --no-sbom -- touch "$TMPDIR/ran" >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ ! -e "$TMPDIR/ran" ]
    [ "$(cat err)" = "$want" ]
    [ ! -e "$to" ]
  '';

  # A newest file that is not a record does not hide the old store; an unreadable subdirectory neither.
  store_key_old_store_stray = mk "store-key-old-store-stray" ''
    tabularium record clochette --no-sbom -- true
    git remote add origin git@github.com:o/web.git
    printf '{' >"$TABULARIUM_STORE/nixos/deployments/clochette/zzz.json"
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    [ "$rc" = 1 ]
    [ "$(head -n 1 err)" = 'tabularium: the store of this repository moved' ]
    rm "$TABULARIUM_STORE/nixos/deployments/clochette/zzz.json"
    mkdir "$TABULARIUM_STORE/nixos/deployments/locked"
    chmod 000 "$TABULARIUM_STORE/nixos/deployments/locked"
    rc=0
    tabularium last clochette >out 2>err || rc=$?
    chmod 755 "$TABULARIUM_STORE/nixos/deployments/locked"
    [ "$rc" = 1 ]
    [ "$(head -n 1 err)" = 'tabularium: the store of this repository moved' ]
  '';
}
