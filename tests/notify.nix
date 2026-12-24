# tabularium notify: the file that declares the channels, their delivery, and `notify --test`.
{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  mkNotify = name: script:
    mkTest name ''
      st=$TABULARIUM_STORE/nixos
      testpayload='{"source":"tabularium","detail":"none","text":"tabularium: test message","test":true}'
      # cfg <json>: the notify.json of the store.
      cfg() { mkdir -p $st; printf '%s' "$1" >$st/notify.json; }
      # run <args>: stdout, stderr and the exit code ($rc) of tabularium.
      run() {
        rc=0
        tabularium "$@" >stdout 2>stderr || rc=$?
        cat stdout stderr
      }
      # nothing_sent: no webhook, no mail, no command run.
      nothing_sent() {
        local f
        for f in webhook.urls sendmail.log hook.in; do
          if [ -e $TMPDIR/$f ]; then echo "unexpected $f" >&2; exit 1; fi
        done
      }
      hook=$TMPDIR/hook.sh
      printf '#!${pkgs.runtimeShell}\ncat >$TMPDIR/hook.in\n' >$hook
      chmod +x $hook
      ${script}
    '';
  allThree = ''
    cfg '{"channels":[
      {"name":"me","type":"mail","to":["owner@example.org","ops@example.org"],"from":"tabularium@example.org"},
      {"name":"team","type":"webhook","url":"https://hooks.example.org/secret-token-1234"},
      {"name":"hook","type":"command","command":["'$hook'"]}]}'
  '';
in {
  notify_usage = mkNotify "notify-usage" ''
    for args in "" "--test a b" "--bogus" "--test --x" "a"; do
      run notify $args
      [ $rc = 64 ]
    done
  '';

  notify_no_file = mkNotify "notify-no-file" ''
    run notify --test
    [ $rc = 1 ]
    grep -q "^tabularium: notify: $st/notify.json: ." stderr
    nothing_sent
  '';

  notify_invalid = mkNotify "notify-invalid" ''
    refused() {
      cfg "$1"
      run notify --test
      [ $rc = 1 ]
      grep -q '^tabularium: notify: .*: .' stderr
      nothing_sent
    }
    refused 'not json'
    refused ""
    refused '{} {}'
    refused '{"channels":[]} {"channels":[]}'
    refused '{"channels":[{"name":"a","type":"command","command":["x\u0000y"]}]}'
    refused '{"channels":[{"name":"a","type":"command","command":["x\ny"]}]}'
    refused '{"channels":{}}'
    refused '{"channels":[],"extra":1}'
    refused '{"channels":[{"type":"command","command":["x"]}]}'
    refused '{"channels":[{"name":"a","type":"command","command":["x"]},{"name":"a","type":"command","command":["x"]}]}'
    refused '{"channels":[{"name":".x","type":"command","command":["x"]}]}'
    refused '{"channels":[{"name":"a/b","type":"command","command":["x"]}]}'
    refused '{"channels":[{"name":"a","type":"sms"}]}'
    refused '{"channels":[{"name":"a","type":"command","command":["x"],"detail":"some"}]}'
    refused '{"channels":[{"name":"a","type":"mail","to":[]}]}'
    refused '{"channels":[{"name":"a","type":"mail","to":["a@b, c@d"]}]}'
    refused '{"channels":[{"name":"a","type":"mail","to":["a@b\nBcc: x"]}]}'
    refused '{"channels":[{"name":"a","type":"mail","to":["a@b"],"from":"x y"}]}'
    refused '{"channels":[{"name":"a","type":"webhook","url":"https://h.example.org/x","urlFile":"/f"}]}'
    refused '{"channels":[{"name":"a","type":"webhook"}]}'
    refused '{"channels":[{"name":"a","type":"webhook","url":"file:///etc/passwd"}]}'
    refused '{"channels":[{"name":"a","type":"webhook","url":"https://h.example.org/a\"b"}]}'
    refused '{"channels":[{"name":"a","type":"webhook","url":"https://h.example.org/a b"}]}'
    refused '{"channels":[{"name":"a","type":"webhook","url":"https://h.example.org/a\\b"}]}'
    refused '{"channels":[{"name":"a","type":"command","command":[]}]}'
    refused '{"channels":[{"name":"a","type":"command","command":"sh -c x"}]}'
    refused '{"channels":[{"name":"a","type":"command","command":["x"],"colour":"red"}]}'
    # the reason names the channel, never the URL
    refused '{"channels":[{"name":"team","type":"webhook","url":"https://h.example.org/secret-token-1234","urlFile":"/f"}]}'
    grep -q 'channel team' stderr
    absent secret-token stderr
    # an empty list is valid and sends nothing
    cfg '{"channels":[]}'
    run notify --test
    [ $rc = 0 ]
    nothing_sent
  '';

  notify_env_path = mkNotify "notify-env-path" ''
    cfg '{"channels":[]}'
    printf '%s' '{"channels":[{"name":"hook","type":"command","command":["'$hook'"]}]}' >$TMPDIR/n.json
    TABULARIUM_NOTIFY=$TMPDIR/n.json run notify --test
    [ $rc = 0 ]
    grep -Eq '^hook +command +delivered$' stdout
    [ "$(jq -c . $TMPDIR/hook.in)" = "$testpayload" ]
    TABULARIUM_NOTIFY=$TMPDIR/absent.json run notify --test
    [ $rc = 1 ]
    grep -q "^tabularium: notify: $TMPDIR/absent.json:" stderr
  '';

  notify_test_all = mkNotify "notify-test-all" ''
    ${allThree}
    run notify --test
    [ $rc = 0 ]
    grep -Eq '^me +mail +delivered$' stdout
    grep -Eq '^team +webhook +delivered$' stdout
    grep -Eq '^hook +command +delivered$' stdout
    # columns aligned: every line has its type at the same offset
    [ "$(sed -n 1p stdout | grep -bo mail | cut -d: -f1)" = "$(sed -n 2p stdout | grep -bo webhook | cut -d: -f1)" ]
    grep -q '^args: -t -i$' $TMPDIR/sendmail.log
    grep -q '^To: owner@example.org, ops@example.org$' $TMPDIR/sendmail.log
    grep -q '^From: tabularium@example.org$' $TMPDIR/sendmail.log
    grep -q '^Subject: tabularium: test message$' $TMPDIR/sendmail.log
    grep -q '^MIME-Version: 1.0$' $TMPDIR/sendmail.log
    grep -q '^Content-Type: text/plain; charset=UTF-8$' $TMPDIR/sendmail.log
    grep -q '^tabularium: test message$' $TMPDIR/sendmail.log
    [ "$(jq -c . $TMPDIR/webhook.body)" = "$testpayload" ]
    [ "$(jq -c . $TMPDIR/hook.in)" = "$testpayload" ]
    [ "$(cat $TMPDIR/webhook.urls)" = https://hooks.example.org/secret-token-1234 ]
    # no URL on stdout nor stderr; no seen state, nothing under notify/
    absent secret-token stdout
    absent secret-token stderr
    [ ! -e $st/notify ]
    [ "$(grep -rl secret-token $st)" = $st/notify.json ]
  '';

  notify_test_one = mkNotify "notify-test-one" ''
    ${allThree}
    run notify --test team
    [ $rc = 0 ]
    grep -Eq '^team +webhook +delivered$' stdout
    [ "$(wc -l <stdout)" = 1 ]
    [ -e $TMPDIR/webhook.urls ]
    if [ -e $TMPDIR/sendmail.log ] || [ -e $TMPDIR/hook.in ]; then exit 1; fi
    rm $TMPDIR/webhook.urls
    run notify --test nobody
    [ $rc = 1 ]
    nothing_sent
  '';

  notify_webhook_fail = mkNotify "notify-webhook-fail" ''
    ${allThree}
    echo 500 >$TMPDIR/webhook.status
    run notify --test team
    [ $rc = 12 ]
    grep -Eq '^team +webhook +failed \(HTTP 500\)$' stdout
    absent secret-token stdout
    absent secret-token stderr
    echo 301 >$TMPDIR/webhook.status
    run notify --test team
    [ $rc = 12 ]
    grep -q 'failed (HTTP 301)' stdout
    rm $TMPDIR/webhook.status
    touch $TMPDIR/webhook.fail
    run notify --test team
    [ $rc = 12 ]
    grep -Eq '^team +webhook +failed \(no answer\)$' stdout
    absent secret-token stdout
    absent secret-token stderr
  '';

  notify_urlfile = mkNotify "notify-urlfile" ''
    printf 'https://hooks.example.org/secret-token-5678\nsecond line\n' >$TMPDIR/url
    cfg '{"channels":[{"name":"team","type":"webhook","urlFile":"'$TMPDIR'/url"}]}'
    run notify --test
    [ $rc = 0 ]
    [ "$(cat $TMPDIR/webhook.urls)" = https://hooks.example.org/secret-token-5678 ]
    absent secret-token stdout
    absent secret-token stderr
    rm $TMPDIR/webhook.urls
    : >$TMPDIR/url
    run notify --test
    [ $rc = 12 ]
    grep -Eq '^team +webhook +failed \(url unreadable\)$' stdout
    printf 'https://hooks.example.org/secret-token a\n' >$TMPDIR/url
    run notify --test
    [ $rc = 12 ]
    grep -Eq '^team +webhook +failed \(url unreadable\)$' stdout
    absent secret-token stdout
    [ ! -e $TMPDIR/webhook.urls ]
    rm $TMPDIR/url
    run notify --test
    [ $rc = 12 ]
    grep -Eq '^team +webhook +failed \(url unreadable\)$' stdout
    [ ! -e $TMPDIR/webhook.urls ]
  '';

  notify_mail_fail = mkNotify "notify-mail-fail" ''
    ${allThree}
    touch $TMPDIR/sendmail.fail
    run notify --test me
    [ $rc = 12 ]
    grep -Eq '^me +mail +failed \(exit 75\)$' stdout
    rm $TMPDIR/sendmail.fail
    # a PATH without sendmail
    rc=0
    PATH=$(dirname "$(command -v tabularium)") tabularium notify --test me >stdout 2>stderr || rc=$?
    cat stdout stderr
    [ $rc = 12 ]
    grep -Eq '^me +mail +failed \(sendmail not found\)$' stdout
  '';

  notify_command = mkNotify "notify-command" ''
    printf '#!${pkgs.runtimeShell}\nexit 3\n' >$TMPDIR/fail.sh
    printf '#!${pkgs.runtimeShell}\nexit 0\n' >$TMPDIR/deaf.sh
    chmod +x $TMPDIR/fail.sh $TMPDIR/deaf.sh
    cfg '{"channels":[{"name":"c","type":"command","command":["'$TMPDIR'/fail.sh"]}]}'
    run notify --test
    [ $rc = 12 ]
    grep -Eq '^c +command +failed \(exit 3\)$' stdout
    # exits 0 without reading stdin: delivered, tabularium not killed
    cfg '{"channels":[{"name":"c","type":"command","command":["'$TMPDIR'/deaf.sh"]}]}'
    run notify --test
    [ $rc = 0 ]
    grep -Eq '^c +command +delivered$' stdout
    # no shell: an argument with metacharacters stays one argument
    printf '#!${pkgs.runtimeShell}\nprintf "%%s|" "$@" >$TMPDIR/hook.args\n' >$TMPDIR/args.sh
    chmod +x $TMPDIR/args.sh
    cfg '{"channels":[{"name":"c","type":"command","command":["'$TMPDIR'/args.sh","a b","$(touch '$TMPDIR'/pwned)",";x"]}]}'
    run notify --test
    [ $rc = 0 ]
    [ "$(cat $TMPDIR/hook.args)" = 'a b|$(touch '$TMPDIR'/pwned)|;x|' ]
    [ ! -e $TMPDIR/pwned ]
    # a command that does not end in time
    cfg '{"channels":[{"name":"c","type":"command","command":["sleep","100"]}]}'
    TABULARIUM_NOTIFY_TIMEOUT=1 run notify --test
    [ $rc = 12 ]
    grep -Eq '^c +command +failed \(timeout\)$' stdout
  '';

  notify_one_fails = mkNotify "notify-one-fails" ''
    ${allThree}
    touch $TMPDIR/sendmail.fail
    run notify --test
    [ $rc = 12 ]
    grep -Eq '^me +mail +failed \(exit 75\)$' stdout
    grep -Eq '^team +webhook +delivered$' stdout
    grep -Eq '^hook +command +delivered$' stdout
    [ -e $TMPDIR/hook.in ]
  '';
}
