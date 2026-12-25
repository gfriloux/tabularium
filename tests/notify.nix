# tabularium notify: the file that declares the channels, their delivery, and `notify --test`.
{pkgs}: let
  inherit (import ./lib.nix {inherit pkgs;}) mkTest;
  inherit (import ./store-helpers.nix {inherit pkgs;}) S C fixed;
  prelude = import ./urgent-prelude.nix {inherit pkgs;};
  other = "/nix/store/00000000000000000000000000000001-nixos-system-clochette-26.11.20261020.02c087f";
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
  # mkUrgentNotify: mkNotify with the store fixtures of the urgent tests (severe_scan: one urgent CVE on skitarii).
  mkUrgentNotify = name: script:
    mkNotify name ''
      ${prelude}
      # team: a webhook channel (detail $1, default none); the body lands in $TMPDIR/webhook.body.
      team() { cfg '{"channels":[{"name":"team","type":"webhook","url":"https://hooks.example.org/secret-token-1234","detail":"'"''${1:-none}"'"}]}'; }
      # sent_clear: forgets what the fakes received.
      sent_clear() { rm -f $TMPDIR/webhook.body $TMPDIR/webhook.urls $TMPDIR/sendmail.log $TMPDIR/hook.in; }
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
    grep -q '^Content-Transfer-Encoding: 8bit$' $TMPDIR/sendmail.log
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

  # A command's stdout goes to stderr: the stdout of tabularium keeps its shape.
  notify_command_stdout = mkUrgentNotify "notify-command-stdout" ''
    printf '#!${pkgs.runtimeShell}\necho hello\n' >$TMPDIR/hello.sh
    chmod +x $TMPDIR/hello.sh
    cfg '{"channels":[{"name":"c","type":"command","command":["'$TMPDIR'/hello.sh"]}]}'
    run notify --test
    [ $rc = 0 ]
    absent hello stdout
    grep -Fxq hello stderr
    severe_scan 0
    run urgent --notify
    [ $rc = 10 ]
    absent hello stdout
    grep -Fxq hello stderr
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

  notify_urgent_no_flag = mkUrgentNotify "notify-urgent-no-flag" ''
    severe_scan 0
    team full
    run urgent
    [ $rc = 10 ]
    nothing_sent
    if [ -e $TMPDIR/webhook.body ] || [ -e $st/notify/team.json ]; then exit 1; fi
    cfg 'not json'
    TABULARIUM_NOW=20261109T120100Z run urgent
    [ $rc = 10 ]
    absent notify stderr
  '';

  notify_urgent_invalid = mkUrgentNotify "notify-urgent-invalid" ''
    severe_scan 0
    run urgent --notify
    [ $rc = 1 ]
    grep -q "^tabularium: notify: $st/notify.json: ." stderr
    cfg '{"channels":[{"name":"a","type":"sms"}]}'
    run urgent --notify
    [ $rc = 1 ]
    if [ -e $st/urgency ] || [ -e $st/notify ]; then exit 1; fi
    nothing_sent
  '';

  notify_urgent_none = mkUrgentNotify "notify-urgent-none" ''
    severe_scan 0
    team
    run urgent --notify
    [ $rc = 10 ]
    [ "$(jq -c . $TMPDIR/webhook.body)" = '{"source":"tabularium","detail":"none","text":"tabularium: news on 1 host. Run: tabularium urgent","hosts":1}' ]
    absent skitarii $TMPDIR/webhook.body
    absent CVE- $TMPDIR/webhook.body
    absent nixos $TMPDIR/webhook.body
    absent openssl $TMPDIR/webhook.body
    absent secret-token stdout
    absent secret-token stderr
    if grep -rq secret-token $st/notify; then exit 1; fi
  '';

  notify_urgent_full = mkUrgentNotify "notify-urgent-full" ''
    severe_scan 0
    team full
    run urgent --notify
    [ $rc = 10 ]
    jq -e '.detail == "full" and .repository == "nixos" and .since == null and .hosts == 1
      and (.events[0] | .host == "skitarii" and .kind == "urgent" and .id == "CVE-2026-1")' $TMPDIR/webhook.body
    jq -r .text $TMPDIR/webhook.body >text
    [ "$(head -n1 text)" = 'tabularium: nixos:' ]
    grep -Eq '^  skitarii  \+ urgent     9\.8  CVE-2026-1  openssl  ' text
    # a second run: the channel's state gives the date
    sent_clear
    cvex skitarii 20261108T102800Z "$main" ${S} "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"},${fixed "CVE-2026-2" "zlib" "9.6"}]')"
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    jq -e '.since == "2026-11-09T12:00:00Z" and (.events | map(.id) == ["CVE-2026-2"])' $TMPDIR/webhook.body
    [ "$(jq -r .text $TMPDIR/webhook.body | head -n1)" = 'tabularium: nixos, since 2026-11-09 12:00:' ]
  '';

  notify_urgent_mail = mkUrgentNotify "notify-urgent-mail" ''
    severe_scan 0
    cfg '{"channels":[{"name":"me","type":"mail","to":["owner@example.org"],"detail":"full"}]}'
    run urgent --notify
    [ $rc = 10 ]
    grep -Fxq 'Subject: tabularium: news on 1 host' $TMPDIR/sendmail.log
    [ "$(grep -c '^Subject:' $TMPDIR/sendmail.log)" = 1 ]
    grep -Eq '^  skitarii  \+ urgent     9\.8  CVE-2026-1  openssl' $TMPDIR/sendmail.log
    sent_clear
    cfg '{"channels":[{"name":"me2","type":"mail","to":["owner@example.org"]}]}'
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    grep -Fxq 'Subject: tabularium: news on 1 host' $TMPDIR/sendmail.log
    grep -Fxq 'tabularium: news on 1 host. Run: tabularium urgent' $TMPDIR/sendmail.log
    absent skitarii $TMPDIR/sendmail.log
    absent CVE- $TMPDIR/sendmail.log
  '';

  notify_urgent_clean = mkUrgentNotify "notify-urgent-clean" ''
    skitarii "$update0" "$(withfixed '[{"id":"CVE-2026-1","package":"open\nBcc: x@y","version":"1.0","severity":"9.8"}]')"
    kev $TMPDIR/kev.json CVE-2026-1
    export FAKE_KEV=$TMPDIR/kev.json
    cfg '{"channels":[{"name":"me","type":"mail","to":["owner@example.org"],"detail":"full"}]}'
    run urgent --notify
    [ $rc = 10 ]
    absent '^Bcc:' $TMPDIR/sendmail.log
    grep -q 'open?Bcc: x@y' $TMPDIR/sendmail.log
  '';

  notify_urgent_once = mkUrgentNotify "notify-urgent-once" ''
    severe_scan 0
    team full
    run urgent --notify
    [ -e $TMPDIR/webhook.body ]
    sent_clear
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    [ $rc = 10 ]
    nothing_sent
    if [ -e $TMPDIR/webhook.body ]; then exit 1; fi
    jq -e '.export == "20261109T120100Z.json"' $st/notify/team.json
  '';

  notify_urgent_retry = mkUrgentNotify "notify-urgent-retry" ''
    severe_scan 0
    team full
    echo 500 >$TMPDIR/webhook.status
    run urgent --notify
    [ $rc = 10 ]
    grep -Fxq 'tabularium: notify team failed (HTTP 500)' stderr
    absent secret-token stderr
    if [ -e $st/notify/team.json ]; then exit 1; fi
    echo 200 >$TMPDIR/webhook.status
    sent_clear
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    [ $rc = 10 ]
    jq -e '.events[0].id == "CVE-2026-1"' $TMPDIR/webhook.body
    jq -e '.export == "20261109T120100Z.json"' $st/notify/team.json
  '';

  # An expired exception and nothing else: no 10, no 11, so a failed delivery gives 12.
  notify_urgent_retry_twelve = mkUrgentNotify "notify-urgent-retry-twelve" ''
    severe_scan 0
    vex skitarii "[$(na CVE-2026-1 $P),$(later CVE-2026-4 $P 2026-11-01 'old word')]"
    team full
    echo 500 >$TMPDIR/webhook.status
    run urgent --notify
    [ $rc = 12 ]
    grep -Fxq 'tabularium: notify team failed (HTTP 500)' stderr
    if [ -e $st/notify/team.json ]; then exit 1; fi
    echo 200 >$TMPDIR/webhook.status
    sent_clear
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    [ $rc = 0 ]
    jq -e '(.events | length == 1) and .events[0].kind == "expired" and .events[0].id == "CVE-2026-4"' $TMPDIR/webhook.body
    jq -e '.export == "20261109T120100Z.json"' $st/notify/team.json
  '';

  notify_urgent_two_readers = mkUrgentNotify "notify-urgent-two-readers" ''
    severe_scan 0
    team full
    run urgent
    [ $rc = 10 ]
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    grep -Fxq 'since 2026-11-09 12:00: no change' stdout
    jq -e '.events | map(.id) | index("CVE-2026-1") != null' $TMPDIR/webhook.body
  '';

  notify_urgent_stale = mkUrgentNotify "notify-urgent-stale" ''
    severe_scan 0
    cfg '{"channels":[
      {"name":"team","type":"webhook","url":"https://hooks.example.org/secret-token-1234"},
      {"name":"full","type":"command","command":["'$hook'"],"detail":"full"}]}'
    run urgent --notify
    [ $rc = 10 ]
    sent_clear
    # a new deployment: the scan is of another toplevel, the host is stale
    rec skitarii 20261109T100000Z ${C} ${other}
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    jq -e '.hosts == 1 and .detail == "none"' $TMPDIR/webhook.body
    jq -e '.events | map(.kind) == ["unknown"]' $TMPDIR/hook.in
    sent_clear
    # scanned again: one more urgent CVE
    cvex skitarii 20261109T110000Z "$main" ${other} "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"},${fixed "CVE-2026-2" "zlib" "9.6"}]')"
    TABULARIUM_NOW=20261109T120200Z run urgent --notify
    [ "$(jq -c '.events | map([.kind, .id])' $TMPDIR/hook.in)" = '[["urgent","CVE-2026-2"]]' ]
  '';

  notify_urgent_host = mkUrgentNotify "notify-urgent-host" ''
    skitarii
    rec clochette 20261107T213427Z ${C} ${other}
    cvex clochette 20261108T102706Z "$main" ${other} "$update0" "$update0"
    kev $TMPDIR/kev.json CVE-2026-999
    export FAKE_KEV=$TMPDIR/kev.json
    team
    run urgent --notify
    [ $rc = 0 ]
    nothing_sent
    cvex skitarii 20261108T102800Z "$main" ${S} "$update0" "$(withfixed '[${fixed "CVE-2026-1" "openssl" "9.8"}]')"
    cvex clochette 20261108T102800Z "$main" ${other} "$update0" "$(withfixed '[${fixed "CVE-2026-2" "zlib" "9.1"}]')"
    TABULARIUM_NOW=20261109T120100Z run urgent skitarii --notify
    jq -e '.hosts == 2' $TMPDIR/webhook.body
    rm $st/notify/team.json $TMPDIR/webhook.body
    TABULARIUM_NOW=20261109T120200Z run urgent --notify skitarii
    jq -e '.hosts == 2' $TMPDIR/webhook.body
    run urgent a b --notify
    [ $rc = 64 ]
  '';

  notify_urgent_empty = mkUrgentNotify "notify-urgent-empty" ''
    severe_scan 0
    cfg '{"channels":[]}'
    run urgent
    [ $rc = 10 ]
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    [ $rc = 10 ]
    nothing_sent
  '';

  notify_urgent_same_second = mkUrgentNotify "notify-urgent-same-second" ''
    severe_scan 0
    team full
    run urgent --notify
    sum=$(cksum <$st/notify/team.json)
    sent_clear
    run urgent --notify
    [ $rc = 3 ]
    nothing_sent
    if [ -e $TMPDIR/webhook.body ]; then exit 1; fi
    [ "$(cksum <$st/notify/team.json)" = "$sum" ]
  '';

  notify_urgent_bad_state = mkUrgentNotify "notify-urgent-bad-state" ''
    severe_scan 0
    team full
    mkdir -p $st/notify
    echo 'not json' >$st/notify/team.json
    run urgent --notify
    jq -e '.events[0].id == "CVE-2026-1"' $TMPDIR/webhook.body
    jq -e '.hosts.skitarii' $st/notify/team.json
    echo '[]' >$st/notify/team.json
    sent_clear
    TABULARIUM_NOW=20261109T120100Z run urgent --notify
    jq -e '.events[0].id == "CVE-2026-1"' $TMPDIR/webhook.body
  '';

  notify_urgent_option = mkUrgentNotify "notify-urgent-option" ''
    severe_scan 0
    team
    for args in "--notfy" "skitarii --bogus" "--bogus skitarii" "-x"; do
      run urgent $args
      [ $rc = 64 ]
    done
    nothing_sent
  '';

  # The state cannot be written: a failed delivery for the channel, reported, exit 10 stays.
  notify_urgent_state_unwritable = mkUrgentNotify "notify-urgent-state-unwritable" ''
    severe_scan 0
    team
    mkdir -p $st/notify
    chmod 555 $st/notify
    run urgent --notify
    chmod 755 $st/notify
    [ $rc = 10 ]
    grep -Fxq 'tabularium: notify team failed (seen state not written)' stderr
    if [ -e $st/notify/team.json ]; then exit 1; fi
  '';
}
