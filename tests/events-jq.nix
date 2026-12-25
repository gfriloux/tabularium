# src/jq/events.jq alone: events between an urgency export and a seen state.
{pkgs}: let
  # An entry of an export; `extra` overrides or adds fields.
  ent = id: package: extra:
    {
      inherit id package;
      version = "1";
      severity = "9.8";
      tier = "solid";
      action = "update";
      via = [];
    }
    // extra;
  img = id: package: container: extra: ent id package ({image = container;} // extra);
  # One host of the predicate; `over` overrides fields.
  host = over:
    {
      coverage = "covered";
      unknown = [];
      degraded = [];
      urgent = [];
      exploitedNoFix = [];
      severeNotExposed = [];
      severeNoImageFix = [];
      excepted = [];
      exceptions = {unreadable = false;};
    }
    // over;
  # A predicate: `kev` says whether the catalogue was there.
  pred = kev: hosts: {
    repository = "nixos";
    generatedAt = "2026-12-24T10:00:00Z";
    rule = {
      kev =
        if kev
        then {catalogVersion = "1";}
        else null;
    };
    inherit hosts;
  };
  # Runs `filter` (events.jq and urgency.jq included) on `inputs`, an attrset of JSON values; it must print true.
  check = name: inputs: filter:
    pkgs.runCommand "tabularium-${name}" {
      nativeBuildInputs = [pkgs.jq];
      json = builtins.toJSON inputs;
      inherit filter;
    } ''
      printf '%s\n' "$json" >input.json
      jq -L ${../src/jq} "include \"urgency\"; include \"events\"; $filter" input.json >result
      jq -e . result >/dev/null || { cat result >&2; exit 1; }
      touch $out
    '';
  one = urgent: exploited:
    pred true {
      skitarii = host {
        inherit urgent;
        exploitedNoFix = exploited;
      };
    };
  a1 = ent "CVE-2026-1" "openssl" {};
  a2 = ent "CVE-2026-2" "curl" {
    severity = "9";
    action = "deploy";
    tier = "patch";
  };
  x1 = img "CVE-2026-24" "libk" "web" {severity = "8.8";};
  x2 = img "CVE-2026-24" "libk-common" "web" {severity = "8.8";};
  seenA = ''seen(null; .a; "a.json")'';
in {
  null_state = check "events-null-state" {a = one [a1] [x1];} ''
    .a as $a | (events(null; $a) | length) == 2
    and seen(null; $a; "a.json") == {export: "a.json", generatedAt: "2026-12-24T10:00:00Z", kev: true,
      hosts: {skitarii: {urgent: [["CVE-2026-1", null, "openssl"]], exploited: [["CVE-2026-24", "web", null]], expired: [], unknown: null}}}'';
  same = check "events-same" {a = one [a1] [x1];} ''.a as $a | events(seen(null; $a; "a.json"); $a) == []'';
  new_urgent =
    check "events-new-urgent" {
      a = one [a1] [];
      b = one [a1 a2] [];
    } ''
      events(${seenA}; .b) == [{host: "skitarii", kind: "urgent", id: "CVE-2026-2", image: null, packages: ["curl"],
                                severity: "9", action: "deploy", tier: "patch"}]'';
  image_packages =
    check "events-image-packages" {
      a = one [] [];
      b = one [] [x1 x2];
    } ''
      events(${seenA}; .b) as $e | ($e | length) == 1 and $e[0].packages == ["libk", "libk-common"] and $e[0].kind == "exploited"
      and seen(null; .b; "b.json").hosts.skitarii.exploited == [["CVE-2026-24", "web", null]]'';
  version_bump =
    check "events-version-bump" {
      a = one [a1] [x1];
      b = one [(a1 // {version = "2";})] [(x1 // {version = "9";})];
    } ''
      events(${seenA}; .b) == []'';
  resolved =
    check "events-resolved" {
      a = one [a1 a2] [x1];
      b = one [a2] [];
    } ''
      events(${seenA}; .b) as $e | $e == [{host: "skitarii", kind: "resolved", list: "urgent", id: "CVE-2026-1", image: null, packages: ["openssl"], severity: null},
        {host: "skitarii", kind: "resolved", list: "exploitedNoFix", id: "CVE-2026-24", image: "web", packages: [], severity: null}]
      and ($e | worse) == []'';
  expired_other_list =
    check "events-expired-other-list" {
      a = pred true {skitarii = host {severeNoImageFix = [(img "CVE-2026-22" "curl" "web" {})];};};
      b = pred true {skitarii = host {severeNoImageFix = [(img "CVE-2026-22" "curl" "web" {exceptionExpired = "2027-01-15";})];};};
    } ''
      events(${seenA}; .b) as $e
      | ($e | length) == 1 and $e[0].kind == "expired" and $e[0].list == "severeNoImageFix" and $e[0].date == "2027-01-15"
        and $e[0].packages == ["curl"] and $e[0].image == "web"
        and events(seen(${seenA}; .b; "b.json"); .b) == []'';
  expired_urgent =
    check "events-expired-urgent" {
      a = one [] [];
      b = one [(ent "CVE-2026-1" "openssl" {exceptionExpired = "2027-01-15";})] [];
    } ''
      events(${seenA}; .b) as $e | ($e | length) == 1 and $e[0].kind == "urgent" and $e[0].expired == "2027-01-15"'';
  stale_then_covered =
    check "events-stale-then-covered" {
      a = one [(ent "CVE-2026-A" "openssl" {})] [];
      b = pred true {skitarii = host {coverage = "stale";};};
      c = one [(ent "CVE-2026-A" "openssl" {}) (ent "CVE-2026-B" "curl" {})] [];
    } ''
      events(${seenA}; .b) as $e | seen(${seenA}; .b; "b.json") as $sb
      | $e == [{host: "skitarii", kind: "unknown", why: "stale"}]
      and $sb.hosts.skitarii == {urgent: [["CVE-2026-A", null, "openssl"]], exploited: [], expired: [], unknown: "stale"}
      and (events($sb; .c) | map(select(.kind == "urgent") | .id)) == ["CVE-2026-B"]
      and (events($sb; .c) | length) == 1
      and seen($sb; .c; "c.json").hosts.skitarii.unknown == null'';
  unknown_once =
    check "events-unknown-once" {
      a = pred true {skitarii = host {coverage = "stale";};};
      b = pred true {skitarii = host {coverage = "not scanned";};};
    } ''
      events(null; .a) as $e1 | seen(null; .a; "a.json") as $s1
      | events($s1; .a) as $e2 | seen($s1; .a; "a2.json") as $s2
      | events($s2; .b) as $e3
      | ($e1 + $e2 + $e3 | length) == 1 and $e1[0].why == "stale" and seen($s2; .b; "b.json").hosts.skitarii.unknown == "not scanned"'';
  covered_unknown =
    check "events-covered-unknown" {
      a = one [] [];
      b = pred true {
        skitarii = host {
          unknown = ["update"];
          urgent = [a1];
        };
      };
    } ''
      events(${seenA}; .b) | map(.kind) == ["unknown", "urgent"] and .[0].why == "comparison unknown"'';
  # A comparison unknown resolves nothing and drops no key; new keys are still announced and kept.
  covered_unknown_keeps = let
    u11 = ent "CVE-2026-11" "openssl" {};
    u12 = ent "CVE-2026-12" "zlib" {};
    u13 = ent "CVE-2026-13" "curl" {};
  in
    check "events-covered-unknown-keeps" {
      a = one [u11 u12] [x1];
      b = pred true {
        skitarii = host {
          unknown = ["update"];
          urgent = [u11 u13];
        };
      };
      c = one [u11 u13] [x1];
    } ''
      ${seenA} as $sa | events($sa; .b) as $eb | seen($sa; .b; "b.json") as $sb
      | events($sb; .c) as $ec | seen($sb; .c; "c.json") as $sc
      | ($eb | map([.kind, .id // .why])) == [["unknown", "comparison unknown"], ["urgent", "CVE-2026-13"]]
      and $sb.hosts.skitarii.urgent == [["CVE-2026-11", null, "openssl"], ["CVE-2026-12", null, "zlib"], ["CVE-2026-13", null, "curl"]]
      and $sb.hosts.skitarii.exploited == [["CVE-2026-24", "web", null]]
      and $sb.hosts.skitarii.unknown == "comparison unknown"
      and ($ec | map([.kind, .list, .id])) == [["resolved", "urgent", "CVE-2026-12"]]
      and $sc.hosts.skitarii.urgent == [["CVE-2026-11", null, "openssl"], ["CVE-2026-13", null, "curl"]]'';
  # `urgent <host>`: only that host's entry and `kev` move; without a usable state, the whole one.
  seen_one_host =
    check "events-seen-one-host" {
      a = pred true {
        skitarii = host {urgent = [a1];};
        cache = host {};
      };
      b = pred false {
        skitarii = host {};
        cache = host {urgent = [a2];};
      };
    } ''
      ${seenA} as $sa | seen_host($sa; .b; "b.json"; "skitarii") as $s
      | $s.hosts.cache == $sa.hosts.cache and $s.generatedAt == $sa.generatedAt and $s.export == "a.json" and $s.kev == false
      and $s.hosts.skitarii == seen($sa; .b; "b.json").hosts.skitarii
      and seen_host(null; .b; "b.json"; "skitarii") == seen(null; .b; "b.json")
      and seen_host("x"; .b; "b.json"; "skitarii") == seen(null; .b; "b.json")'';
  no_kev =
    check "events-no-kev" {
      a = one [a1] [x1];
      b = pred false {skitarii = host {};};
      c = one [a1] [x1];
    } ''
      seen(null; .a; "a.json") as $s | events($s; .b) as $e | seen($s; .b; "b.json") as $sb
      | $e == [{host: null, kind: "unknown", why: "no KEV catalogue"}]
      and $sb.kev == false and $sb.hosts.skitarii.urgent == $s.hosts.skitarii.urgent and $sb.hosts.skitarii.exploited == $s.hosts.skitarii.exploited
      and events($sb; .c) == [] and events($sb; .b) == []'';
  host_gone =
    check "events-host-gone" {
      a = pred true {
        skitarii = host {urgent = [a1];};
        cache = host {};
      };
      b = pred true {cache = host {};};
    } ''
      events(${seenA}; .b) == [] and (seen(${seenA}; .b; "b.json").hosts | keys) == ["cache"]'';
  old_export =
    check "events-old-export" {
      a = pred true {
        skitarii = {
          coverage = "covered";
          unknown = [];
          urgent = [a1];
        };
      };
    } ''
      events(null; .a) as $e | ($e | length) == 1 and seen(null; .a; "a.json").hosts.skitarii.exploited == []'';
  bad_state =
    check "events-bad-state" {
      a = one [a1] [x1];
      b = pred true {skitarii = host {coverage = "stale";};};
    } ''
      .a as $a | .b as $b | events(null; $a) as $e
      | events("x"; $a) == $e and events([]; $a) == $e and events({}; $a) == $e
      and ([("x", [], {}, null) | state_ok] == [false, false, false, false])
      and ([{generatedAt: "t", hosts: {skitarii: "x"}}, {generatedAt: "t", hosts: {skitarii: {urgent: "x", exploited: 3, unknown: 4}}},
            {generatedAt: "t", hosts: {skitarii: {urgent: [1, "y"], exploited: [null], expired: {}}}}]
           | all(.[]; events(.; $a) == $e and seen(.; $a; "a.json") == seen(null; $a; "a.json")))
      and ([{generatedAt: "t", hosts: {skitarii: "x"}}, {generatedAt: "t", hosts: {skitarii: {urgent: [1, "y"], exploited: "z", unknown: 4}}}]
           | all(.[]; seen(.; $b; "b.json").hosts.skitarii == {urgent: [], exploited: [], expired: [], unknown: "stale"}))'';
  order =
    check "events-order" {
      a =
        (pred true {
          b = host {coverage = "stale";};
          a = host {coverage = "stale";};
        })
        // {rule = {kev = null;};};
      c = pred true {
        a = host {
          urgent = [(ent "CVE-2026-3" "p" {severity = "9";}) (ent "CVE-2026-4" "p" {severity = "10";}) (ent "CVE-2026-5" "p" {severity = "9.8";})];
          exploitedNoFix = [x1];
          severeNoImageFix = [(img "CVE-2026-22" "curl" "web" {exceptionExpired = "2027-01-15";})];
        };
        b = host {
          coverage = "stale";
          urgent = [a1];
        };
      };
      f = pred true {
        a = host {
          exceptions = {unreadable = true;};
          urgent = [a1];
          exploitedNoFix = [(img "CVE-2026-30" "libk" "cache" {})];
          severeNotExposed = [(ent "CVE-2026-31" "curl" {exceptionExpired = "2027-02-01";})];
        };
      };
    } ''
      (events(null; .a) | map([.host, .kind, .why]))
        == [[null, "unknown", "no KEV catalogue"], ["a", "unknown", "stale"], ["b", "unknown", "stale"]]
      and (events(null; .c) | map([.host, .kind, .id // .why]))
        == [["a", "urgent", "CVE-2026-4"], ["a", "urgent", "CVE-2026-5"], ["a", "urgent", "CVE-2026-3"], ["a", "exploited", "CVE-2026-24"], ["a", "expired", "CVE-2026-22"], ["b", "unknown", "stale"]]
      and (events(seen(null; .c; "c.json"); .f) | map(.kind)) == ["unknown", "urgent", "exploited", "expired", "resolved", "resolved", "resolved", "resolved"]'';
  lines =
    check "events-lines" {
      state = {
        generatedAt = "2026-12-20T16:33:00Z";
        hosts = {};
      };
      events = [
        {
          host = "alpha";
          kind = "resolved";
          list = "urgent";
          id = "CVE-2026-1";
          image = null;
          packages = ["openssl"];
          severity = null;
        }
        {
          host = "alpha";
          kind = "resolved";
          list = "exploitedNoFix";
          id = "CVE-2026-24";
          image = "web";
          packages = [];
          severity = null;
        }
        {
          host = "beta";
          kind = "unknown";
          why = "stale";
        }
        {
          host = "skitarii";
          kind = "urgent";
          id = "CVE-2026-1";
          image = null;
          packages = ["openssl"];
          severity = "9.8";
          action = "deploy";
          tier = "solid";
        }
        {
          host = "skitarii";
          kind = "urgent";
          id = "CVE-2026-2";
          image = null;
          packages = ["zlib"];
          severity = "9.6";
          action = "update";
          tier = "solid";
          expired = "2027-01-15";
        }
        {
          host = "skitarii";
          kind = "exploited";
          id = "CVE-2026-24";
          image = "web";
          packages = ["libk" "libk-common"];
          severity = "8.8";
        }
        {
          host = "skitarii";
          kind = "expired";
          id = "CVE-2026-22";
          image = "web";
          packages = ["curl"];
          severity = "9.3";
          list = "severeNoImageFix";
          date = "2027-01-15";
        }
        {
          host = null;
          kind = "unknown";
          why = "no KEV catalogue";
        }
      ];
      want = [
        "since 2026-12-20 16:33:"
        "  alpha     - urgent     CVE-2026-1  openssl"
        "  alpha     - exploited  CVE-2026-24  web"
        "  beta      ? unknown    stale"
        "  skitarii  + urgent     9.8  CVE-2026-1  openssl  deploy"
        "  skitarii  + urgent     9.6  CVE-2026-2  zlib  update  exception expired 2027-01-15"
        "  skitarii  + exploited  8.8  CVE-2026-24  web: libk, libk-common"
        "  skitarii  + expired    CVE-2026-22  web: curl  (2027-01-15, severe, no image fix)"
        "  ? unknown    no KEV catalogue"
      ];
    } ''
      .state as $s | .events as $e
      | [since_lines($s; $e; "")] == .want
      and ([since_lines($s; $e; "beta")] == ["since 2026-12-20 16:33:", "  beta  ? unknown    stale", "  ? unknown    no KEV catalogue"])
      and ([since_lines($s; []; "")] == ["since 2026-12-20 16:33: no change"])
      and ([since_lines(null; $e; "")] == [])'';
  # The date of a state is text from a file: through `clean` on the terminal and in the payload.
  since_clean =
    check "events-since-clean" {
      state = {
        generatedAt = builtins.fromJSON ''"2026-12\n20T16\u001b33:00Z"'';
        hosts = {};
      };
      a = one [a1] [];
    } ''
      .state as $s
      | [since_lines($s; []; "")] == ["since 2026-12?20 16?33: no change"]
      and (payload($s; .a; "full") | .since == "2026-12?20T16?33:00Z"
           and (.text | split("\n")[0]) == "tabularium: nixos, since 2026-12?20 16?33:")'';
  payload_clean =
    check "events-payload-clean" {
      a = one [(ent "CVE-2026-1" "p" {action = "up\ndate";})] [];
    } ''
      payload(null; .a | .hosts |= with_entries(.key |= "sk\ni"); "full") as $p
      | $p.events[0].action == "up?date" and $p.events[0].host == "sk?i" and ($p.text | test("sk\ni") | not)
      and ($p.events[0] | has("expired") | not) and (payload(null; .a; "none") | keys == ["detail", "hosts", "source", "text"])'';
  host_unknown = check "host-unknown" {
    h = [(host {coverage = "stale";}) (host {unknown = ["deploy"];}) (host {exceptions = {unreadable = true;};}) (host {}) (host {} // {coverage = null;})];
  } ''.h | map(host_unknown) == ["stale", "comparison unknown", "exceptions unreadable", null, "unknown"]'';
}
