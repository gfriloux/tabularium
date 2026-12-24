# The urgency rule alone: a status_input document in, the urgency predicate out.
{pkgs}: let
  dep = "/nix/store/dep";
  entry = id: package: severity: {
    inherit id package severity;
    version = "1";
  };
  state = cves: {
    status = "scanned";
    toplevel = dep;
    sources = ["grype"];
    inherit cves;
    patched = [];
    important = [];
  };
  # A comparison whose fixed lists are `fixed` (missing tiers are empty); `extra` overrides any field.
  cmp = fixed: extra:
    {
      status = "ok";
      missingSources = [];
      fixed =
        {
          solid = [];
          triage = [];
          patch = [];
        }
        // fixed;
      new = {
        solid = [];
        triage = [];
      };
      uncertain = [];
      remaining = {
        solid = [];
        triage = [];
      };
      kernel = {
        from = 0;
        to = 0;
      };
      bumps = [];
    }
    // extra;
  # A host entry: record deployed at `dep`, usable cve export; every argument overrides one part.
  host = {
    deployed ? state [],
    main ? state [],
    update ? state [],
    deployCmp ? cmp {} {},
    updateCmp ? cmp {} {},
    toplevel ? dep,
    generatedAt ? "2026-12-06T09:00:00Z",
  }: {
    record = {
      predicate = {
        deployedAt = "2026-12-01T09:00:00Z";
        gitCommit = "abc";
      };
      subject = [{name = toplevel;}];
    };
    cve.predicate = {
      host = "h";
      inherit generatedAt;
      mainCommit = "abc";
      states = {inherit deployed main update;};
      comparisons = {
        deploy = deployCmp;
        update = updateCmp;
      };
    };
  };
  never = {
    record = {
      predicate = {
        deployedAt = "2026-12-01T09:00:00Z";
        gitCommit = "abc";
      };
      subject = [{name = dep;}];
    };
    cve = null;
  };
  # A host whose newest record does not read: a deployments directory, no record.
  unreadable = {
    record = null;
    recorded = true;
    cve = null;
  };
  kevOf = ids: {
    catalogVersion = "2026.12.04";
    inherit ids;
  };
  # Runs urgency on `hosts` (one entry per host name) and `kev` (null or kevOf …), then asserts `assertion` on the result.
  rule = name: hosts: kev: assertion: ruleVex name hosts kev null assertion;
  # The same with the OpenVEX documents `vex` ({<host>: <document>}); null calls urgency without them.
  ruleVex = name: hosts: kev: vex: assertion:
    pkgs.runCommand "tabularium-${name}" {
      nativeBuildInputs = [pkgs.jq];
      doc = builtins.toJSON {
        main = "abc";
        freshness = null;
        inherit hosts;
      };
      kev = builtins.toJSON kev;
      vex = builtins.toJSON vex;
      call =
        if vex == null
        then ''urgency($kev[0]; $now; "nixos")''
        else ''urgency($kev[0]; $now; "nixos"; $vex[0])'';
      inherit assertion;
    } ''
      printf '%s\n' "$doc" >doc.json
      printf '%s\n' "$kev" >kev.json
      printf '%s\n' "$vex" >vex.json
      jq -L ${../src/jq} --slurpfile kev kev.json --slurpfile vex vex.json --arg now 2026-12-07T09:00:00Z \
        "include \"urgency\"; $call" doc.json >result
      jq -L ${../src/jq} -e "include \"urgency\"; $assertion" result >/dev/null || { cat result >&2; exit 1; }
      touch $out
    '';
  kev1 = kevOf ["CVE-2026-1" "CVE-2026-2"];
  noKev = kevOf ["CVE-2026-99"];
  # One urgent entry on the host: a 9.8 fixed by the update.
  withExposure = e: s: s // {exposure = e;};
  expo = entries: {
    corrections = "abc";
    inherit entries;
    images = 0;
  };
  # An exposure entry; `closure` is a list of package names, or null.
  ent = name: package: exposed: closure: {
    inherit name package exposed;
    version = "1";
    origin = "deduced";
    reason = null;
    closure =
      if closure == null
      then null
      else
        map (n: {
          name = n;
          version = "1";
        })
        closure;
  };
  # A host whose `deployed` and `main` states carry the exposure `e` (the same for both), fixes `fix` by the update.
  exposedHost = e: fix:
    host {
      deployed = withExposure e (state []);
      main = withExposure e (state []);
      updateCmp = cmp {solid = [fix];} {};
    };
  urgentHost = host {updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "9.8")];} {};};
  # An image CVE: an entry with grype's type and fix state.
  ientry = id: package: severity: fix:
    entry id package severity
    // {
      type = "deb";
      inherit fix;
    };
  # A container image scanned with `cves`.
  img = name: cves: {
    inherit name cves;
    image = "example.org/${name}:1.0@sha256:aaaa";
    digest = "sha256:aaaa";
    pinned = true;
    status = "scanned";
  };
  # A container image not scanned, for `reason`.
  imgNot = name: reason: {
    inherit name reason;
    image = "example.org/${name}:1.0";
    digest = null;
    pinned = false;
    status = "not scanned";
    cves = null;
  };
  # A container entry of an exposure object.
  cont = name: exposed: {
    inherit name exposed;
    kind = "container";
    origin = "deduced";
    reason = null;
  };
  # The deploy comparison of one container: `status`, CVEs fixed and remaining.
  icmp = status: fixed: remaining: {
    inherit status fixed remaining;
    from = "sha256:aaaa";
    to = "sha256:bbbb";
    new = [];
  };
  # A host whose deployed state has the images `di`, main the images `mi`, the deploy comparison the images `ci`;
  # both states carry the exposure entries `ex` (`de` overrides the deployed exposure object), the deployed
  # state the CVEs `cves`, the deploy fixes `fixed`.
  imageHost = {
    di,
    mi ? di,
    ci,
    ex ? [(cont "web" true)],
    de ? expo ex,
    cves ? [],
    fixed ? {},
  }:
    host {
      deployed = withExposure de (state cves // {images = di;});
      main = withExposure (expo ex) (state [] // {images = mi;});
      deployCmp = cmp fixed {images = ci;};
    };
  # An OpenVEX document with `statements`.
  vexDoc = statements: {
    "@context" = "https://openvex.dev/ns/v0.2.0";
    "@id" = "https://example.org/vex/h";
    author = "tabularium";
    timestamp = "2026-12-01T09:00:00Z";
    version = 1;
    inherit statements;
  };
  # A product of host `on`: the host itself, or its container `container`; packages `packages` (none: every package).
  product = {
    on ? "h",
    container ? null,
    packages ? [],
  }:
    {
      "@id" =
        "https://github.com/gfriloux/tabularium/products/host/${on}"
        + (
          if container == null
          then ""
          else "/container/${container}"
        );
    }
    // (
      if packages == []
      then {}
      else {subcomponents = map (p: {"@id" = "pkg:generic/${p}";}) packages;}
    );
  # A statement on CVE `id` for host `on` (or its container `container`), packages `packages` (none: every
  # package); `gesture` gives the status and its fields.
  stmt = {
    id,
    on ? "h",
    container ? null,
    packages ? [],
    gesture,
  }:
    stmtProducts id [{inherit on container packages;}] gesture;
  # A statement on CVE `id` naming several products (arguments of `product`).
  stmtProducts = id: products: gesture:
    {
      vulnerability.name = id;
      products = map product products;
    }
    // gesture;
  notAffected = {
    status = "not_affected";
    justification = "vulnerable_code_not_present";
  };
  later = date: {
    status = "under_investigation";
    status_notes = "review by ${date}: upstream fix pending";
  };
  # A host whose update fixes CVE-2026-1 (in kev1) in openssl: urgent by KEV.
  kevHost = host {updateCmp = cmp {solid = [(entry "CVE-2026-1" "openssl" "5.0")];} {};};
  # A host whose deployed state carries CVE-2026-1 (in kev1), fixed by nothing: exploited, no fix.
  kevNoFixHost = host {deployed = state [(entry "CVE-2026-1" "openssl" "5.0")];};
in {
  urgency_severity_nine =
    rule "urgency-severity-nine"
    {h = host {updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "9.0")];} {};};}
    noKev
    ''
      .hosts.h.urgent == [{id: "CVE-2026-10", package: "openssl", version: "1", severity: "9.0",
                           tier: "solid", action: "update", reasons: ["severity"], via: []}]
      and .rule.severity == 9
    '';

  urgency_severity_below =
    rule "urgency-severity-below"
    {h = host {updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "8.9")];} {};};}
    noKev
    ''.hosts.h.urgent == []'';

  urgency_kev_any_score =
    rule "urgency-kev-any-score"
    {h = host {deployCmp = cmp {triage = [(entry "CVE-2026-1" "curl" "5.0")];} {};};}
    kev1
    ''
      .hosts.h.urgent == [{id: "CVE-2026-1", package: "curl", version: "1", severity: "5.0",
                           tier: "triage", action: "deploy", reasons: ["KEV"], via: []}]
    '';

  urgency_both_reasons =
    rule "urgency-both-reasons"
    {h = host {deployCmp = cmp {solid = [(entry "CVE-2026-1" "curl" "9.8")];} {};};}
    kev1
    ''.hosts.h.urgent | length == 1 and .[0].reasons == ["severity", "KEV"]'';

  urgency_patch_tier =
    rule "urgency-patch-tier"
    {h = host {updateCmp = cmp {patch = [(entry "CVE-2026-10" "openssl" "9.1")];} {};};}
    noKev
    ''.hosts.h.urgent | length == 1 and .[0].tier == "patch" and .[0].action == "update"'';

  urgency_uncertain_ignored =
    rule "urgency-uncertain-ignored"
    {
      h = host {
        deployCmp = cmp {} {uncertain = [(entry "CVE-2026-10" "openssl" "9.9")];};
        updateCmp = cmp {} {uncertain = [(entry "CVE-2026-11" "zlib" "9.9")];};
      };
    }
    noKev
    ''.hosts.h.urgent == []'';

  urgency_remaining_not_urgent =
    rule "urgency-remaining-not-urgent"
    {
      h = host {
        deployCmp = cmp {} {remaining.solid = [(entry "CVE-2026-10" "openssl" "9.9")];};
        updateCmp = cmp {} {remaining.triage = [(entry "CVE-2026-11" "zlib" "9.9")];};
      };
    }
    noKev
    ''.hosts.h.urgent == [] and .hosts.h.exploitedNoFix == []'';

  urgency_exploited_no_fix =
    rule "urgency-exploited-no-fix"
    {h = host {deployed = state [(entry "CVE-2026-2" "libfoo" "8.8") (entry "CVE-2026-50" "libbar" "9.9")];};}
    kev1
    ''
      .hosts.h.urgent == []
      and .hosts.h.exploitedNoFix == [{id: "CVE-2026-2", package: "libfoo", version: "1", severity: "8.8"}]
    '';

  urgency_kernel_severity =
    rule "urgency-kernel-severity"
    {
      h = host {
        deployed = state [(entry "CVE-K1" "linux" "9.8")];
        main = state [(entry "CVE-K1" "linux" "9.8")];
        update = state [];
      };
    }
    noKev
    ''.hosts.h.urgent == [] and .hosts.h.exploitedNoFix == []'';

  urgency_kernel_kev =
    rule "urgency-kernel-kev"
    {
      h = host {
        deployed = state [(entry "CVE-K1" "linux" "5.0")];
        main = state [(entry "CVE-K1" "linux" "5.0")];
        update = state [];
      };
    }
    (kevOf ["CVE-K1"])
    ''
      .hosts.h.urgent == [{id: "CVE-K1", package: "linux", version: "1", severity: "5.0",
                           tier: "kernel", action: "update", reasons: ["KEV"], via: []}]
      and .hosts.h.exploitedNoFix == []
    '';

  urgency_kernel_kev_remains =
    rule "urgency-kernel-kev-remains"
    {
      h = host {
        deployed = state [(entry "CVE-K1" "linux" "5.0")];
        main = state [(entry "CVE-K1" "linux" "5.0")];
        update = state [(entry "CVE-K1" "linux" "5.0")];
      };
    }
    (kevOf ["CVE-K1"])
    ''.hosts.h.urgent == [] and (.hosts.h.exploitedNoFix | map(.id)) == ["CVE-K1"]'';

  # The step deployed → main removes a kernel entry: urgent when KEV, action "deploy".
  urgency_kernel_deploy_step =
    rule "urgency-kernel-deploy-step"
    {
      h = host {
        deployed = state [(entry "CVE-K1" "linux" "5.0")];
        main = state [];
        update = state [];
      };
    }
    (kevOf ["CVE-K1"])
    ''
      .hosts.h.urgent == [{id: "CVE-K1", package: "linux", version: "1", severity: "5.0",
                           tier: "kernel", action: "deploy", reasons: ["KEV"], via: []}]
    '';

  # A kernel step needs both its states scanned: with `main` skipped nothing is urgent, the comparisons are unknown.
  urgency_kernel_needs_both_states =
    rule "urgency-kernel-needs-both-states"
    {
      h = host {
        deployed = state [(entry "CVE-K1" "linux" "5.0")];
        main = {
          status = "skipped";
          reason = "needs build";
        };
        update = state [];
        deployCmp = {status = "unavailable";};
        updateCmp = {status = "unavailable";};
      };
    }
    (kevOf ["CVE-K1"])
    ''
      .hosts.h.urgent == [] and .hosts.h.unknown == ["deploy", "update"]
    '';

  # Only the number 9.5 counts: "" and "high" are neither errors nor urgent.
  urgency_odd_severity =
    rule "urgency-odd-severity"
    {
      h = host {
        updateCmp = cmp {
          triage = [
            (entry "CVE-2026-10" "a" "")
            (entry "CVE-2026-11" "b" "high")
            (entry "CVE-2026-12" "c" 9.5)
            (entry "CVE-2026-13" "d" null)
          ];
        } {};
      };
    }
    noKev
    ''(.hosts.h.urgent | map(.id)) == ["CVE-2026-12"]'';

  urgency_non_cve_id =
    rule "urgency-non-cve-id"
    {
      h = host {
        updateCmp = cmp {
          triage = [(entry "GHSA-xxxx" "a" "5.0") (entry "cve-2026-1" "b" "5.0")];
        } {};
      };
    }
    (kevOf ["CVE-2026-1" "GHSA-xxxx"])
    ''.hosts.h.urgent == []'';

  # Exports written before `uncertain`, `patch` and `cves` existed.
  urgency_old_export =
    rule "urgency-old-export"
    {
      h = host {
        deployed = {
          status = "scanned";
          toplevel = dep;
        };
        main = {
          status = "scanned";
          toplevel = dep;
        };
        update = {
          status = "scanned";
          toplevel = dep;
        };
        deployCmp = {
          status = "ok";
          fixed = {
            solid = [(entry "CVE-2026-10" "openssl" "9.8")];
            triage = [];
          };
        };
        updateCmp = {
          status = "ok";
          fixed = {
            solid = [];
            triage = [];
          };
        };
      };
    }
    kev1
    ''(.hosts.h.urgent | map(.id)) == ["CVE-2026-10"] and .hosts.h.exploitedNoFix == []'';

  urgency_no_kev =
    rule "urgency-no-kev"
    {
      h = host {
        deployed = state [(entry "CVE-2026-2" "libfoo" "8.8")];
        updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "9.8")];} {};
      };
    }
    null
    ''
      .rule.kev == null
      and (.hosts.h.urgent | map(.id)) == ["CVE-2026-10"]
      and .hosts.h.exploitedNoFix == []
    '';

  urgency_rule_kev =
    rule "urgency-rule-kev"
    {h = host {};}
    kev1
    ''.rule.kev == {catalogVersion: "2026.12.04", count: 2}'';

  urgency_never =
    rule "urgency-never"
    {h = never;}
    kev1
    ''
      .hosts.h.coverage == "never" and .hosts.h.scan == null and .hosts.h.scanAgeDays == null
      and (.hosts.h | has("urgent") | not) and (.hosts.h | has("exploitedNoFix") | not)
    '';

  urgency_stale =
    rule "urgency-stale"
    {h = host {toplevel = "/nix/store/redeployed";};}
    kev1
    ''.hosts.h.coverage == "stale" and (.hosts.h | has("urgent") | not)'';

  urgency_not_scanned =
    rule "urgency-not-scanned"
    {
      h = host {
        deployed = {
          status = "skipped";
          reason = "needs build";
        };
        deployCmp = {status = "unavailable";};
        updateCmp = {status = "unavailable";};
      };
    }
    kev1
    ''
      .hosts.h.coverage == "not scanned" and (.hosts.h | has("urgent") | not)
      and .hosts.h.unknown == ["deploy", "update"]
    '';

  urgency_unknown_update =
    rule "urgency-unknown-update"
    {
      h = host {
        deployCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "9.8")];} {};
        updateCmp = {status = "unavailable";};
      };
    }
    kev1
    ''
      .hosts.h.coverage == "covered" and .hosts.h.unknown == ["update"] and .hosts.h.degraded == []
      and (.hosts.h.urgent | map(.id)) == ["CVE-2026-10"]
    '';

  urgency_degraded =
    rule "urgency-degraded"
    {h = host {deployCmp = cmp {} {status = "degraded";};};}
    kev1
    ''.hosts.h.degraded == ["deploy"] and .hosts.h.unknown == []'';

  # Severity high first, unknown last, then id.
  urgency_sorted =
    rule "urgency-sorted"
    {
      h = host {
        deployCmp = cmp {
          solid = [(entry "CVE-2026-1" "kevpkg" "") (entry "CVE-2026-21" "b" "9.1")];
        } {};
        updateCmp = cmp {
          solid = [(entry "CVE-2026-22" "c" "9.8") (entry "CVE-2026-20" "a" "9.1")];
        } {};
      };
    }
    kev1
    ''(.hosts.h.urgent | map(.id)) == ["CVE-2026-22", "CVE-2026-20", "CVE-2026-21", "CVE-2026-1"]'';

  urgency_scan_age =
    rule "urgency-scan-age"
    {h = host {generatedAt = "2026-11-28T09:00:00Z";};}
    kev1
    ''.hosts.h.scan == "2026-11-28T09:00:00Z" and .hosts.h.scanAgeDays == 9'';

  urgency_scan_age_floor =
    rule "urgency-scan-age-floor"
    {h = host {generatedAt = "2026-12-06T10:00:00Z";};}
    kev1
    ''.hosts.h.scanAgeDays == 0'';

  urgency_record_null_skipped =
    rule "urgency-record-null-skipped"
    {
      h = host {};
      ghost = {
        record = null;
        cve = null;
      };
    }
    kev1
    ''.hosts | keys == ["h"]'';

  urgency_unreadable_record =
    rule "urgency-unreadable-record"
    {
      h = host {};
      bad = unreadable;
    }
    kev1
    ''
      (.hosts | keys) == ["bad", "h"]
      and .hosts.bad.coverage == "no record" and .hosts.bad.scan == null
      and (.hosts.bad | has("urgent") | not) and (.hosts.bad | has("exploitedNoFix") | not)
      and (.hosts.bad | urgent_cell) == "?" and (.hosts.bad | exploited_cell(true)) == "?"
      and (.hosts.bad | scan_cell) == "never"
    '';

  exit_class_unreadable_record =
    rule "exit-class-unreadable-record"
    {
      a = host {};
      b = unreadable;
    }
    kev1
    ''exit_class("") == 11 and exit_class("b") == 11 and exit_class("a") == 0'';

  exit_class_clear =
    rule "exit-class-clear"
    {
      a = host {};
      b = host {};
    }
    kev1
    ''exit_class("") == 0 and exit_class("a") == 0'';

  exit_class_urgent =
    rule "exit-class-urgent"
    {
      a = urgentHost;
      b = host {};
    }
    kev1
    ''exit_class("") == 10 and exit_class("a") == 10 and exit_class("b") == 0'';

  exit_class_unknown =
    rule "exit-class-unknown"
    {
      a = host {};
      b = never;
    }
    kev1
    ''exit_class("") == 11 and exit_class("b") == 11 and exit_class("a") == 0'';

  exit_class_unknown_comparison =
    rule "exit-class-unknown-comparison"
    {a = host {updateCmp = {status = "unavailable";};};}
    kev1
    ''exit_class("") == 11'';

  exit_class_unknown_kev =
    rule "exit-class-unknown-kev"
    {a = host {};}
    null
    ''exit_class("") == 11 and exit_class("a") == 11'';

  exit_class_degraded_alone =
    rule "exit-class-degraded-alone"
    {a = host {deployCmp = cmp {} {status = "degraded";};};}
    kev1
    ''exit_class("") == 0'';

  exit_class_urgent_wins =
    rule "exit-class-urgent-wins"
    {
      a = urgentHost;
      b = never;
    }
    kev1
    ''exit_class("") == 10'';

  rule_exposed_direct =
    rule "rule-exposed-direct"
    {h = exposedHost (expo [(ent "openssh" "openssh" true [])]) (entry "CVE-2026-10" "openssh" "9.8");}
    noKev
    ''
      (.hosts.h.urgent | length) == 1 and .hosts.h.urgent[0].reasons == ["severity"]
      and .hosts.h.urgent[0].via == ["openssh"] and .hosts.h.exposure == "known"
      and .hosts.h.severeNotExposed == []
    '';

  rule_exposed_via =
    rule "rule-exposed-via"
    {
      h = exposedHost (expo [
        (ent "openssh" "openssh" true ["openssl"])
        (ent "nginx" "nginx" true ["openssl"])
      ]) (entry "CVE-2026-10" "openssl" "9.8");
    }
    noKev
    ''.hosts.h.urgent[0].via == ["nginx", "openssh"]'';

  rule_not_exposed =
    rule "rule-not-exposed"
    {h = exposedHost (expo [(ent "openssh" "openssh" true [])]) (entry "CVE-2026-10" "curl" "9.1");}
    noKev
    ''
      .hosts.h.urgent == []
      and .hosts.h.severeNotExposed == [{id: "CVE-2026-10", package: "curl", version: "1",
                                         severity: "9.1", tier: "solid", action: "update"}]
      and exit_class("") == 0
    '';

  rule_kev_not_exposed =
    rule "rule-kev-not-exposed"
    {h = exposedHost (expo [(ent "openssh" "openssh" true [])]) (entry "CVE-2026-1" "curl" "9.1");}
    kev1
    ''
      (.hosts.h.urgent | length) == 1 and .hosts.h.urgent[0].reasons == ["KEV"]
      and .hosts.h.urgent[0].via == [] and .hosts.h.severeNotExposed == []
    '';

  rule_kev_exposed =
    rule "rule-kev-exposed"
    {h = exposedHost (expo [(ent "curl" "curl" true [])]) (entry "CVE-2026-1" "curl" "9.8");}
    kev1
    ''.hosts.h.urgent[0].reasons == ["severity", "KEV"] and .hosts.h.urgent[0].via == ["curl"]'';

  rule_declared_not_exposed =
    rule "rule-declared-not-exposed"
    {h = exposedHost (expo [(ent "postgresql" "postgresql" false null)]) (entry "CVE-2026-10" "postgresql" "9.8");}
    noKev
    ''.hosts.h.urgent == [] and (.hosts.h.severeNotExposed | map(.package)) == ["postgresql"]'';

  # The owner's word wins over the closure: a package declared not exposed is not exposed as a dependency.
  rule_declared_not_exposed_dependency =
    rule "rule-declared-not-exposed-dependency"
    {
      h = exposedHost (expo [
        (ent "curl" "curl" false null)
        (ent "tailscale" "tailscale" true ["curl" "openssl"])
      ]) (entry "CVE-2026-10" "curl" "9.8");
      i = exposedHost (expo [
        (ent "curl" "curl" false null)
        (ent "tailscale" "tailscale" true ["curl" "openssl"])
      ]) (entry "CVE-2026-10" "openssl" "9.8");
    }
    noKev
    ''
      .hosts.h.urgent == [] and (.hosts.h.severeNotExposed | map(.package)) == ["curl"]
      and .hosts.h.exposure == "known"
      and .hosts.i.urgent[0].via == ["tailscale"]
    '';

  # It stays exposed as the own package of another exposed entry.
  rule_declared_not_exposed_own_package =
    rule "rule-declared-not-exposed-own-package"
    {
      h = exposedHost (expo [
        (ent "pg-internal" "postgresql" false null)
        (ent "pg-public" "postgresql" true [])
      ]) (entry "CVE-2026-10" "postgresql" "9.8");
    }
    noKev
    ''.hosts.h.urgent[0].via == ["pg-public"] and .hosts.h.severeNotExposed == []'';

  # A deploy fix is judged on `deployed`, an update fix on `main`.
  rule_state_of_the_action =
    rule "rule-state-of-the-action"
    {
      a = host {
        deployed = withExposure (expo [(ent "openssh" "openssh" true [])]) (state []);
        main = withExposure (expo []) (state []);
        deployCmp = cmp {solid = [(entry "CVE-2026-10" "openssh" "9.8")];} {};
      };
      b = host {
        deployed = withExposure (expo [(ent "openssh" "openssh" true [])]) (state []);
        main = withExposure (expo []) (state []);
        updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssh" "9.8")];} {};
      };
    }
    noKev
    ''
      (.hosts.a.urgent | map(.action)) == ["deploy"] and .hosts.a.severeNotExposed == []
      and .hosts.b.urgent == [] and (.hosts.b.severeNotExposed | map(.action)) == ["update"]
    '';

  rule_closure_null =
    rule "rule-closure-null"
    {h = exposedHost (expo [(ent "pg" "postgresql" true null)]) (entry "CVE-2026-10" "postgresql" "9.8");}
    noKev
    ''.hosts.h.urgent[0].via == ["pg"] and .hosts.h.exposure == "unknown"'';

  # An exposed entry without closure: its dependencies are unknown, a severe fix is urgent, never "not exposed".
  rule_closure_null_dependency =
    rule "rule-closure-null-dependency"
    {h = exposedHost (expo [(ent "nginx" "nginx" true null)]) (entry "CVE-2026-10" "openssl" "9.8");}
    noKev
    ''
      (.hosts.h.urgent | length) == 1 and .hosts.h.urgent[0].reasons == ["severity"]
      and .hosts.h.urgent[0].via == [] and .hosts.h.severeNotExposed == []
      and .hosts.h.exposure == "unknown" and exit_class("") == 10
    '';

  rule_both_actions =
    rule "rule-both-actions"
    {
      h = host {
        deployed = withExposure (expo []) (state []);
        main = withExposure (expo [(ent "openssh" "openssh" true [])]) (state []);
        deployCmp = cmp {solid = [(entry "CVE-2026-10" "openssh" "9.8")];} {};
        updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssh" "9.8")];} {};
      };
    }
    noKev
    ''
      (.hosts.h.urgent | length) == 1 and .hosts.h.urgent[0].action == "update"
      and .hosts.h.severeNotExposed == []
    '';

  rule_old_export =
    rule "rule-old-export"
    {h = urgentHost;}
    noKev
    ''
      .hosts.h.urgent[0].reasons == ["severity"] and .hosts.h.urgent[0].via == []
      and .hosts.h.exposure == "unknown" and .hosts.h.severeNotExposed == []
      and .hosts.h.exposureEntries == null
      and (.hosts.h | severe_cell) == "?" and exit_class("") == 10
    '';

  rule_one_state_unknown =
    rule "rule-one-state-unknown"
    {
      h = host {
        deployed = withExposure null (state []);
        main = withExposure (expo []) (state []);
        deployCmp = cmp {solid = [(entry "CVE-2026-10" "curl" "9.8")];} {};
        updateCmp = cmp {solid = [(entry "CVE-2026-11" "curl" "9.8")];} {};
      };
    }
    noKev
    ''
      (.hosts.h.urgent | map(.id)) == ["CVE-2026-10"]
      and (.hosts.h.severeNotExposed | map(.id)) == ["CVE-2026-11"]
      and .hosts.h.exposure == "unknown"
    '';

  rule_kernel =
    rule "rule-kernel"
    {
      a = host {
        deployed = withExposure (expo []) (state [(entry "CVE-K1" "linux" "9.8")]);
        main = withExposure (expo []) (state [(entry "CVE-K1" "linux" "9.8")]);
        update = state [];
      };
    }
    noKev
    ''.hosts.a.urgent == [] and .hosts.a.severeNotExposed == []'';

  rule_kernel_kev =
    rule "rule-kernel-kev"
    {
      a = host {
        deployed = withExposure (expo []) (state [(entry "CVE-K1" "linux" "9.8")]);
        main = withExposure (expo []) (state [(entry "CVE-K1" "linux" "9.8")]);
        update = state [];
      };
    }
    (kevOf ["CVE-K1"])
    ''(.hosts.a.urgent | map(.reasons)) == [["KEV"]] and .hosts.a.urgent[0].via == []'';

  rule_below_threshold =
    rule "rule-below-threshold"
    {h = exposedHost (expo [(ent "curl" "curl" true [])]) (entry "CVE-2026-10" "curl" "8.9");}
    noKev
    ''.hosts.h.urgent == [] and .hosts.h.severeNotExposed == []'';

  rule_images =
    rule "rule-images"
    {
      a = host {deployed = withExposure ((expo []) // {images = 6;}) (state []);};
      b = host {deployed = withExposure (expo []) (state []);};
      c = host {};
    }
    noKev
    ''
      .hosts.a.images == {declared: 6, scanned: 0, notScanned: [], mainNotScanned: []}
      and (.hosts.a | images_marker) == " [6 images not scanned]"
      and .hosts.b.images == {declared: 0, scanned: 0, notScanned: [], mainNotScanned: []}
      and (.hosts.b | images_marker) == ""
      and .hosts.c.images == null and (.hosts.c | images_marker) == ""
    '';

  rule_image_fixed_kev =
    rule "rule-image-fixed-kev"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-1" "openssl" "5.0" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-1" "openssl" "5.0" "fixed")] [];
      };
    }
    kev1
    ''
      .hosts.h.urgent == [{id: "CVE-2026-1", package: "openssl", version: "1", severity: "5.0", image: "web",
                           tier: "image", action: "deploy", reasons: ["KEV"], via: []}]
      and .hosts.h.exploitedNoFix == [] and .hosts.h.severeNoImageFix == [] and .hosts.h.severeNotExposed == []
    '';

  rule_image_fixed_severe_exposed =
    rule "rule-image-fixed-severe-exposed"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
      };
    }
    noKev
    ''
      (.hosts.h.urgent | length) == 1 and .hosts.h.urgent[0].via == ["web"] and .hosts.h.urgent[0].image == "web"
      and .hosts.h.urgent[0].reasons == ["severity"] and .hosts.h.urgent[0].tier == "image"
      and .hosts.h.urgent[0].action == "deploy" and .hosts.h.severeNotExposed == []
    '';

  # Exposure of the container unknown (no container entry, or no exposure at all): judged exposed, no via.
  rule_image_fixed_severe_exposure_unknown =
    rule "rule-image-fixed-severe-exposure-unknown"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
        ex = [(ent "openssh" "openssh" true [])];
      };
      n = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
        de = null;
      };
    }
    noKev
    ''
      all(.hosts.h, .hosts.n;
          .urgent == [{id: "CVE-2026-10", package: "openssl", version: "1", severity: "9.8", image: "web",
                       tier: "image", action: "deploy", reasons: ["severity"], via: []}]
          and .severeNotExposed == [])
      and .hosts.h.exposure == "known"
      and .hosts.n.exposure == "unknown" and (.hosts.n | no_fix_cell) == "?"
      and exit_class("") == 10
    '';

  rule_image_remaining_severe_exposure_unknown =
    rule "rule-image-remaining-severe-exposure-unknown"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.1" "not-fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-10" "openssl" "9.1" "not-fixed")];
        ex = [(ent "openssh" "openssh" true [])];
      };
      n = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.1" "not-fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-10" "openssl" "9.1" "not-fixed")];
        de = null;
      };
    }
    noKev
    ''
      all(.hosts.h, .hosts.n;
          .severeNoImageFix == [{id: "CVE-2026-10", package: "openssl", version: "1", severity: "9.1",
                                 image: "web", fix: "not-fixed", fixUnknown: false}]
          and .urgent == [] and .exploitedNoFix == [])
      and .hosts.h.exposure == "known" and (.hosts.h | no_fix_cell) == "1"
      and .hosts.n.exposure == "unknown" and (.hosts.n | no_fix_cell) == "?"
      and exit_class("") == 0
    '';

  # An image `scanned` without a CVE list claims nothing and counts as not scanned; entries that are not
  # objects with a string name are ignored but still count as declared, hence in the marker.
  rule_image_malformed =
    rule "rule-image-malformed"
    {
      h = imageHost {
        di = [
          ((img "web" []) // {cves = null;})
          3
          {image = "example.org/x:1.0";}
          (img "db" [(ientry "CVE-2026-1" "openssl" "5.0" "fixed")])
        ];
        ci = {
          web = icmp "same" [] [];
          db = icmp "same" [] [(ientry "CVE-2026-1" "openssl" "5.0" "fixed")];
        };
        ex = [(cont "web" true) (cont "db" true)];
      };
    }
    kev1
    ''
      .hosts.h.images == {declared: 4, scanned: 1, notScanned: [{name: "web", reason: null}], mainNotScanned: []}
      and (.hosts.h | images_marker) == " [3 images not scanned]"
      and (.hosts.h.exploitedNoFix | map(.image)) == ["db"] and .hosts.h.urgent == []
    '';

  rule_image_fixed_severe_not_exposed =
    rule "rule-image-fixed-severe-not-exposed"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
        ex = [(cont "web" false)];
      };
    }
    noKev
    ''
      .hosts.h.urgent == []
      and .hosts.h.severeNotExposed == [{id: "CVE-2026-10", package: "openssl", version: "1", severity: "9.8",
                                         image: "web", tier: "image", action: "deploy"}]
      and .hosts.h.severeNoImageFix == [] and exit_class("") == 0
    '';

  rule_image_remaining_kev =
    rule "rule-image-remaining-kev"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-1" "openssl" "5.0" "not-fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-1" "openssl" "5.0" "not-fixed")];
      };
    }
    kev1
    ''
      .hosts.h.urgent == []
      and .hosts.h.exploitedNoFix == [{id: "CVE-2026-1", package: "openssl", version: "1", severity: "5.0",
                                       image: "web", fixUnknown: false}]
      and .hosts.h.severeNoImageFix == []
    '';

  rule_image_remaining_severe_exposed =
    rule "rule-image-remaining-severe-exposed"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.1" "fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-10" "openssl" "9.1" "fixed")];
      };
    }
    noKev
    ''
      .hosts.h.urgent == [] and .hosts.h.exploitedNoFix == [] and .hosts.h.severeNotExposed == []
      and .hosts.h.severeNoImageFix == [{id: "CVE-2026-10", package: "openssl", version: "1", severity: "9.1",
                                         image: "web", fix: "fixed", fixUnknown: false}]
      and (.hosts.h | no_fix_cell) == "1" and exit_class("") == 0
    '';

  # A CVE the distribution will not fix in every package leaves the figure; a mixed one, or an unknown fix, stays.
  rule_image_wont_fix =
    rule "rule-image-wont-fix"
    {
      h = let
        cs = [
          (ientry "CVE-2026-31" "a" "9.1" "wont-fix")
          (ientry "CVE-2026-31" "b" "9.1" "wont-fix")
          (ientry "CVE-2026-32" "a" "9.1" "wont-fix")
          (ientry "CVE-2026-32" "b" "9.1" "fixed")
          (ientry "CVE-2026-33" "a" "9.1" "not-fixed")
        ];
      in
        imageHost {
          di = [(img "web" cs)];
          ci.web = icmp "same" [] cs;
        };
      u = let
        cs = [(ientry "CVE-2026-31" "a" "9.1" "wont-fix")];
      in
        imageHost {
          di = [(img "web" cs)];
          mi = [(imgNot "web" "scan failed")];
          ci.web = icmp "partial" [] [];
        };
    }
    noKev
    ''
      (.hosts.h | no_fix_count) == 2 and (.hosts.h | wont_fix_count) == 1
      and (.hosts.h | no_fix_cell) == "2" and (.hosts.h.severeNoImageFix | length) == 5
      and (.hosts.u | no_fix_count) == 1 and (.hosts.u | wont_fix_count) == 0
    '';

  rule_image_remaining_severe_not_exposed =
    rule "rule-image-remaining-severe-not-exposed"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.1" "fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-10" "openssl" "9.1" "fixed")];
        ex = [(cont "web" false)];
      };
    }
    noKev
    ''
      .hosts.h.urgent == [] and .hosts.h.exploitedNoFix == [] and .hosts.h.severeNotExposed == []
      and .hosts.h.severeNoImageFix == [] and (.hosts.h | no_fix_cell) == "0"
    '';

  rule_image_removed =
    rule "rule-image-removed"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-1" "openssl" "5.0" "fixed") (ientry "CVE-2026-10" "zlib" "9.8" "fixed")])];
        mi = [];
        ci.web = icmp "removed" [] [];
      };
    }
    kev1
    ''
      .hosts.h.urgent == [] and .hosts.h.exploitedNoFix == [] and .hosts.h.severeNotExposed == []
      and .hosts.h.severeNoImageFix == []
    '';

  # main's image not scanned (partial), or no comparison at all: the CVEs stay listed, fix unknown.
  rule_image_main_unscanned =
    rule "rule-image-main-unscanned"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-1" "openssl" "5.0" "fixed") (ientry "CVE-2026-10" "zlib" "9.8" "not-fixed")])];
        mi = [(imgNot "web" "registry unreadable")];
        ci.web = icmp "partial" [] [];
      };
      b = host {
        deployed = withExposure (expo [(cont "web" true)]) (state [] // {images = [(img "web" [(ientry "CVE-2026-10" "zlib" "9.8" "not-fixed")])];});
        main = {
          status = "skipped";
          reason = "needs build";
        };
        deployCmp = {status = "unavailable";};
      };
    }
    kev1
    ''
      .hosts.h.urgent == []
      and .hosts.h.severeNoImageFix == [{id: "CVE-2026-10", package: "zlib", version: "1", severity: "9.8",
                                         image: "web", fix: "not-fixed", fixUnknown: true}]
      and .hosts.h.exploitedNoFix == [{id: "CVE-2026-1", package: "openssl", version: "1", severity: "5.0",
                                       image: "web", fixUnknown: true}]
      and .hosts.h.images.mainNotScanned == [{name: "web", reason: "registry unreadable"}]
      and (.hosts.h | images_marker) == ""
      and (.hosts.b.severeNoImageFix | map([.id, .fixUnknown])) == [["CVE-2026-10", true]]
    '';

  rule_image_deployed_unscanned =
    rule "rule-image-deployed-unscanned"
    {
      h = imageHost {
        di = [(imgNot "web" "registry unreadable")];
        ci.web = icmp "not scanned" [] [];
      };
    }
    kev1
    ''
      .hosts.h.urgent == [] and .hosts.h.exploitedNoFix == [] and .hosts.h.severeNotExposed == []
      and .hosts.h.severeNoImageFix == []
      and .hosts.h.images == {declared: 1, scanned: 0, notScanned: [{name: "web", reason: "registry unreadable"}],
                              mainNotScanned: []}
      and (.hosts.h | images_marker) == " [1 image not scanned]"
      # Nothing was read: never 0.
      and (.hosts.h | no_fix_cell) == "?"
    '';

  rule_image_and_package_same_name =
    rule "rule-image-and-package-same-name"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
        ex = [(cont "web" true) (ent "nginx" "nginx" true ["openssl"])];
        fixed.solid = [(entry "CVE-2026-10" "openssl" "9.8")];
      };
    }
    noKev
    ''
      (.hosts.h.urgent | map([.id, .package, .image, .via]))
        == [["CVE-2026-10", "openssl", null, ["nginx"]], ["CVE-2026-10", "openssl", "web", ["web"]]]
      and (.hosts.h.urgent[0] | has("image") | not)
    '';

  rule_two_images_same_cve =
    rule "rule-two-images-same-cve"
    {
      h = imageHost {
        di = [
          (img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])
          (img "worker" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])
        ];
        ci = {
          web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
          worker = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
        };
        ex = [(cont "web" true) (cont "worker" true)];
      };
    }
    noKev
    ''(.hosts.h.urgent | map(.image)) == ["web", "worker"]'';

  # tabularium.exposure.openssl is about the host's openssl: it does not reach inside the image.
  rule_package_correction_not_on_image =
    rule "rule-package-correction-not-on-image"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
        ex = [(ent "openssl" "openssl" false null) (cont "web" true)];
      };
    }
    noKev
    ''
      (.hosts.h.urgent | map([.image, .via])) == [["web", ["web"]]] and .hosts.h.severeNotExposed == []
      and .hosts.h.exposure == "known"
    '';

  rule_image_exit_10 =
    rule "rule-image-exit-10"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")])];
        ci.web = icmp "changed" [(ientry "CVE-2026-10" "openssl" "9.8" "fixed")] [];
      };
    }
    kev1
    ''exit_class("") == 10 and (.hosts.h.urgent | map(.tier)) == ["image"]'';

  rule_image_unscanned_exit_0 =
    rule "rule-image-unscanned-exit-0"
    {
      h = imageHost {
        di = [(imgNot "web" "built by Nix") (imgNot "db" "scan failed")];
        ci = {
          web = icmp "not scanned" [] [];
          db = icmp "not scanned" [] [];
        };
        ex = [(cont "web" true) (cont "db" true)];
      };
    }
    kev1
    ''exit_class("") == 0 and (.hosts.h | images_marker) == " [2 images not scanned]"'';

  # A scan made before images: every declared image counts as not scanned, nothing is claimed.
  rule_old_scan_images =
    rule "rule-old-scan-images"
    {
      h = host {
        deployed = withExposure ((expo [(cont "web" true)]) // {images = 5;}) (state []);
        main = withExposure (expo [(cont "web" true)]) (state []);
      };
    }
    kev1
    ''
      .hosts.h.images == {declared: 5, scanned: 0, notScanned: [], mainNotScanned: []}
      and .hosts.h.severeNoImageFix == null
      and (.hosts.h | images_marker) == " [5 images not scanned]"
      and (.hosts.h | no_fix_cell) == "?"
    '';

  rule_marker_one =
    rule "rule-marker-one"
    {
      h = imageHost {
        di = [(img "a" []) (img "b" []) (imgNot "c" "skipped") (img "d" [])];
        ci = {};
        ex = map (n: cont n true) ["a" "b" "c" "d"];
      };
      i = imageHost {
        di = [(img "a" [])];
        ci = {};
        ex = [(cont "a" true)];
      };
    }
    noKev
    ''
      .hosts.h.images.declared == 4 and .hosts.h.images.scanned == 3
      and (.hosts.h | images_marker) == " [1 image not scanned]"
      and (.hosts.i | images_marker) == ""
      # One image scanned: the figure stays, the marker carries the rest.
      and (.hosts.h | no_fix_cell) == "0"
    '';

  rule_main_only_unscanned =
    rule "rule-main-only-unscanned"
    {
      h = imageHost {
        di = [(img "web" [])];
        mi = [(imgNot "web" "scan failed")];
        ci.web = icmp "partial" [] [];
      };
    }
    noKev
    ''
      .hosts.h.images == {declared: 1, scanned: 1, notScanned: [],
                          mainNotScanned: [{name: "web", reason: "scan failed"}]}
      and (.hosts.h | images_marker) == ""
    '';

  rule_marker_old_number =
    rule "rule-marker-old-number"
    {h = host {};}
    noKev
    ''({images: 3} | images_marker) == " [3 images not scanned]"'';

  # An exposure unknown (piece A) makes the no-fix figure unknown.
  rule_no_fix_cell_exposure_unknown =
    rule "rule-no-fix-cell-exposure-unknown"
    {
      h = host {
        deployed = withExposure null (state [] // {images = [(img "web" [(ientry "CVE-2026-10" "zlib" "9.8" "fixed")])];});
        main = withExposure (expo []) (state [] // {images = [(img "web" [(ientry "CVE-2026-10" "zlib" "9.8" "fixed")])];});
        deployCmp = cmp {} {images.web = icmp "same" [] [(ientry "CVE-2026-10" "zlib" "9.8" "fixed")];};
      };
    }
    noKev
    ''.hosts.h.exposure == "unknown" and (.hosts.h | no_fix_cell) == "?"'';

  # Malformed entries make the exposure incomplete: a severe fix on a package no entry names stays urgent.
  rule_malformed_exposure =
    rule "rule-malformed-exposure"
    {
      a = host {
        deployed = withExposure "oops" (state []);
        main = withExposure "oops" (state []);
        updateCmp = cmp {solid = [(entry "CVE-2026-10" "curl" "9.8")];} {};
      };
      b = exposedHost {
        entries = [
          3
          (ent "curl" "curl" true [])
        ];
      } (entry "CVE-2026-10" "zlib" "9.8");
      c = exposedHost {
        entries = [
          {
            name = "x";
            exposed = true;
          }
          (ent "curl" "curl" true [])
        ];
      } (entry "CVE-2026-10" "zlib" "9.8");
      d = exposedHost {
        entries = [
          {
            name = "x";
            exposed = "yes";
            package = "x";
            closure = [];
          }
          (ent "curl" "curl" true [])
        ];
      } (entry "CVE-2026-10" "zlib" "9.8");
      e = exposedHost {
        entries = [
          ((ent "curl" "curl" true []) // {closure = [4 {version = "1";} {name = "zlib";}];})
        ];
      } (entry "CVE-2026-10" "curl" "9.8");
    }
    noKev
    ''
      .hosts.a.exposure == "unknown" and (.hosts.a.urgent | length) == 1
      and .hosts.a.exposureEntries == null
      and all(.hosts.b, .hosts.c, .hosts.d;
              .exposure == "unknown" and (.urgent | map([.id, .package])) == [["CVE-2026-10", "zlib"]]
              and .severeNotExposed == [])
      and .hosts.e.exposure == "known" and .hosts.e.urgent[0].via == ["curl"]
      and (.hosts.e.exposureEntries | length) == 1
    '';

  # A container entry has no package nor closure: it is still complete.
  rule_container_entry_complete =
    rule "rule-container-entry-complete"
    {
      h = exposedHost (expo [
        {
          name = "web";
          kind = "container";
          exposed = true;
          origin = "deduced";
          reason = null;
        }
      ]) (entry "CVE-2026-10" "zlib" "9.8");
    }
    noKev
    ''
      .hosts.h.exposure == "known"
      and .hosts.h.exposureEntries == [{name: "web", package: null, exposed: true, origin: "deduced", reason: null, kind: "container"}]
    '';

  rule_service_without_closure_still_incomplete =
    rule "rule-service-without-closure-still-incomplete"
    {
      h = exposedHost (expo [
        {
          name = "web";
          kind = "container";
          exposed = true;
          origin = "deduced";
          reason = null;
        }
        {
          name = "x";
          exposed = true;
          package = "x";
        }
      ]) (entry "CVE-2026-10" "zlib" "9.8");
    }
    noKev
    ''.hosts.h.exposure == "unknown"'';

  # A root whose store name is not the package name: a CVE on that name is on the service.
  rule_exposed_root_name =
    rule "rule-exposed-root-name"
    {h = exposedHost (expo [(ent "searxng" "searxng" true ["openssl" "python3.14-searxng"])]) (entry "CVE-2026-10" "python3.14-searxng" "9.8");}
    noKev
    ''
      (.hosts.h.urgent | length) == 1 and .hosts.h.urgent[0].reasons == ["severity"]
      and .hosts.h.urgent[0].via == ["searxng"] and .hosts.h.severeNotExposed == []
    '';

  # images is printed only when it is a number.
  rule_images_not_a_number =
    rule "rule-images-not-a-number"
    {h = host {deployed = withExposure ((expo []) // {images = builtins.fromJSON ''"\u001b[31mX"'';}) (state []);};}
    noKev
    ''.hosts.h.images == null and (.hosts.h | images_marker) == "" and ({images: "\u001b[31mX"} | images_marker) == ""'';

  # urgent-report.jq on a predicate whose images is a string: no containers line, no escape.
  report_images_not_a_number =
    pkgs.runCommand "tabularium-report-images-not-a-number" {
      nativeBuildInputs = [pkgs.jq];
      doc = builtins.toJSON {
        rule.kev = null;
        hosts.h = {
          scan = "2026-12-06T09:00:00Z";
          scanAgeDays = 1;
          coverage = "covered";
          unknown = [];
          degraded = [];
          urgent = [];
          severeNotExposed = [];
          exposure = "known";
          exposureEntries = [];
          images = builtins.fromJSON ''"\u001b[31mX"'';
          exploitedNoFix = [];
        };
      };
    } ''
      printf '%s\n' "$doc" >doc.json
      jq -r -L ${../src/jq} --arg host h -f ${../src/jq/urgent-report.jq} doc.json >report
      cat report
      if grep -q '^containers' report; then exit 1; fi
      if grep -q "$(printf '\033')" report; then exit 1; fi
      grep -Fxq 'exposure: nothing exposed' report
      touch $out
    '';

  # A KEV entry excepted as not affected leaves urgent, keeps its fields, and no longer gives 10.
  rule_except_not_affected =
    ruleVex "rule-except-not-affected"
    {h = kevHost;}
    kev1
    {
      h = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          gesture = notAffected // {status_notes = "only the client is built";};
        })
      ];
    }
    ''
      .hosts.h.urgent == [] and .hosts.h.exploitedNoFix == []
      and .hosts.h.excepted == [{id: "CVE-2026-1", package: "openssl", version: "1", severity: "5.0",
                                 tier: "solid", action: "update", reasons: ["KEV"], via: [],
                                 exception: {kind: "not_affected", justification: "vulnerable_code_not_present",
                                             reason: "only the client is built", reviewBy: null, from: "urgent"}}]
      and .hosts.h.exceptions == {file: "h.openvex.json", unreadable: false, statements: 1, invalid: [],
                                  nextReview: null}
      and (.hosts.h | excepted_cell) == "1" and (.hosts.h | urgent_cell) == "0"
      and exit_class("") == 0
    '';

  # "later" until today excepts; until yesterday it has expired: the entry is back, marked.
  rule_except_later_day_boundary =
    ruleVex "rule-except-later-day-boundary"
    {
      h = kevHost;
      g = kevHost;
    }
    kev1
    {
      h = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          gesture = later "2026-12-07";
        })
      ];
      g = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          on = "g";
          gesture = later "2026-12-06";
        })
      ];
    }
    ''
      .hosts.h.urgent == [] and (.hosts.h.excepted | length) == 1
      and .hosts.h.excepted[0].exception == {kind: "later", justification: null, reason: "upstream fix pending",
                                             reviewBy: "2026-12-07", from: "urgent"}
      and .hosts.h.exceptions.nextReview == "2026-12-07" and exit_class("h") == 0
      and (.hosts.h | expired_count) == 0
      and .hosts.g.excepted == [] and (.hosts.g.urgent | length) == 1
      and .hosts.g.urgent[0].exceptionExpired == "2026-12-06"
      and .hosts.g.exceptions.nextReview == null
      and (.hosts.g | expired_count) == 1 and (.hosts.g | excepted_cell) == "0 [1 expired]"
      and exit_class("g") == 10 and exit_class("") == 10
    '';

  # A statement on one package of a container excepts that package only; the CVE stays counted once.
  rule_except_image_package =
    ruleVex "rule-except-image-package"
    {
      h = let
        cs = [
          (ientry "CVE-2026-22" "curl" "9.1" "not-fixed")
          (ientry "CVE-2026-22" "libcurl" "9.1" "not-fixed")
        ];
      in
        imageHost {
          di = [(img "web" cs)];
          ci.web = icmp "same" [] cs;
        };
    }
    noKev
    {
      h = vexDoc [
        (stmt {
          id = "CVE-2026-22";
          container = "web";
          packages = ["curl"];
          gesture = notAffected;
        })
      ];
    }
    ''
      .hosts.h.severeNoImageFix == [{id: "CVE-2026-22", package: "libcurl", version: "1", severity: "9.1",
                                     image: "web", fix: "not-fixed", fixUnknown: false}]
      and (.hosts.h | no_fix_count) == 1 and (.hosts.h | no_fix_cell) == "1"
      and (.hosts.h | excepted_count) == 1
      and .hosts.h.excepted == [{id: "CVE-2026-22", package: "curl", version: "1", severity: "9.1",
                                 image: "web", fix: "not-fixed", fixUnknown: false,
                                 exception: {kind: "not_affected", justification: "vulnerable_code_not_present",
                                             reason: null, reviewBy: null, from: "severeNoImageFix"}}]
    '';

  # Several products: each keeps its own packages. web+curl and db+openssl leave the openssl of web in its list;
  # web+curl and a bare db (g) leave every package of web but curl, and except every package of db.
  rule_except_per_product =
    ruleVex "rule-except-per-product"
    (let
      web = [
        (ientry "CVE-2026-22" "curl" "9.1" "not-fixed")
        (ientry "CVE-2026-22" "openssl" "9.1" "not-fixed")
      ];
      db = [
        (ientry "CVE-2026-22" "openssl" "9.1" "not-fixed")
        (ientry "CVE-2026-22" "zlib" "9.1" "not-fixed")
      ];
      two = imageHost {
        di = [(img "web" web) (img "db" db)];
        ci = {
          web = icmp "same" [] web;
          db = icmp "same" [] db;
        };
        ex = [(cont "web" true) (cont "db" true)];
      };
    in {
      h = two;
      g = two;
    })
    noKev
    {
      h = vexDoc [
        (stmtProducts "CVE-2026-22" [
            {
              container = "web";
              packages = ["curl"];
            }
            {
              container = "db";
              packages = ["openssl"];
            }
          ]
          notAffected)
      ];
      g = vexDoc [
        (stmtProducts "CVE-2026-22" [
            {
              on = "g";
              container = "web";
              packages = ["curl"];
            }
            {
              on = "g";
              container = "db";
            }
          ]
          notAffected)
      ];
    }
    ''
      (.hosts.h.severeNoImageFix | map([.image, .package]) | sort) == [["db", "zlib"], ["web", "openssl"]]
      and (.hosts.h.excepted | map([.image, .package]) | sort) == [["db", "openssl"], ["web", "curl"]]
      and (.hosts.g.severeNoImageFix | map([.image, .package]) | sort) == [["web", "openssl"]]
      and (.hosts.g.excepted | map([.image, .package]) | sort) == [["db", "openssl"], ["db", "zlib"], ["web", "curl"]]
    '';

  # A statement on the host excepts the host's entry, never the same CVE in a container; and the reverse.
  rule_except_host_not_container =
    ruleVex "rule-except-host-not-container"
    {
      h = imageHost {
        di = [(img "web" [(ientry "CVE-2026-1" "openssl" "5.0" "not-fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-1" "openssl" "5.0" "not-fixed")];
        cves = [(entry "CVE-2026-1" "openssl" "5.0")];
      };
      g = imageHost {
        di = [(img "web" [(ientry "CVE-2026-1" "openssl" "5.0" "not-fixed")])];
        ci.web = icmp "same" [] [(ientry "CVE-2026-1" "openssl" "5.0" "not-fixed")];
        cves = [(entry "CVE-2026-1" "openssl" "5.0")];
      };
    }
    kev1
    {
      h = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          gesture = notAffected;
        })
      ];
      g = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          on = "g";
          container = "web";
          gesture = notAffected;
        })
      ];
    }
    ''
      .hosts.h.exploitedNoFix == [{id: "CVE-2026-1", package: "openssl", version: "1", severity: "5.0",
                                   image: "web", fixUnknown: false}]
      and (.hosts.h.excepted | map([.image, .exception.from])) == [[null, "exploitedNoFix"]]
      and .hosts.g.exploitedNoFix == [{id: "CVE-2026-1", package: "openssl", version: "1", severity: "5.0"}]
      and (.hosts.g.excepted | map([.image, .exception.from])) == [["web", "exploitedNoFix"]]
      and all(.hosts[].exploitedNoFix[]; has("exceptionExpired") | not)
    '';

  # not_affected wins over an active later, whatever the timestamps; between two later, the newest timestamp wins.
  rule_except_precedence =
    ruleVex "rule-except-precedence"
    {
      h = kevHost;
      g = kevHost;
    }
    kev1
    {
      h = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          gesture = notAffected // {timestamp = "2026-12-02T09:00:00Z";};
        })
        (stmt {
          id = "CVE-2026-1";
          gesture = later "2026-12-31" // {timestamp = "2026-12-05T09:00:00Z";};
        })
      ];
      g = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          on = "g";
          gesture = later "2026-12-20" // {timestamp = "2026-12-05T09:00:00Z";};
        })
        (stmt {
          id = "CVE-2026-1";
          on = "g";
          gesture = later "2026-12-31" // {timestamp = "2026-12-02T09:00:00Z";};
        })
      ];
    }
    ''
      .hosts.h.excepted[0].exception.kind == "not_affected" and .hosts.h.exceptions.nextReview == null
      and .hosts.g.excepted[0].exception.reviewBy == "2026-12-20" and .hosts.g.exceptions.nextReview == "2026-12-20"
      and .hosts.h.urgent == [] and .hosts.g.urgent == []
    '';

  # An invalid statement excepts nothing and is listed; the valid one next to it applies.
  rule_except_invalid =
    ruleVex "rule-except-invalid"
    {h = kevHost;}
    kev1
    {
      h = vexDoc [
        (stmt {
          id = "CVE-2026-1";
          gesture = notAffected // {justification = "trust me";};
        })
        (stmt {
          id = "CVE-2026-1";
          gesture = notAffected;
        })
      ];
    }
    ''
      .hosts.h.urgent == [] and (.hosts.h.excepted | length) == 1
      and .hosts.h.exceptions.invalid == [{index: 0, vulnerability: "CVE-2026-1", why: "unknown justification"}]
      and .hosts.h.exceptions.statements == 2 and exit_class("") == 0
    '';

  # An unreadable document excepts nothing: same lists as without document, `?` cell, exit 11; unknown untouched.
  rule_except_unreadable =
    ruleVex "rule-except-unreadable"
    {
      h = kevNoFixHost;
      g = kevNoFixHost;
    }
    kev1
    {h = [];}
    ''
      .hosts.h.exploitedNoFix == .hosts.g.exploitedNoFix and (.hosts.h.exploitedNoFix | length) == 1
      and .hosts.h.urgent == [] and .hosts.h.unknown == [] and .hosts.h.excepted == []
      and .hosts.h.exceptions == {file: "h.openvex.json", unreadable: true, statements: null, invalid: [],
                                  nextReview: null}
      and (.hosts.h | excepted_cell) == "?" and (.hosts.h | urgent_cell) == (.hosts.g | urgent_cell)
      and (.hosts.h | urgent_cell) == "0"
      and exit_class("") == 11 and exit_class("h") == 11 and exit_class("g") == 0
    '';

  # Without document: nothing excepted, nothing said; an export made before exceptions reads as none.
  rule_except_no_document =
    rule "rule-except-no-document"
    {h = kevHost;}
    kev1
    ''
      .hosts.h.excepted == [] and (.hosts.h | excepted_cell) == "0" and .hosts.h.exceptions.file == null
      and .hosts.h.exceptions.unreadable == false and (.hosts.h.urgent | length) == 1
      and ({coverage: "covered", urgent: []} | excepted_cell) == "0"
      and ({coverage: "never"} | excepted_cell) == "?"
    '';

  rule_rule_exposure =
    rule "rule-rule-exposure"
    {h = host {};}
    noKev
    ''.rule.exposure == true'';
}
