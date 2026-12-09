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
  rule = name: hosts: kev: assertion:
    pkgs.runCommand "tabularium-${name}" {
      nativeBuildInputs = [pkgs.jq];
      doc = builtins.toJSON {
        main = "abc";
        freshness = null;
        inherit hosts;
      };
      kev = builtins.toJSON kev;
      inherit assertion;
    } ''
      printf '%s\n' "$doc" >doc.json
      printf '%s\n' "$kev" >kev.json
      jq -L ${../src/jq} --slurpfile kev kev.json --arg now 2026-12-07T09:00:00Z \
        'include "urgency"; urgency($kev[0]; $now; "nixos")' doc.json >result
      jq -L ${../src/jq} -e "include \"urgency\"; $assertion" result >/dev/null || { cat result >&2; exit 1; }
      touch $out
    '';
  kev1 = kevOf ["CVE-2026-1" "CVE-2026-2"];
  noKev = kevOf ["CVE-2026-99"];
  # One urgent entry on the host: a 9.8 fixed by the update.
  urgentHost = host {updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "9.8")];} {};};
in {
  urgency_severity_nine =
    rule "urgency-severity-nine"
    {h = host {updateCmp = cmp {solid = [(entry "CVE-2026-10" "openssl" "9.0")];} {};};}
    noKev
    ''
      .hosts.h.urgent == [{id: "CVE-2026-10", package: "openssl", version: "1", severity: "9.0",
                           tier: "solid", action: "update", reasons: ["severity"]}]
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
                           tier: "triage", action: "deploy", reasons: ["KEV"]}]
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
                           tier: "kernel", action: "update", reasons: ["KEV"]}]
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
                           tier: "kernel", action: "deploy", reasons: ["KEV"]}]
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
}
