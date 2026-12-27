mod common;
use common::*;
use tabularium_web::store::load;

const OTHER: &str = "/nix/store/11111111111111111111111111111111-nixos-system-skitarii";

#[test]
fn dot_directories_and_empty_repositories_are_not_repositories() {
    let f = Fixture::new();
    f.write(".web/index.html", "x");
    f.write("empty/deployments/h/.record.abc", "");
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let s = load(f.store());
    let names: Vec<&str> = s.repos.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["nixos"]);
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

#[test]
fn an_unreadable_record_is_skipped_with_a_warning() {
    let f = Fixture::new();
    f.write("nixos/deployments/skitarii/20261101T000000Z.json", "null");
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let s = load(f.store());
    assert_eq!(s.repos[0].hosts[0].records.len(), 1);
    let path = f
        .store()
        .join("nixos/deployments/skitarii/20261101T000000Z.json");
    assert_eq!(
        s.warnings,
        [format!(
            "tabularium: {} is unreadable, skipped",
            path.display()
        )]
    );
}

#[test]
fn records_are_newest_first() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261101T000000Z", "c1", OTHER);
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let s = load(f.store());
    let r = &s.repos[0].hosts[0].records;
    assert_eq!(r[0].deployed_at, "2026-11-07T21:34:27Z");
    assert_eq!(r[0].commit, C);
    assert_eq!(r[1].commit, "c1");
}

fn scanned(f: &Fixture) {
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261109T080000Z",
        MAIN,
        r#"{"deployed":{"status":"skipped","reason":"needs a build"},"main":{"status":"skipped"},"update":{"status":"skipped"}}"#,
        r#"{"status":"unavailable"}"#,
        r#"{"status":"unavailable"}"#,
    );
}

#[test]
fn the_usable_scan_is_kept_over_a_later_empty_one() {
    let f = Fixture::new();
    scanned(&f);
    let s = load(f.store());
    let scan = s.repos[0].hosts[0].scan.as_ref().unwrap();
    assert_eq!(scan.generated_at, "2026-11-08T10:27:06Z");
}

#[test]
fn the_newest_scan_wins_after_a_redeploy() {
    let f = Fixture::new();
    scanned(&f);
    f.record("nixos", "skitarii", "20261108T120000Z", C, OTHER);
    let s = load(f.store());
    let scan = s.repos[0].hosts[0].scan.as_ref().unwrap();
    assert_eq!(scan.generated_at, "2026-11-09T08:00:00Z");
    assert_eq!(scan.deployed.status, "skipped");
    assert_eq!(scan.deployed.reason.as_deref(), Some("needs a build"));
}

#[test]
fn odd_fields_do_not_panic() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let odd = r#"{"status":"ok","fixed":{"solid":[{"id":"CVE-1","package":"a","version":"1","severity":""},{"id":"CVE-2","package":"b","version":"2","severity":"high","sources":["x"]},{"id":"CVE-3","package":"c","version":"3","severity":7.5}],"triage":[],"patch":[]},"new":{},"remaining":{},"kernel":{"from":1,"to":2}}"#;
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &format!(r#"{{"deployed":{{"status":"scanned","toplevel":"{S}"}}}}"#),
        odd,
        UPDATE0,
    );
    let s = load(f.store());
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    let scan = s.repos[0].hosts[0].scan.as_ref().unwrap();
    assert!(scan.deployed.cves.is_empty());
    assert_eq!(scan.main.status, "unknown");
    let tabularium_web::model::Comparison::Available(d) = &scan.deploy else {
        panic!("deploy comparison should be available");
    };
    assert_eq!(d.fixed_solid[0].severity, None);
    assert_eq!(d.fixed_solid[1].severity, None);
    assert_eq!(d.fixed_solid[2].severity, Some(7.5));
    assert!(d.fixed_solid[0].sources.is_empty());
    assert_eq!(d.fixed_solid[1].sources, ["x"]);
    assert!(d.uncertain.is_empty());
    assert!(d.bumps.is_none());
    assert_eq!(d.kernel, Some((1, 2)));
    assert!(!d.degraded);
    assert!(matches!(
        scan.update_cmp,
        tabularium_web::model::Comparison::Available(_)
    ));
}

#[test]
fn a_degraded_comparison_is_flagged() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let degraded = DEPLOY6.replace(
        r#""status":"ok","missingSources":[]"#,
        r#""status":"degraded","missingSources":["grype"]"#,
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        &degraded,
        UPDATE0,
    );
    let s = load(f.store());
    let scan = s.repos[0].hosts[0].scan.as_ref().unwrap();
    let tabularium_web::model::Comparison::Available(d) = &scan.deploy else {
        panic!("deploy comparison should be available");
    };
    assert!(d.degraded);
    assert_eq!(d.missing_sources, ["grype"]);
    assert_eq!(d.fixed_triage.len(), 5);
    assert_eq!(d.fixed_patch[0].severity, Some(3.2));
    assert_eq!(d.bumps.as_ref().unwrap()[0].to, "6.18.60");
}

#[test]
fn freshness_is_read_from_the_newest_export() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let hosts = r#"{"skitarii":{"status":"recorded","inputs":{"nixpkgs":{"status":"behind","days":15,"commits":11301}}}}"#;
    let inputs = r#"{"nixpkgs":{"branch":"nixos-unstable","upstream":{"status":"up-to-date","days":0,"commits":0}}}"#;
    f.freshness("nixos", "20261106T120000Z", "old", "{}", "{}");
    f.freshness("nixos", "20261107T215211Z", MAIN, hosts, inputs);
    let s = load(f.store());
    let fr = s.repos[0].freshness.as_ref().unwrap();
    assert_eq!(fr.generated_at, "2026-11-07T21:52:11Z");
    assert_eq!(fr.main_commit.as_deref(), Some(MAIN));
    assert_eq!(
        fr.inputs["nixpkgs"].branch.as_deref(),
        Some("nixos-unstable")
    );
    assert_eq!(
        fr.inputs["nixpkgs"]
            .upstream
            .as_ref()
            .unwrap()
            .status
            .as_deref(),
        Some("up-to-date")
    );
    let lag = fr.hosts["skitarii"].as_ref().unwrap();
    assert_eq!((lag.days, lag.commits), (Some(15), Some(11301)));
}

#[test]
fn an_sbom_is_attached_to_the_record_of_its_commit() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261101T000000Z", "c1", OTHER);
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    let s = load(f.store());
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    let r = &s.repos[0].hosts[0].records;
    let sbom = r[0].sbom.as_ref().unwrap();
    assert_eq!(sbom.commit, C);
    assert_eq!(sbom.components.len(), 3);
    assert_eq!(sbom.components[0].licences, ["LGPL-3.0-or-later"]);
    assert_eq!(sbom.components[1].licences, ["zlib custom"]);
    assert_eq!(sbom.components[2].licences, ["GPL-3.0-or-later"]);
    assert!(r[1].sbom.is_none());
}

#[test]
fn an_sbom_without_record_is_skipped_with_a_warning() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom("nixos", "skitarii", "deadbeef", COMPONENTS);
    let s = load(f.store());
    assert!(s.repos[0].hosts[0].records[0].sbom.is_none());
    assert_eq!(s.warnings.len(), 1);
    assert!(
        s.warnings[0].contains("deadbeef.cdx.json"),
        "{:?}",
        s.warnings
    );
}

#[test]
fn two_repositories_may_share_a_host_name() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.record("infra", "skitarii", "20261107T213427Z", C, S);
    let s = load(f.store());
    let names: Vec<&str> = s.repos.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["infra", "nixos"]);
    assert!(s.repos.iter().all(|r| r.hosts.len() == 1));
}

#[test]
fn store_reads_numeric_images() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.urgency(
        "nixos",
        "20261201T100000Z",
        r#"{"generatedAt":"2026-12-01T10:00:00Z","rule":{"kev":null},"hosts":{"skitarii":{"images":6},"web":{"images":{"declared":3,"scanned":2,"notScanned":[{"name":"db","reason":"x"}],"mainNotScanned":[]}}}}"#,
    );
    let s = load(f.store());
    let u = s.repos[0].urgency.as_ref().unwrap();
    let old = u.hosts["skitarii"].images.as_ref().unwrap();
    assert_eq!((old.declared, old.scanned), (6, 0));
    let new = u.hosts["web"].images.as_ref().unwrap();
    assert_eq!((new.declared, new.scanned), (3, 2));
    assert_eq!(new.not_scanned, [("db".to_string(), "x".to_string())]);
}

#[test]
fn urgency_reads_the_exception_fields_and_defaults_without_them() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.record("nixos", "clochette", "20261107T213427Z", C, S);
    f.urgency(
        "nixos",
        "20261201T100000Z",
        r#"{"generatedAt":"2026-12-01T10:00:00Z","rule":{"kev":null},"hosts":{"skitarii":{"coverage":"covered","urgent":[{"id":"CVE-2026-1","package":"bind","version":"1","exceptionExpired":"2026-11-30"}],"excepted":[{"id":"CVE-2026-2","package":"zlib","version":"1","exception":{"kind":"later","justification":null,"reason":"why","reviewBy":"2026-12-24","from":"x"}},{"id":"CVE-2026-3","package":"zlib","version":"1","exception":7}],"exceptions":{"unreadable":false,"invalid":[{"index":1,"vulnerability":null,"why":"bad"},{"index":"x"}],"nextReview":"2026-12-24"}},"clochette":{"coverage":"covered"}}}"#,
    );
    let s = load(f.store());
    let u = s.repos[0].urgency.as_ref().unwrap();
    let h = &u.hosts["skitarii"];
    assert_eq!(h.urgent[0].exception_expired.as_deref(), Some("2026-11-30"));
    assert_eq!(h.excepted.len(), 2);
    let x = h.excepted[0].exception.as_ref().unwrap();
    assert_eq!((x.kind.as_str(), x.reason.as_deref(), x.review_by.as_deref()), ("later", Some("why"), Some("2026-12-24")));
    assert!(h.excepted[1].exception.is_none());
    assert_eq!(h.exceptions.invalid, vec![(1, None, "bad".to_string())]);
    assert_eq!(h.exceptions.next_review.as_deref(), Some("2026-12-24"));
    let old = &u.hosts["clochette"];
    assert!(old.excepted.is_empty() && !old.exceptions.unreadable && old.exceptions.next_review.is_none());
}

#[test]
fn a_plus_in_a_directory_name_is_shown_as_a_slash() {
    let f = Fixture::new();
    f.record("github.com+o+web", "skitarii", "20261107T213427Z", C, S);
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let s = load(f.store());
    let names: Vec<&str> = s.repos.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["github.com/o/web", "nixos"]);
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}
