mod common;
use common::*;

const HOSTS: &str = r#"{"skitarii":{"status":"recorded","inputs":{"nixpkgs":{"status":"behind","days":15,"commits":11301}}}}"#;
const INPUTS: &str = r#"{"nixpkgs":{"branch":"nixos-unstable","upstream":{"status":"behind","days":15,"commits":11301}}}"#;
const OTHER: &str =
    "/nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4";

/// The `<tr>` line of a host, by its link.
fn row(index: &str, repo: &str, host: &str) -> String {
    let needle = format!("href=\"host/{repo}/{host}.html\"");
    index
        .lines()
        .find(|l| l.starts_with("<tr") && l.contains(&needle))
        .unwrap_or_else(|| panic!("no row for {host} in {index}"))
        .to_string()
}

fn scanned(f: &Fixture) {
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness("nixos", "20261107T215211Z", MAIN, HOSTS, INPUTS);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
}

#[test]
fn one_block_per_repository_with_its_upstream_lag() {
    let f = Fixture::new();
    scanned(&f);
    f.record("infra", "skitarii", "20261107T213427Z", C, S);
    let index = f.generate().read("index.html");
    let nixos = index.find("<h2>nixos</h2>").expect("nixos block");
    let infra = index.find("<h2>infra</h2>").expect("infra block");
    // Repositories are sorted by name.
    assert!(infra < nixos, "{index}");
    assert!(index.contains(
        "nixpkgs (nixos-unstable): behind upstream 15 d, 11301 c, checked 2026-11-07 21:52"
    ));
    assert!(index.contains("no freshness export"));
    assert!(index.contains("<p>1 host</p>"), "{index}");
    assert!(!index.contains("1 hosts"), "{index}");
}

#[test]
fn a_scanned_host_shows_its_figures() {
    let f = Fixture::new();
    scanned(&f);
    let index = f.generate().read("index.html");
    let r = row(&index, "nixos", "skitarii");
    assert!(
        r.contains("href=\"host/nixos/skitarii.html#fixed-by-deploy\">6<"),
        "{r}"
    );
    assert!(
        r.contains("href=\"host/nixos/skitarii.html#fixed-by-update\">0<"),
        "{r}"
    );
    assert!(r.contains("2026-11-08 10:27"), "{r}");
    assert!(r.contains("2026-11-07"), "{r}");
    assert!(r.contains("15 d, 11301 c"), "{r}");
}

#[test]
fn a_host_never_scanned_shows_question_marks_and_never() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness("nixos", "20261107T215211Z", MAIN, HOSTS, INPUTS);
    let index = f.generate().read("index.html");
    let r = row(&index, "nixos", "skitarii");
    assert_eq!(r.matches(">?<").count(), 8, "{r}");
    assert!(r.contains("never"), "{r}");
    assert!(!r.contains(">0<"), "{r}");
}

#[test]
fn a_stale_scan_hides_its_figures() {
    let f = Fixture::new();
    scanned(&f);
    f.record("nixos", "skitarii", "20261110T000000Z", "c2", OTHER);
    let index = f.generate().read("index.html");
    let r = row(&index, "nixos", "skitarii");
    assert!(r.contains("stale scan"), "{r}");
    assert!(!r.contains(">6<"), "{r}");
    assert!(r.contains("class=\"warn\""), "{r}");
}

#[test]
fn main_moved_is_marked() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness(
        "nixos",
        "20261109T080000Z",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        HOSTS,
        INPUTS,
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    let index = f.generate().read("index.html");
    assert!(row(&index, "nixos", "skitarii").contains("[main moved since scan]"));
}

// The export predates the scan: `main` moved before it, not since.
#[test]
fn a_freshness_export_older_than_the_scan_says_nothing_about_main() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness(
        "nixos",
        "20261107T215211Z",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        HOSTS,
        INPUTS,
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    let index = f.generate().read("index.html");
    assert!(!row(&index, "nixos", "skitarii").contains("main moved"));
}

#[test]
fn the_same_host_name_in_two_repositories_gives_two_links() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.record("infra", "skitarii", "20261107T213427Z", C, S);
    let index = f.generate().read("index.html");
    assert!(index.contains("href=\"host/nixos/skitarii.html\""));
    assert!(index.contains("href=\"host/infra/skitarii.html\""));
}

#[test]
fn sbom_column_has_three_states() {
    let f = Fixture::new();
    f.record("nixos", "current", "20261107T213427Z", C, S);
    f.sbom("nixos", "current", C, COMPONENTS);
    f.record("nixos", "outdated", "20261101T000000Z", "c1", OTHER);
    f.sbom("nixos", "outdated", "c1", COMPONENTS);
    f.record("nixos", "outdated", "20261107T213427Z", C, S);
    f.record("nixos", "missing", "20261107T213427Z", C, S);
    let index = f.generate().read("index.html");
    assert!(row(&index, "nixos", "current").contains(">ok<"));
    assert!(row(&index, "nixos", "outdated").contains(">outdated<"));
    let m = row(&index, "nixos", "missing");
    assert!(m.contains(">missing<") && m.contains("class=\"warn\""));
}

#[test]
fn names_with_markup_are_text() {
    let f = Fixture::new();
    f.record("nixos", "<b>x", "20261107T213427Z", C, S);
    let index = f.generate().read("index.html");
    assert!(!index.contains("<b>x"));
    assert!(index.contains("&lt;b&gt;x"));
}

#[test]
fn a_scanned_deployed_state_shows_its_cves_when_comparisons_are_unavailable() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let states = format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{S}","cves":[{{"id":"CVE-2026-1","package":"bind","version":"1.0","severity":"7.5","sources":["a","b"]}},{{"id":"CVE-2026-2","package":"zlib","version":"1.0","severity":"5.0","sources":["a"]}},{{"id":"CVE-2026-3","package":"linux","version":"6.18","severity":"6.0","sources":["a"]}}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#
    );
    let un = r#"{"status":"unavailable"}"#;
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        un,
        un,
    );
    let index = f.generate().read("index.html");
    let r = row(&index, "nixos", "skitarii");
    assert!(r.contains("skitarii.html#current\">2<"), "{r}");
    assert_eq!(r.matches("data-num>?<").count(), 7, "{r}");
    assert!(!r.contains("stale scan") && !r.contains("never"), "{r}");
}

#[test]
fn a_skipped_deployed_state_is_unavailable_not_stale() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let states = r#"{"deployed":{"status":"skipped","reason":"needs a local build of 3 derivations"},"main":{"status":"scanned"},"update":{"status":"scanned"}}"#;
    let un = r#"{"status":"unavailable"}"#;
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        states,
        un,
        un,
    );
    let index = f.generate().read("index.html");
    let r = row(&index, "nixos", "skitarii");
    assert_eq!(r.matches("data-num>?<").count(), 8, "{r}");
    assert!(!r.contains("stale scan") && !r.contains("never"), "{r}");
    assert!(r.contains("2026-11-08 10:27"), "{r}");
}

#[test]
fn fleet_marks_images_not_scanned() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness("nixos", "20261107T215211Z", MAIN, HOSTS, INPUTS);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    f.urgency(
        "nixos",
        "20261201T100000Z",
        r#"{"generatedAt":"2026-12-01T10:00:00Z","rule":{"kev":null},"hosts":{"skitarii":{"scan":"2026-11-08T10:27:06Z","coverage":"covered","unknown":[],"degraded":[],"urgent":[],"exploitedNoFix":[],"images":6}}}"#,
    );
    let index = f.generate().read("index.html");
    let r = row(&index, "nixos", "skitarii");
    assert!(r.contains("6 images not scanned"), "{r}");
}

#[test]
fn a_repository_key_is_shown_with_slashes_and_its_pages_are_linked() {
    let f = Fixture::new();
    f.record("github.com+o+web", "skitarii", "20261107T213427Z", C, S);
    f.cve(
        "github.com+o+web",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    let site = f.generate();
    let index = site.read("index.html");
    assert!(index.contains("<h2>github.com/o/web</h2>"), "{index}");
    assert!(!index.contains("github.com+o+web"), "{index}");
    let r = row(&index, "github.com_o_web", "skitarii");
    assert!(r.contains("skitarii"), "{r}");
    let page = site.read("host/github.com_o_web/skitarii.html");
    assert!(page.contains("github.com/o/web"), "{page}");
}
