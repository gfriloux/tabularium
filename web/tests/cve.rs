mod common;
use common::*;

const OTHER: &str =
    "/nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4";
const CLOCHETTE: &str =
    "/nix/store/22222222222222222222222222222222-nixos-system-clochette-26.11.20261020.02c087f";
const LIST: &str = "cve/index.html";
const UNAVAILABLE: &str = r#"{"status":"unavailable"}"#;

fn cve(id: &str, package: &str, severity: &str, sources: &str) -> String {
    format!(
        r#"{{"id":"{id}","package":"{package}","version":"1.0","severity":{severity},"sources":{sources}}}"#
    )
}

fn plain(id: &str, package: &str) -> String {
    cve(id, package, "\"7.5\"", "[\"a\",\"b\"]")
}

fn states_with(toplevel: &str, cves: &[String]) -> String {
    format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{toplevel}","cves":[{}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#,
        cves.join(",")
    )
}

/// A comparison with the given lists (JSON arrays of `{id,package,...}`).
fn diff(fixed: &[String], remaining: &[String], uncertain: &[String]) -> String {
    format!(
        r#"{{"status":"ok","missingSources":[],"fixed":{{"solid":[],"triage":[{}],"patch":[]}},"new":{{"solid":[],"triage":[]}},"remaining":{{"solid":[],"triage":[{}]}},"uncertain":[{}],"kernel":{{"from":1,"to":1}},"bumps":[]}}"#,
        fixed.join(","),
        remaining.join(","),
        uncertain.join(",")
    )
}

/// Scan `host` of repository `nixos`, deployed on `subject`.
fn scan(f: &Fixture, host: &str, subject: &str, cves: &[String], deploy: &str, update: &str) {
    f.record("nixos", host, "20261107T213427Z", C, subject);
    f.cve(
        "nixos",
        host,
        "20261108T102706Z",
        MAIN,
        &states_with(subject, cves),
        deploy,
        update,
    );
}

/// The `<tr>` lines of a page that mention `needle`.
fn lines(page: &str, needle: &str) -> Vec<String> {
    page.lines()
        .filter(|l| l.starts_with("<tr") && l.contains(needle))
        .map(str::to_string)
        .collect()
}

fn row(page: &str, needle: &str) -> String {
    let mut v = lines(page, needle);
    assert_eq!(v.len(), 1, "rows for {needle} in {page}");
    v.remove(0)
}

const SKITARII_LINK: &str = "href=\"../host/nixos/skitarii.html\"";

#[test]
fn coverage_counts_three_kinds_of_hosts() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind")],
        NONE,
        NONE,
    );
    // Scanned on another toplevel than the newest record.
    f.record("nixos", "redeployed", "20261107T213427Z", C, S);
    f.cve(
        "nixos",
        "redeployed",
        "20261108T102706Z",
        MAIN,
        &states(OTHER),
        NONE,
        NONE,
    );
    // A record without any scan.
    f.record("nixos", "clochette", "20261107T213427Z", C, CLOCHETTE);
    // Scanned, but the deployed state could not be.
    f.record("nixos", "ghost", "20261107T213427Z", C, S);
    f.cve(
        "nixos",
        "ghost",
        "20261108T102706Z",
        MAIN,
        r#"{"deployed":{"status":"failed","reason":"x"},"main":{"status":"scanned"},"update":{"status":"scanned"}}"#,
        UNAVAILABLE,
        UNAVAILABLE,
    );
    let p = f.generate().read(LIST);
    assert!(
        p.contains("<p>scanned 1 of 4 hosts, 1 stale scan, 2 never scanned</p>"),
        "{p}"
    );
}

const NONE: &str = r#"{"status":"ok","missingSources":[],"fixed":{"solid":[],"triage":[],"patch":[]},"new":{"solid":[],"triage":[]},"remaining":{"solid":[],"triage":[]},"uncertain":[],"kernel":{"from":1,"to":1},"bumps":[]}"#;

#[test]
fn coverage_line_has_no_zero_parts() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind")],
        NONE,
        NONE,
    );
    let p = f.generate().read(LIST);
    assert!(p.contains("<p>scanned 1 of 1 hosts</p>"), "{p}");
    assert!(
        !p.contains("stale scan") && !p.contains("never scanned"),
        "{p}"
    );
}

#[test]
fn a_cve_fixed_by_deploy_is_fixed_after_update_too() {
    let f = Fixture::new();
    let c = plain("CVE-2026-1", "bind");
    scan(
        &f,
        "skitarii",
        S,
        &[c.clone()],
        &diff(&[c], &[], &[]),
        UNAVAILABLE,
    );
    let site = f.generate();
    let r = row(&site.read("cve/CVE-2026-1.html"), SKITARII_LINK);
    assert!(r.contains("<td>fixed</td><td>fixed</td>"), "{r}");
    let list = site.read(LIST);
    let l = row(&list, "href=\"CVE-2026-1.html\"");
    assert!(
        l.ends_with("<td class=\"num\" data-num>1</td><td class=\"num\" data-num>1</td></tr>"),
        "{l}"
    );
}

#[test]
fn a_remaining_cve_fixed_by_update() {
    let f = Fixture::new();
    let c = plain("CVE-2026-1", "bind");
    scan(
        &f,
        "skitarii",
        S,
        &[c.clone()],
        &diff(&[], &[c.clone()], &[]),
        &diff(&[c], &[], &[]),
    );
    let site = f.generate();
    let r = row(&site.read("cve/CVE-2026-1.html"), SKITARII_LINK);
    assert!(r.contains("<td>still affected</td><td>fixed</td>"), "{r}");
    let l = row(&site.read(LIST), "href=\"CVE-2026-1.html\"");
    assert!(
        l.ends_with("<td class=\"num\" data-num>0</td><td class=\"num\" data-num>1</td></tr>"),
        "{l}"
    );
}

#[test]
fn an_uncertain_deploy_is_shown_as_such() {
    let f = Fixture::new();
    let c = plain("CVE-2026-1", "bind");
    scan(
        &f,
        "skitarii",
        S,
        &[c.clone()],
        &diff(&[], &[], &[c]),
        UNAVAILABLE,
    );
    let r = row(&f.generate().read("cve/CVE-2026-1.html"), SKITARII_LINK);
    assert!(r.contains("<td>uncertain</td><td>?</td>"), "{r}");
}

#[test]
fn an_unavailable_deploy_comparison_is_unknown() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind")],
        UNAVAILABLE,
        UNAVAILABLE,
    );
    let site = f.generate();
    let r = row(&site.read("cve/CVE-2026-1.html"), SKITARII_LINK);
    assert!(r.contains("<td>?</td><td>?</td>"), "{r}");
    assert!(!r.contains("still affected") && !r.contains("fixed"), "{r}");
    let l = row(&site.read(LIST), "href=\"CVE-2026-1.html\"");
    assert!(!l.contains("still affected"), "{l}");
}

#[test]
fn kernel_entries_show_a_dash() {
    let f = Fixture::new();
    let k = cve("CVE-2026-3", "linux", "\"6.0\"", "[\"a\"]");
    scan(
        &f,
        "skitarii",
        S,
        &[k.clone(), plain("CVE-2026-1", "bind")],
        &diff(&[k], &[], &[]),
        NONE,
    );
    let site = f.generate();
    let list = site.read(LIST);
    let l = row(&list, "href=\"CVE-2026-3.html\"");
    assert!(
        l.starts_with("<tr data-kernel data-severity=\"6.0\">"),
        "{l}"
    );
    assert!(
        l.ends_with("<td class=\"num\" data-num>-</td><td class=\"num\" data-num>-</td></tr>"),
        "{l}"
    );
    assert!(!row(&list, "href=\"CVE-2026-1.html\"").contains("data-kernel"));
    let r = row(&site.read("cve/CVE-2026-3.html"), SKITARII_LINK);
    assert!(r.contains("<td>-</td><td>-</td>"), "{r}");
}

#[test]
fn the_same_cve_on_two_packages_of_one_host_gives_two_rows_on_one_page() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind"), plain("CVE-2026-1", "libraw")],
        NONE,
        NONE,
    );
    let site = f.generate();
    let p = site.read("cve/CVE-2026-1.html");
    assert_eq!(lines(&p, SKITARII_LINK).len(), 2, "{p}");
    assert!(
        p.contains("<td>bind</td>") && p.contains("<td>libraw</td>"),
        "{p}"
    );
    assert!(p.contains("1 affected, 0 clear, 0 not covered"), "{p}");
    let list = site.read(LIST);
    assert_eq!(lines(&list, "href=\"CVE-2026-1.html\"").len(), 1, "{list}");
    let l = row(&list, "href=\"CVE-2026-1.html\"");
    assert!(l.contains("<td>bind, libraw</td>"), "{l}");
    assert!(l.contains("<td class=\"num\" data-num>1</td>"), "{l}");
}

#[test]
fn hosts_not_covered_are_listed_as_such() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind")],
        NONE,
        NONE,
    );
    scan(&f, "okay", S, &[], NONE, NONE);
    f.record("nixos", "clochette", "20261107T213427Z", C, CLOCHETTE);
    f.record("nixos", "redeployed", "20261107T213427Z", C, S);
    f.cve(
        "nixos",
        "redeployed",
        "20261108T102706Z",
        MAIN,
        &states_with(OTHER, &[plain("CVE-2026-1", "bind")]),
        NONE,
        NONE,
    );
    let p = f.generate().read("cve/CVE-2026-1.html");
    assert!(p.contains("1 affected, 1 clear, 2 not covered"), "{p}");
    let c = row(&p, "href=\"../host/nixos/clochette.html\"");
    assert!(c.contains("not scanned"), "{c}");
    assert_eq!(c.matches("<td>?</td>").count(), 5, "{c}");
    let r = row(&p, "href=\"../host/nixos/redeployed.html\"");
    assert!(r.contains("stale scan"), "{r}");
    // The stale scan's own CVE is not counted as a finding.
    assert!(!r.contains("bind"), "{r}");
    assert_eq!(
        lines(&p, "href=\"../host/nixos/okay.html\"").len(),
        1,
        "{p}"
    );
}

#[test]
fn the_only_remote_reference_of_the_site_is_nvd() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind"), plain("GHSA-xxxx", "zlib")],
        NONE,
        NONE,
    );
    let site = f.generate();
    let nvd = "https://nvd.nist.gov/vuln/detail/";
    let mut seen = 0;
    for file in site.files() {
        let text = site.read(&file);
        for (i, _) in text.match_indices("http") {
            assert!(text[i..].starts_with(nvd), "{file}: {}", &text[i..i + 40]);
            seen += 1;
        }
        if file == "style.css" {
            assert!(
                !text.contains("url(") && !text.contains("@import"),
                "{text}"
            );
        }
    }
    assert_eq!(seen, 1);
    let p = site.read("cve/CVE-2026-1.html");
    assert!(
        p.contains(
            "<a href=\"https://nvd.nist.gov/vuln/detail/CVE-2026-1\" rel=\"noreferrer noopener\">"
        ),
        "{p}"
    );
}

#[test]
fn an_id_that_is_not_a_cve_has_no_nvd_link() {
    let f = Fixture::new();
    scan(&f, "skitarii", S, &[plain("GHSA-xxxx", "bind")], NONE, NONE);
    let p = f.generate().read("cve/GHSA-xxxx.html");
    assert!(p.contains("GHSA-xxxx"), "{p}");
    assert!(!p.contains("nvd.nist.gov"), "{p}");
}

#[test]
fn an_unsafe_id_stays_inside_the_site() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("../../etc/x", "bind")],
        NONE,
        NONE,
    );
    let out = f.store().parent().unwrap().join("o").join("site");
    let run = f.generate_to(&out);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let page = out.join("cve/_._.._etc_x.html");
    assert!(page.is_file(), "missing {}", page.display());
    let root = f.store().parent().unwrap();
    let mut names: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["o", "store"]);
    assert_eq!(std::fs::read_dir(root.join("o")).unwrap().count(), 1);
    let list = std::fs::read_to_string(out.join(LIST)).unwrap();
    assert!(list.contains("href=\"_._.._etc_x.html\""), "{list}");
    assert!(!list.contains("nvd.nist.gov"), "{list}");
}

#[test]
fn no_scanned_host_gives_an_explicit_empty_list() {
    let f = Fixture::new();
    f.record("nixos", "clochette", "20261107T213427Z", C, CLOCHETTE);
    let p = f.generate().read(LIST);
    assert!(
        p.contains("No host is scanned yet (tabularium cve &lt;host&gt;)"),
        "{p}"
    );
    assert!(p.contains("scanned 0 of 1 hosts, 1 never scanned"), "{p}");
    assert!(!p.contains("<table"), "{p}");
}

#[test]
fn an_empty_store_still_has_the_list() {
    let site = Fixture::new().generate();
    let p = site.read(LIST);
    assert!(p.contains("scanned 0 of 0 hosts"), "{p}");
    assert!(p.contains("No host is scanned yet"), "{p}");
    assert!(site.read("index.html").contains("href=\"cve/index.html\""));
}

#[test]
fn the_list_is_sorted_by_severity_then_id() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[
            cve("CVE-2026-1", "a", "null", "[\"a\"]"),
            cve("CVE-2026-3", "b", "\"5.0\"", "[\"a\"]"),
            cve("CVE-2026-2", "c", "\"9.0\"", "[\"a\"]"),
            cve("CVE-2026-4", "d", "\"5.0\"", "[\"a\"]"),
        ],
        NONE,
        NONE,
    );
    let p = f.generate().read(LIST);
    let at = |id: &str| p.find(&format!("href=\"CVE-{}.html\"", &id[4..])).unwrap();
    assert!(at("CVE-2026-2") < at("CVE-2026-3"));
    assert!(at("CVE-2026-3") < at("CVE-2026-4"));
    assert!(at("CVE-2026-4") < at("CVE-2026-1"));
}

#[test]
fn every_host_of_the_store_has_a_row_on_a_cve_page() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-2026-1", "bind")],
        NONE,
        NONE,
    );
    scan(&f, "okay", S, &[], NONE, NONE);
    f.record("nixos", "clochette", "20261107T213427Z", C, CLOCHETTE);
    let p = f.generate().read("cve/CVE-2026-1.html");
    let host_rows: Vec<String> = lines(&p, "href=\"../host/");
    assert_eq!(host_rows.len(), 3, "{p}");
    assert!(p.contains("1 affected, 1 clear, 1 not covered"), "{p}");
    // Affected, then clear, then not covered.
    assert!(host_rows[0].contains("skitarii"), "{p}");
    assert!(host_rows[1].contains("okay"), "{p}");
    assert!(host_rows[2].contains("clochette"), "{p}");
    let clear = &host_rows[1];
    assert!(clear.contains("<td>clear</td>"), "{clear}");
    assert!(clear.contains("2026-11-08 10:27"), "{clear}");
    assert!(
        !clear.contains('?') && !clear.contains("not scanned"),
        "{clear}"
    );
    assert_eq!(clear.matches("<td>-</td>").count(), 4, "{clear}");
}

#[test]
fn a_cve_named_index_does_not_replace_the_list() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("index", "bind"), plain("CVE-2026-1", "bind")],
        NONE,
        NONE,
    );
    let site = f.generate();
    let p = site.read(LIST);
    assert!(p.contains("<h1>CVE</h1>"), "{p}");
    assert!(p.contains("CVE-2026-1"), "{p}");
    assert!(
        site.stderr
            .contains("tabularium: cve/index.html collides with another page, skipped"),
        "{}",
        site.stderr
    );
}

#[test]
fn two_ids_with_one_slug_give_one_page_and_a_warning() {
    let f = Fixture::new();
    scan(
        &f,
        "skitarii",
        S,
        &[plain("CVE-1/x", "bind"), plain("CVE-1_x", "bind")],
        NONE,
        NONE,
    );
    let site = f.generate();
    let pages = site
        .files()
        .into_iter()
        .filter(|p| p.starts_with("cve/CVE-1_x"))
        .count();
    assert_eq!(pages, 1);
    assert_eq!(
        site.stderr
            .matches("tabularium: cve/CVE-1_x.html collides with another page, skipped")
            .count(),
        1,
        "{}",
        site.stderr
    );
}

#[test]
fn markup_in_a_package_and_a_host_is_shown_as_text() {
    let f = Fixture::new();
    scan(
        &f,
        "a<b>&c",
        S,
        &[plain("CVE-2026-1", "a<b>&\\\"c")],
        NONE,
        NONE,
    );
    let site = f.generate();
    for rel in [LIST, "cve/CVE-2026-1.html"] {
        let p = site.read(rel);
        assert!(p.contains("a&lt;b&gt;&amp;&quot;c"), "{rel}: {p}");
        if rel != LIST {
            assert!(p.contains("a&lt;b&gt;&amp;c"), "{rel}: {p}");
        }
        assert!(!p.contains("a<b>"), "{rel}: {p}");
    }
}
