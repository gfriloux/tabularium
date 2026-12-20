mod common;
use common::*;

const HOSTS: &str = r#"{"skitarii":{"status":"recorded","inputs":{"nixpkgs":{"status":"behind","days":15,"commits":11301}}}}"#;
const INPUTS: &str = r#"{"nixpkgs":{"branch":"nixos-unstable","upstream":{"status":"behind","days":15,"commits":11301}}}"#;
const OTHER: &str =
    "/nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4";
const PAGE: &str = "host/nixos/skitarii.html";

fn cve(id: &str, package: &str, severity: &str, sources: &str) -> String {
    format!(
        r#"{{"id":"{id}","package":"{package}","version":"1.0","severity":{severity},"sources":{sources}}}"#
    )
}

/// Deployed state scanned on `toplevel` with the given CVE objects.
fn states_with(toplevel: &str, cves: &[String]) -> String {
    format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{toplevel}","cves":[{}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#,
        cves.join(",")
    )
}

fn recorded(f: &Fixture) {
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness("nixos", "20261107T215211Z", MAIN, HOSTS, INPUTS);
}

/// The text of `<section id="…">` up to its end.
fn section(page: &str, id: &str) -> String {
    let start = page
        .find(&format!("<section id=\"{id}\">"))
        .unwrap_or_else(|| panic!("no section {id} in {page}"));
    let rest = &page[start..];
    rest[..rest.find("</section>").expect("section end")].to_string()
}

fn rows(html: &str) -> usize {
    html.matches("<tr data-tier=").count()
}

const NONE: &str = r#"{"status":"ok","missingSources":[],"fixed":{"solid":[],"triage":[],"patch":[]},"new":{"solid":[],"triage":[]},"remaining":{"solid":[],"triage":[]},"uncertain":[],"kernel":{"from":1,"to":1},"bumps":[]}"#;

#[test]
fn header_states_the_deployment() {
    let f = Fixture::new();
    recorded(&f);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    let p = f.generate().read(PAGE);
    assert!(p.contains("<h1>skitarii</h1>"), "{p}");
    assert!(p.contains("<dt>repository</dt>\n<dd>nixos</dd>"), "{p}");
    assert!(
        p.contains("2026-11-07 21:34, commit 653ca74, nixpkgs 2026-10-20"),
        "{p}"
    );
    assert!(!p.contains("dirty</dd>"), "{p}");
    assert!(
        p.contains("<dt>behind main</dt>\n<dd><span class=\"warn\">15 d, 11301 c</span></dd>"),
        "{p}"
    );
    assert!(
        p.contains("<dt>scanned</dt>\n<dd>2026-11-08 10:27</dd>"),
        "{p}"
    );
    assert!(p.contains("3 components"), "{p}");
    assert!(
        p.contains(&format!(
            "href=\"../../sbom/nixos/skitarii/{C}.cdx.json\">download</a>"
        )),
        "{p}"
    );
}

#[test]
fn current_lists_the_deployed_cves_without_the_kernel() {
    let f = Fixture::new();
    recorded(&f);
    let states = states_with(
        S,
        &[
            cve("CVE-2026-1", "bind", "\"7.5\"", "[\"a\",\"b\"]"),
            cve("CVE-2026-2", "libraw", "\"9.0\"", "[\"a\"]"),
            cve("CVE-2026-3", "linux", "\"6.0\"", "[\"a\"]"),
        ],
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        NONE,
        NONE,
    );
    let p = f.generate().read(PAGE);
    let cve_sec = section(&p, "cve");
    let current = &cve_sec[cve_sec
        .find("<h3>current (2)</h3>")
        .expect("current heading")..];
    let current = &current[..current.find("<details>").expect("details")];
    assert!(current.contains("<table id=\"current\""), "{current}");
    assert_eq!(rows(current), 2, "{current}");
    assert!(current.contains("<tr data-tier=\"solid\" data-severity=\"7.5\">"));
    assert!(current.contains("<tr data-tier=\"triage\" data-severity=\"9.0\">"));
    assert!(!current.contains("CVE-2026-3"), "{current}");
    // High severity first.
    assert!(current.find("CVE-2026-2").unwrap() < current.find("CVE-2026-1").unwrap());
    assert!(current.contains("href=\"../../cve/CVE-2026-1.html\">CVE-2026-1</a>"));
    assert!(current.contains("a, b"), "{current}");
    assert!(
        cve_sec.contains("<summary>kernel: 1 entries, counted apart</summary>"),
        "{cve_sec}"
    );
    let details = &cve_sec[cve_sec.find("<details>").unwrap()..];
    assert!(
        details.contains("CVE-2026-3") && rows(details) == 1,
        "{details}"
    );
}

#[test]
fn a_missing_severity_shows_a_dash_and_sorts_last() {
    let f = Fixture::new();
    recorded(&f);
    let states = states_with(
        S,
        &[
            cve("CVE-2026-1", "bind", "null", "[\"a\"]"),
            cve("CVE-2026-2", "zlib", "\"1.0\"", "[\"a\"]"),
        ],
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        NONE,
        NONE,
    );
    let p = f.generate().read(PAGE);
    assert!(p.contains("data-severity=\"-\""), "{p}");
    assert!(p.find("CVE-2026-2").unwrap() < p.find("CVE-2026-1").unwrap());
}

#[test]
fn fixed_by_deploy_lists_the_three_tiers() {
    let f = Fixture::new();
    recorded(&f);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    let p = f.generate().read(PAGE);
    let cve_sec = section(&p, "cve");
    let start = cve_sec.find("<h3>fixed by deploy (6)").expect("heading");
    let end = cve_sec
        .find("<h3>fixed by update (0)")
        .expect("next heading");
    let part = &cve_sec[start..end];
    assert!(part.contains("id=\"fixed-by-deploy\""), "{part}");
    assert_eq!(rows(part), 6, "{part}");
    assert!(
        part.contains("<tr data-tier=\"patch\" data-severity=\"3.2\">"),
        "{part}"
    );
    assert_eq!(part.matches("data-tier=\"triage\"").count(), 5, "{part}");
    assert!(part.find("CVE-2026-94300").unwrap() < part.find("CVE-2025-46394").unwrap());
    assert!(!part.contains("[degraded"), "{part}");
}

#[test]
fn a_degraded_comparison_names_the_missing_sources() {
    let f = Fixture::new();
    recorded(&f);
    let degraded = DEPLOY6.replace("\"missingSources\":[]", "\"missingSources\":[\"grype\"]");
    let degraded = degraded.replace("\"status\":\"ok\"", "\"status\":\"degraded\"");
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        &degraded,
        UPDATE0,
    );
    let p = f.generate().read(PAGE);
    assert!(
        p.contains("<h3>fixed by deploy (6) [degraded: grype]</h3>"),
        "{p}"
    );
}

#[test]
fn new_lists_both_comparisons_and_uncertain_when_not_empty() {
    let f = Fixture::new();
    recorded(&f);
    let d = NONE.replace(
        "\"new\":{\"solid\":[],\"triage\":[]}",
        &format!(
            "\"new\":{{\"solid\":[{}],\"triage\":[]}}",
            cve("CVE-2026-10", "a", "\"5.0\"", "[]")
        ),
    );
    let u = NONE
        .replace(
            "\"new\":{\"solid\":[],\"triage\":[]}",
            &format!(
                "\"new\":{{\"solid\":[],\"triage\":[{}]}}",
                cve("CVE-2026-11", "b", "\"9.0\"", "[]")
            ),
        )
        .replace(
            "\"uncertain\":[]",
            &format!(
                "\"uncertain\":[{}]",
                cve("CVE-2026-12", "c", "\"4.0\"", "[]")
            ),
        );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        &d,
        &u,
    );
    let p = f.generate().read(PAGE);
    let cve_sec = section(&p, "cve");
    let start = cve_sec.find("<h3>new (2)</h3>").expect("new heading");
    let part = &cve_sec[start..];
    assert!(part.contains("deployed → main") && part.contains("main → update"));
    assert!(part.find("CVE-2026-10").unwrap() < part.find("CVE-2026-11").unwrap());
    assert!(part.contains("<h3>uncertain (1)</h3>"), "{part}");
    assert!(part.contains("CVE-2026-12"));
}

#[test]
fn no_uncertain_table_when_empty() {
    let f = Fixture::new();
    recorded(&f);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        NONE,
        NONE,
    );
    let p = f.generate().read(PAGE);
    assert!(!p.contains("uncertain"), "{p}");
}

#[test]
fn an_unavailable_comparison_gives_its_reason() {
    let f = Fixture::new();
    recorded(&f);
    let states = r#"{"deployed":{"status":"scanned","toplevel":"/nix/store/ddb38n9z26qmkh78my9sacgnaxd7cwi8-nixos-system-skitarii-26.11.20261020.02c087f","cves":[]},"main":{"status":"skipped","reason":"needs a local build of 12 derivations"},"update":{"status":"scanned"}}"#;
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        states,
        r#"{"status":"unavailable"}"#,
        r#"{"status":"unavailable"}"#,
    );
    let p = f.generate().read(PAGE);
    assert!(
        p.contains("deployed → main: unavailable (main: needs a local build of 12 derivations)"),
        "{p}"
    );
    assert!(
        p.contains("main → update: unavailable (main: needs a local build of 12 derivations)"),
        "{p}"
    );
    let cve_sec = section(&p, "cve");
    assert!(!cve_sec.contains("id=\"fixed-by-deploy\""), "{cve_sec}");
    assert!(!cve_sec.contains("<h3>fixed by deploy (0)"), "{cve_sec}");
}

#[test]
fn a_host_never_scanned_says_so() {
    let f = Fixture::new();
    f.record("nixos", "clochette", "20261107T213427Z", C, S);
    let p = f.generate().read("host/nixos/clochette.html");
    assert!(p.contains("no CVE scan (tabularium cve clochette)"), "{p}");
    assert!(!p.contains("id=\"current\""), "{p}");
    assert!(!p.contains("<table id=\"fixed"), "{p}");
    assert!(
        p.contains("<dd><span class=\"warn\">never</span></dd>"),
        "{p}"
    );
}

#[test]
fn a_skipped_deployed_state_gives_its_reason() {
    let f = Fixture::new();
    recorded(&f);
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
    let p = f.generate().read(PAGE);
    assert!(
        p.contains("deployed: needs a local build of 3 derivations"),
        "{p}"
    );
    assert!(!p.contains("id=\"current\""), "{p}");
    assert!(!p.contains("<details>"), "{p}");
}

#[test]
fn a_stale_scan_lists_nothing() {
    let f = Fixture::new();
    recorded(&f);
    let states = states_with(S, &[cve("CVE-2026-1", "bind", "\"7.5\"", "[\"a\"]")]);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        DEPLOY6,
        UPDATE0,
    );
    f.record("nixos", "skitarii", "20261110T000000Z", "c2abcdef", OTHER);
    let p = f.generate().read(PAGE);
    assert!(
        p.contains("CVE scan predates the last deploy (tabularium cve skitarii)"),
        "{p}"
    );
    assert!(!p.contains("CVE-2026-1"), "{p}");
    assert!(!p.contains("CVE-2026-94300"), "{p}");
    assert!(!p.contains("<table id=\"current\""), "{p}");
    assert!(!p.contains("bumps"), "{p}");
}

#[test]
fn components_come_from_the_current_sbom() {
    let f = Fixture::new();
    recorded(&f);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    let p = f.generate().read(PAGE);
    let comp = section(&p, "components");
    assert!(comp.contains("<h2>Components</h2>"), "{comp}");
    assert!(
        comp.contains("<td>libidn2</td><td>2.3.8</td><td>LGPL-3.0-or-later</td>"),
        "{comp}"
    );
    assert!(comp.contains("zlib custom"), "{comp}");
    assert!(comp.contains("GPL-3.0-or-later"), "{comp}");
    assert!(!comp.contains("earlier deployment"), "{comp}");
}

#[test]
fn a_component_without_licence_says_unknown() {
    let f = Fixture::new();
    recorded(&f);
    f.sbom(
        "nixos",
        "skitarii",
        C,
        r#"[{"name":"openssl","version":"3.0"}]"#,
    );
    let p = f.generate().read(PAGE);
    assert!(
        section(&p, "components").contains("<td>openssl</td><td>3.0</td><td>unknown</td>"),
        "{p}"
    );
}

#[test]
fn a_host_without_sbom_says_so() {
    let f = Fixture::new();
    recorded(&f);
    let p = f.generate().read(PAGE);
    assert!(
        section(&p, "components").contains("no SBOM (tabularium sbom skitarii)"),
        "{p}"
    );
    assert!(
        p.contains("<dt>SBOM</dt>\n<dd><span class=\"warn\">missing</span></dd>"),
        "{p}"
    );
}

#[test]
fn an_outdated_sbom_is_labelled_wherever_it_shows() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T100000Z", "c1abcdef", OTHER);
    f.sbom("nixos", "skitarii", "c1abcdef", COMPONENTS);
    f.record("nixos", "skitarii", "20261108T100000Z", C, S);
    let p = f.generate().read(PAGE);
    let label = "SBOM of an earlier deployment, 2026-11-07";
    assert!(p.contains(label), "{p}");
    assert!(section(&p, "components").contains(label), "{p}");
    let header = &p[..p.find("<section").unwrap()];
    assert!(header.contains(label), "{header}");
    assert!(section(&p, "components").contains("<td>libidn2</td>"));
}

#[test]
fn deployments_lists_every_record_with_its_sbom() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T100000Z", "c1abcdef0", OTHER);
    f.sbom("nixos", "skitarii", "c1abcdef0", COMPONENTS);
    f.record("nixos", "skitarii", "20261108T100000Z", C, S);
    let p = f.generate().read(PAGE);
    let dep = section(&p, "deployments");
    assert!(dep.contains("<h2>Deployments</h2>"), "{dep}");
    assert_eq!(dep.matches("<tr>").count(), 2 + 1, "{dep}");
    assert!(dep.contains("2026-11-08 10:00"), "{dep}");
    assert!(dep.contains("<td>653ca74</td>"), "{dep}");
    assert!(dep.contains("<td>c1abcde</td>"), "{dep}");
    assert!(
        dep.contains("<td>2026-11-05</td>") && dep.contains("<td>2026-10-20</td>"),
        "{dep}"
    );
    assert!(dep.contains("<td>no</td>"), "{dep}");
    assert!(
        dep.contains("href=\"../../sbom/nixos/skitarii/c1abcdef0.cdx.json\">download</a>"),
        "{dep}"
    );
    assert!(dep.contains("missing"), "{dep}");
    // Newest first.
    assert!(dep.find("653ca74").unwrap() < dep.find("c1abcde").unwrap());
}

#[test]
fn names_are_escaped() {
    let f = Fixture::new();
    recorded(&f);
    f.sbom(
        "nixos",
        "skitarii",
        C,
        r#"[{"name":"a<b>&\"c","version":"1","licenses":[]}]"#,
    );
    let states = r#"{"deployed":{"status":"skipped","reason":"<i>why</i> & \"x\""},"main":{"status":"scanned"},"update":{"status":"scanned"}}"#;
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
    let p = f.generate().read(PAGE);
    assert!(p.contains("a&lt;b&gt;&amp;&quot;c"), "{p}");
    assert!(!p.contains("a<b>"), "{p}");
    assert!(
        p.contains("&lt;i&gt;why&lt;/i&gt; &amp; &quot;x&quot;"),
        "{p}"
    );
    assert!(!p.contains("<i>why"), "{p}");
}

#[test]
fn a_cve_id_cannot_leave_the_site() {
    let f = Fixture::new();
    recorded(&f);
    let states = states_with(S, &[cve("../x<y", "bind", "\"7.5\"", "[\"a\"]")]);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        NONE,
        NONE,
    );
    let p = f.generate().read(PAGE);
    assert!(
        p.contains("href=\"../../cve/_._x_y.html\">../x&lt;y</a>"),
        "{p}"
    );
}

#[test]
fn bumps_are_none_unknown_or_a_table() {
    let f = Fixture::new();
    recorded(&f);
    // deploy: one bump; update: none.
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        DEPLOY6,
        UPDATE0,
    );
    let p = f.generate().read(PAGE);
    let b = &p[p
        .find("<h3>bumps of important packages</h3>")
        .expect("bumps heading")..];
    assert!(
        b.contains("<td>linux</td><td>6.18.57</td><td>6.18.60</td>"),
        "{b}"
    );
    assert!(b.contains("main → update: none"), "{b}");

    let f = Fixture::new();
    recorded(&f);
    let unknown = NONE.replace("\"bumps\":[]", "\"bumps\":null");
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        &unknown,
        NONE,
    );
    let p = f.generate().read(PAGE);
    assert!(p.contains("deployed → main: unknown"), "{p}");
    assert!(p.contains("main → update: none"), "{p}");
}

#[test]
fn kernel_counts_are_shown_next_to_each_comparison() {
    let f = Fixture::new();
    recorded(&f);
    let deploy = NONE.replace(
        r#""kernel":{"from":1,"to":1}"#,
        r#""kernel":{"from":193,"to":190}"#,
    );
    let update = NONE.replace(
        r#""kernel":{"from":1,"to":1}"#,
        r#""kernel":{"from":190,"to":188}"#,
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        &deploy,
        &update,
    );
    let p = f.generate().read(PAGE);
    let sec = section(&p, "cve");
    let at = |h: &str| sec.find(h).unwrap_or_else(|| panic!("no {h} in {sec}"));
    let k1 = at("<p>kernel: 193 → 190</p>");
    let k2 = at("<p>kernel: 190 → 188</p>");
    assert!(
        at("<h3>fixed by deploy") < k1 && k1 < at("<h3>fixed by update"),
        "{sec}"
    );
    assert!(
        at("<h3>fixed by update") < k2 && k2 < at("<h3>new"),
        "{sec}"
    );
}

#[test]
fn no_kernel_line_without_a_comparison_or_counts() {
    let f = Fixture::new();
    recorded(&f);
    let no_kernel = NONE.replace(r#""kernel":{"from":1,"to":1},"#, "");
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        &no_kernel,
        r#"{"status":"unavailable"}"#,
    );
    let p = f.generate().read(PAGE);
    assert!(!section(&p, "cve").contains("<p>kernel:"), "{p}");
}

#[test]
fn component_rows_say_whether_a_licence_is_known() {
    let f = Fixture::new();
    recorded(&f);
    f.sbom(
        "nixos",
        "skitarii",
        C,
        r#"[{"name":"openssl","version":"3.0"},{"name":"zlib","version":"1.3.1","licenses":[{"license":{"id":"Zlib"}}]}]"#,
    );
    let p = f.generate().read(PAGE);
    let comp = section(&p, "components");
    assert!(
        comp.contains("<tr data-licence=\"0\"><td>openssl</td>"),
        "{comp}"
    );
    assert!(
        comp.contains("<tr data-licence=\"1\"><td>zlib</td>"),
        "{comp}"
    );
}

#[test]
fn two_hosts_with_one_slug_give_one_page_and_a_warning() {
    let f = Fixture::new();
    f.record("nixos", "a b", "20261107T213427Z", C, S);
    f.record("nixos", "a_b", "20261107T213427Z", C, S);
    f.sbom("nixos", "a b", C, COMPONENTS);
    f.sbom("nixos", "a_b", C, COMPONENTS);
    let site = f.generate();
    let pages = site
        .files()
        .into_iter()
        .filter(|p| p.starts_with("host/nixos/"))
        .count();
    assert_eq!(pages, 1, "{:?}", site.files());
    assert!(
        site.stderr
            .contains("tabularium: host/nixos/a_b.html collides with another page, skipped"),
        "{}",
        site.stderr
    );
}

#[test]
fn behind_main_is_a_warning_when_stale_like_the_fleet_cell() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness("nixos", "20261106T000000Z", MAIN, HOSTS, INPUTS);
    let site = f.generate();
    let p = site.read(PAGE);
    assert!(
        p.contains("<dt>behind main</dt>\n<dd><span class=\"warn\">stale</span></dd>"),
        "{p}"
    );
    assert!(site
        .read("index.html")
        .contains("<span class=\"warn\">stale</span>"));
    let g = Fixture::new();
    g.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let p = g.generate().read(PAGE);
    assert!(p.contains("<dt>behind main</dt>\n<dd>?</dd>"), "{p}");
}

fn image_states() -> String {
    format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{S}","cves":[],"images":[{{"name":"web","image":"example.org/web:1.0@sha256:aa","digest":"sha256:aa","pinned":true,"status":"scanned","cves":[{{"id":"CVE-2026-20","package":"openssl","version":"1","severity":"9.8"}},{{"id":"CVE-2026-21","package":"zlib","version":"1","severity":"5.0"}},"junk"]}},{{"name":"<b>db</b>","image":"example.org/db:2","digest":null,"pinned":false,"status":"not scanned","reason":"registry unreadable","cves":null}}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#
    )
}

#[test]
fn images_section_on_host_page() {
    let f = Fixture::new();
    recorded(&f);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &image_states(),
        NONE,
        NONE,
    );
    let p = section(&f.generate().read(PAGE), "images");
    assert!(p.contains("<h2>Images</h2>"), "{p}");
    for h in ["name", "image", "pinned", "status", "CVE"] {
        assert!(p.contains(&format!(">{h}</th>")), "{h}: {p}");
    }
    assert!(p.contains("<td>web</td>"), "{p}");
    assert!(p.contains("example.org/web:1.0@sha256:aa"), "{p}");
    assert!(p.contains("<td>pinned</td>"), "{p}");
    assert!(p.contains("<td>tag only</td>"), "{p}");
    assert!(p.contains("not scanned (registry unreadable)"), "{p}");
    // Two readable CVEs and one malformed entry: the count is the export's.
    assert!(p.contains("<td class=\"num\" data-num>3</td>"), "{p}");
    assert!(p.contains("<td class=\"num\" data-num>-</td>"), "{p}");
    assert!(p.contains("&lt;b&gt;db&lt;/b&gt;"), "{p}");
    assert!(!p.contains("<b>db"), "{p}");
}

#[test]
fn images_section_absent_for_old_export() {
    let f = Fixture::new();
    recorded(&f);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states(S),
        NONE,
        NONE,
    );
    let p = f.generate().read(PAGE);
    assert!(!p.contains("id=\"images\""), "{p}");
}
