mod common;
use common::*;

const HOSTS: &str = r#"{"skitarii":{"status":"recorded","inputs":{"nixpkgs":{"status":"behind","days":15,"commits":11301}}}}"#;
const INPUTS: &str = r#"{"nixpkgs":{"branch":"nixos-unstable","upstream":{"status":"behind","days":15,"commits":11301}}}"#;
/// The scan time of `scanned`, as the urgency export names it.
const SCAN: &str = "2026-11-08T10:27:06Z";
const URGENT_ID: &str = "CVE-2026-94300";
const KEV_ID: &str = "CVE-2026-55555";

/// Deployed state with one fixed-by-deploy CVE and one exploited one.
fn deployed_states() -> String {
    format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{S}","cves":[{{"id":"{URGENT_ID}","package":"bind","version":"1.0","severity":"8.1","sources":["a","b"]}},{{"id":"{KEV_ID}","package":"openssl","version":"3.0","severity":"7.5","sources":["a"]}}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#
    )
}

fn scanned(f: &Fixture) {
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.freshness("nixos", "20261107T215211Z", MAIN, HOSTS, INPUTS);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &deployed_states(),
        DEPLOY6,
        UPDATE0,
    );
}

fn entry(id: &str, package: &str, severity: &str, extra: &str) -> String {
    format!(r#"{{"id":"{id}","package":"{package}","version":"1.0","severity":{severity}{extra}}}"#)
}

fn urgent_entry(id: &str, package: &str) -> String {
    entry(
        id,
        package,
        "9.8",
        r#","tier":"solid","action":"deploy","reasons":["severity","KEV"]"#,
    )
}

/// A predicate with one host, `skitarii`.
fn predicate(host_json: &str, kev: &str) -> String {
    format!(
        r#"{{"repository":"nixos","generatedAt":"2026-12-01T10:00:00Z","rule":{{"severity":9.0,"kev":{kev}}},"hosts":{{"skitarii":{host_json}}}}}"#
    )
}

const KEV: &str = r#"{"catalogVersion":"2026.12.04","count":1200}"#;

fn host_json(scan: &str, unknown: &str, degraded: &str, urgent: &str, exploited: &str) -> String {
    format!(
        r#"{{"scan":"{scan}","scanAgeDays":23,"coverage":"covered","unknown":{unknown},"degraded":{degraded},"urgent":[{urgent}],"exploitedNoFix":[{exploited}]}}"#
    )
}

fn covered_urgency(f: &Fixture) {
    let h = host_json(
        SCAN,
        "[]",
        "[]",
        &urgent_entry(URGENT_ID, "bind"),
        &entry(KEV_ID, "openssl", "7.5", ""),
    );
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
}

/// The `<tr>` line of a host, by its link.
fn row(index: &str, host: &str) -> String {
    let needle = format!("href=\"host/nixos/{host}.html\"");
    index
        .lines()
        .find(|l| l.starts_with("<tr") && l.contains(&needle))
        .unwrap_or_else(|| panic!("no row for {host} in {index}"))
        .to_string()
}

/// Cells of a row, tags removed.
fn cells(row: &str) -> Vec<String> {
    row.split("<td")
        .skip(1)
        .map(|c| {
            let c = c.split_once('>').unwrap().1;
            let mut out = String::new();
            let mut in_tag = false;
            for ch in c.chars() {
                match ch {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    c if !in_tag => out.push(c),
                    _ => {}
                }
            }
            out.replace("</td", "")
        })
        .collect()
}

const URGENT_COL: usize = 3;
const SEVERE_COL: usize = 4;
const NO_FIX_COL: usize = 5;
const EXPLOITED_COL: usize = 6;

#[test]
fn fleet_shows_the_urgent_and_exploited_cells() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let index = f.generate().read("index.html");
    let r = row(&index, "skitarii");
    assert!(
        r.contains("<span class=\"warn\"><a href=\"host/nixos/skitarii.html#urgent\">1</a></span>"),
        "{r}"
    );
    assert!(
        r.contains(
            "<span class=\"warn\"><a href=\"host/nixos/skitarii.html#exploited\">1</a></span>"
        ),
        "{r}"
    );
    let c = cells(&r);
    assert_eq!(c[URGENT_COL], "1", "{r}");
    assert_eq!(c[EXPLOITED_COL], "1", "{r}");
    assert!(
        index.contains("urgency computed 2026-12-01 10:00, KEV catalogue 2026.12.04"),
        "{index}"
    );
}

#[test]
fn a_zero_figure_is_not_a_warning() {
    let f = Fixture::new();
    scanned(&f);
    let h = host_json(SCAN, "[]", "[]", "", "");
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let r = row(&f.generate().read("index.html"), "skitarii");
    let c = cells(&r);
    assert_eq!(c[URGENT_COL], "0", "{r}");
    assert_eq!(c[EXPLOITED_COL], "0", "{r}");
    assert!(
        !r.contains("class=\"warn\"><a href=\"host/nixos/skitarii.html#urgent"),
        "{r}"
    );
}

#[test]
fn without_the_catalogue_exploited_is_unknown() {
    let f = Fixture::new();
    scanned(&f);
    let h = host_json(SCAN, "[]", "[]", "", "");
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, "null"));
    let index = f.generate().read("index.html");
    let c = cells(&row(&index, "skitarii"));
    assert_eq!(c[URGENT_COL], "0");
    assert_eq!(c[EXPLOITED_COL], "?");
    assert!(index.contains("KEV catalogue unavailable"), "{index}");
}

#[test]
fn fleet_without_urgency_export_shows_question_marks_and_says_so() {
    let f = Fixture::new();
    scanned(&f);
    let index = f.generate().read("index.html");
    let c = cells(&row(&index, "skitarii"));
    assert_eq!(c[URGENT_COL], "?");
    assert_eq!(c[EXPLOITED_COL], "?");
    assert!(
        index.contains("no urgency computed (tabularium urgent)"),
        "{index}"
    );
}

#[test]
fn a_scan_newer_than_the_urgency_export_shows_outdated_not_the_old_figure() {
    let f = Fixture::new();
    scanned(&f);
    // The export was computed from an older scan.
    let h = host_json(
        "2026-11-07T00:00:00Z",
        "[]",
        "[]",
        &urgent_entry(URGENT_ID, "bind"),
        &entry(KEV_ID, "openssl", "7.5", ""),
    );
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let site = f.generate();
    let index = site.read("index.html");
    let r = row(&index, "skitarii");
    let c = cells(&r);
    assert_eq!(c[URGENT_COL], "outdated (tabularium urgent)", "{r}");
    assert_eq!(c[EXPLOITED_COL], "-", "{r}");
    assert!(
        r.contains("<span class=\"warn\">outdated (tabularium urgent)</span>"),
        "{r}"
    );
    let host = site.read("host/nixos/skitarii.html");
    assert!(
        host.contains("urgency outdated (tabularium urgent)"),
        "{host}"
    );
    assert!(!host.contains("id=\"urgent-table\""), "{host}");
    assert!(!host.contains("[urgent]"), "{host}");
    let cve = site.read(&format!("cve/{URGENT_ID}.html"));
    assert!(!cve.contains("[urgent]"), "{cve}");
}

#[test]
fn a_host_missing_from_the_export_shows_question_marks() {
    let f = Fixture::new();
    scanned(&f);
    f.record("nixos", "clochette", "20261107T213427Z", C, S);
    covered_urgency(&f);
    let index = f.generate().read("index.html");
    let c = cells(&row(&index, "clochette"));
    assert_eq!(c[URGENT_COL], "?");
    assert_eq!(c[EXPLOITED_COL], "?");
}

#[test]
fn host_lists_urgent_then_exploited_with_action_and_reason() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let host = f.generate().read("host/nixos/skitarii.html");
    let urgent = host
        .find("<h3 id=\"urgent\">urgent (1)</h3>")
        .expect("urgent");
    let exploited = host
        .find("<h3 id=\"exploited\">exploited, no fix (1)</h3>")
        .expect("exploited");
    let filters = host.find("<form class=\"filters\"").expect("filters");
    let current = host.find("<table id=\"current\"").unwrap();
    assert!(
        urgent < exploited && exploited < filters && filters < current,
        "{host}"
    );
    let t = &host[host.find("<table id=\"urgent-table\"").unwrap()..];
    let t = &t[..t.find("</table>").unwrap()];
    for h in ["severity", "CVE", "package", "version", "action", "why"] {
        assert!(
            t.contains(&format!("<th")) && t.contains(&format!(">{h}</th>")),
            "{h}: {t}"
        );
    }
    assert!(t.contains("bind"), "{t}");
    assert!(t.contains("deploy"), "{t}");
    assert!(t.contains("severity, KEV"), "{t}");
    assert!(t.contains(&format!("cve/{URGENT_ID}.html")), "{t}");
    let e = &host[host.find("<table id=\"exploited-table\"").unwrap()..];
    let e = &e[..e.find("</table>").unwrap()];
    assert!(e.contains("openssl"), "{e}");
    assert!(!e.contains(">action</th>"), "{e}");
    // The urgent row carries its marker in the table of fixes.
    let fixed = &host[host.find("<table id=\"fixed-by-deploy\"").unwrap()..];
    let fixed = &fixed[..fixed.find("</table>").unwrap()];
    assert!(
        fixed.contains("bind <span class=\"warn\">[urgent]</span>"),
        "{fixed}"
    );
    assert!(!fixed.contains("busybox <span"), "{fixed}");
}

#[test]
fn host_without_urgency_says_how_to_compute_it() {
    let f = Fixture::new();
    scanned(&f);
    let host = f.generate().read("host/nixos/skitarii.html");
    assert!(
        host.contains("no urgency computed (tabularium urgent)"),
        "{host}"
    );
    assert!(!host.contains("id=\"urgent-table\""), "{host}");
    assert!(!host.contains("id=\"exploited-table\""), "{host}");
}

#[test]
fn a_partial_urgency_shows_its_unknown_comparison() {
    let f = Fixture::new();
    scanned(&f);
    let h = host_json(SCAN, r#"["update"]"#, "[]", "", "");
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let c = cells(&row(&f.generate().read("index.html"), "skitarii"));
    assert_eq!(c[URGENT_COL], "0 [update unknown]");
    let h = host_json(SCAN, r#"["deploy","update"]"#, "[]", "", "");
    f.urgency("nixos", "20261202T100000Z", &predicate(&h, KEV));
    let c = cells(&row(&f.generate().read("index.html"), "skitarii"));
    assert_eq!(c[URGENT_COL], "?");
    let h = host_json(SCAN, r#"["deploy"]"#, r#"["update"]"#, "", "");
    f.urgency("nixos", "20261203T100000Z", &predicate(&h, KEV));
    let c = cells(&row(&f.generate().read("index.html"), "skitarii"));
    assert_eq!(c[URGENT_COL], "0 [deploy unknown] [degraded]");
}

#[test]
fn a_host_not_covered_by_its_scan_shows_question_marks() {
    let f = Fixture::new();
    scanned(&f);
    let h = format!(
        r#"{{"scan":"{SCAN}","scanAgeDays":1,"coverage":"stale","unknown":[],"degraded":[]}}"#
    );
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let c = cells(&row(&f.generate().read("index.html"), "skitarii"));
    assert_eq!(c[URGENT_COL], "?");
    assert_eq!(c[EXPLOITED_COL], "?");
}

#[test]
fn the_newest_urgency_export_wins() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let h = host_json(SCAN, "[]", "[]", "", "");
    f.urgency("nixos", "20261202T100000Z", &predicate(&h, KEV));
    let c = cells(&row(&f.generate().read("index.html"), "skitarii"));
    assert_eq!(c[URGENT_COL], "0");
}

#[test]
fn an_unreadable_newest_urgency_export_is_skipped_with_a_warning() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    f.write("nixos/urgency/20261202T100000Z.json", "not json");
    let site = f.generate();
    assert!(
        site.stderr
            .contains("20261202T100000Z.json is unreadable, skipped"),
        "{}",
        site.stderr
    );
    let index = site.read("index.html");
    let c = cells(&row(&index, "skitarii"));
    assert_eq!(c[URGENT_COL], "?");
    assert!(
        index.contains("no urgency computed (tabularium urgent)"),
        "{index}"
    );
}

#[test]
fn cve_pages_mark_urgent_and_exploited_entries_per_host() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let site = f.generate();
    let urgent = site.read(&format!("cve/{URGENT_ID}.html"));
    assert!(
        urgent.contains("bind <span class=\"warn\">[urgent]</span>"),
        "{urgent}"
    );
    let kev = site.read(&format!("cve/{KEV_ID}.html"));
    assert!(
        kev.contains("openssl <span class=\"warn\">[exploited, no fix]</span>"),
        "{kev}"
    );
    assert!(!kev.contains("[urgent]"), "{kev}");
}

#[test]
fn markup_in_an_urgency_entry_is_shown_as_text() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let evil = r#"a<b>&\"c"#;
    let states = format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{S}","cves":[{{"id":"CVE-2026-1","package":"{evil}","version":"1.0","severity":"9.9","sources":["a","b"]}}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#
    );
    let deploy = format!(
        r#"{{"status":"ok","missingSources":[],"fixed":{{"solid":[{}],"triage":[],"patch":[]}},"new":{{"solid":[],"triage":[]}},"remaining":{{"solid":[],"triage":[]}},"uncertain":[],"kernel":{{"from":1,"to":1}},"bumps":[]}}"#,
        entry("CVE-2026-1", evil, "9.9", "")
    );
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        &deploy,
        UPDATE0,
    );
    let h = host_json(
        SCAN,
        "[]",
        "[]",
        &urgent_entry("CVE-2026-1", evil),
        &entry("CVE-2026-1", evil, "9.9", ""),
    );
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let site = f.generate();
    for rel in ["host/nixos/skitarii.html", "cve/CVE-2026-1.html"] {
        let page = site.read(rel);
        assert!(page.contains("a&lt;b&gt;&amp;&quot;c"), "{rel}: {page}");
        assert!(!page.contains("a<b>"), "{rel}: {page}");
    }
}

#[test]
fn an_odd_urgency_export_does_not_panic() {
    let cases = [
        // hosts is not an object
        r#"{"generatedAt":"2026-12-01T10:00:00Z","rule":{"kev":null},"hosts":[1,2]}"#.to_string(),
        // the lists are missing, the severity is not a number
        format!(
            r#"{{"generatedAt":"2026-12-01T10:00:00Z","rule":{{"kev":{KEV}}},"hosts":{{"skitarii":{{"scan":"{SCAN}","coverage":"covered","urgent":[{{"id":"CVE-2026-94300","package":"bind","severity":"high","reasons":"KEV"}},{{"nope":1}}]}}}}}}"#
        ),
        // the predicate is not an object
        r#"[1]"#.to_string(),
        // the host entry is a string
        r#"{"hosts":{"skitarii":"x"},"rule":"x"}"#.to_string(),
    ];
    for (i, case) in cases.iter().enumerate() {
        let f = Fixture::new();
        scanned(&f);
        f.urgency("nixos", "20261201T100000Z", case);
        let site = f.generate();
        let index = site.read("index.html");
        assert!(row(&index, "skitarii").contains("<td"), "case {i}");
        let host = site.read("host/nixos/skitarii.html");
        assert!(host.contains("<h2>CVE</h2>"), "case {i}");
    }
}

#[test]
fn an_odd_entry_keeps_its_severity_unknown() {
    let f = Fixture::new();
    scanned(&f);
    let h = format!(
        r#"{{"scan":"{SCAN}","coverage":"covered","unknown":[],"degraded":[],"urgent":[{}],"exploitedNoFix":[]}}"#,
        entry(URGENT_ID, "bind", r#""high""#, "")
    );
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let host = f.generate().read("host/nixos/skitarii.html");
    assert!(host.contains("<h3 id=\"urgent\">urgent (1)</h3>"), "{host}");
    let t = &host[host.find("<table id=\"urgent-table\"").unwrap()..];
    let t = &t[..t.find("</table>").unwrap()];
    assert!(t.contains("<td class=\"num\" data-num>-</td>"), "{t}");
}

/// The `<tr>` of a CVE in the list page.
fn list_row(index: &str, id: &str) -> String {
    index
        .lines()
        .find(|l| l.starts_with("<tr") && l.contains(&format!("href=\"{id}.html\"")))
        .unwrap_or_else(|| panic!("no row for {id} in {index}"))
        .to_string()
}

#[test]
fn the_cve_list_marks_urgent_and_exploited_entries() {
    let f = Fixture::new();
    scanned(&f);
    // A second host holds the same CVE, urgent nowhere there.
    f.record("nixos", "clochette", "20261107T213427Z", C, S);
    f.cve(
        "nixos",
        "clochette",
        "20261108T102706Z",
        MAIN,
        &deployed_states(),
        DEPLOY6,
        UPDATE0,
    );
    covered_urgency(&f);
    let index = f.generate().read("cve/index.html");
    let urgent = list_row(&index, URGENT_ID);
    assert!(
        urgent.contains("bind <span class=\"warn\">[urgent]</span>"),
        "{urgent}"
    );
    assert!(!urgent.contains("[exploited"), "{urgent}");
    let kev = list_row(&index, KEV_ID);
    assert!(
        kev.contains("openssl <span class=\"warn\">[exploited, no fix]</span>"),
        "{kev}"
    );
    assert!(!kev.contains("[urgent]"), "{kev}");
}

#[test]
fn the_cve_list_has_no_marker_without_a_current_urgency() {
    let f = Fixture::new();
    scanned(&f);
    // Computed from an older scan of the host: outdated.
    let h = host_json(
        "2026-11-07T00:00:00Z",
        "[]",
        "[]",
        &urgent_entry(URGENT_ID, "bind"),
        &entry(KEV_ID, "openssl", "7.5", ""),
    );
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let index = f.generate().read("cve/index.html");
    assert!(
        !index.contains("[urgent]") && !index.contains("[exploited"),
        "{index}"
    );
    let g = Fixture::new();
    scanned(&g);
    let index = g.generate().read("cve/index.html");
    assert!(
        !index.contains("[urgent]") && !index.contains("[exploited"),
        "{index}"
    );
}

#[test]
fn a_redeploy_after_the_urgency_export_shows_question_marks_everywhere() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    f.record(
        "nixos",
        "skitarii",
        "20261109T130000Z",
        C,
        "/nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4",
    );
    let site = f.generate();
    let index = site.read("index.html");
    let r = row(&index, "skitarii");
    let c = cells(&r);
    assert_eq!(c[URGENT_COL], "?", "{r}");
    assert_eq!(c[EXPLOITED_COL], "?", "{r}");
    let host = site.read("host/nixos/skitarii.html");
    assert!(
        host.contains(
            "urgency unknown: the scan predates the last deploy (tabularium cve skitarii)"
        ),
        "{host}"
    );
    assert!(!host.contains("id=\"urgent-table\""), "{host}");
    assert!(!host.contains("id=\"exploited-table\""), "{host}");
    assert!(!host.contains("[urgent]"), "{host}");
    // A stale scan lists no CVE of the host, so there is no page to carry a marker.
    for id in [URGENT_ID, KEV_ID] {
        let page = format!("cve/{id}.html");
        if site.exists(&page) {
            let cve = site.read(&page);
            assert!(!cve.contains("[urgent]"), "{cve}");
            assert!(!cve.contains("[exploited, no fix]"), "{cve}");
        }
    }
}

fn exposed_host(extra: &str) -> String {
    format!(
        r#"{{"scan":"{SCAN}","scanAgeDays":23,"coverage":"covered","unknown":[],"degraded":[],"urgent":[{}],"exploitedNoFix":[],{extra}}}"#,
        entry(
            URGENT_ID,
            "bind",
            "9.8",
            r#","tier":"solid","action":"deploy","reasons":["severity"],"via":["openssh","sshd"]"#
        )
    )
}

const EXPOSURE_FIELDS: &str = r#""exposure":"known","severeNotExposed":[{"id":"CVE-2026-1","package":"zlib","version":"1.0","severity":9.1,"tier":"solid","action":"deploy"}],"exposureEntries":[{"name":"ssh","package":"openssh","exposed":true,"origin":"deduced","reason":null},{"name":"web","exposed":false,"origin":"declared","reason":"<b>behind vpn</b>"},{"severity":1},7],"images":6"#;

#[test]
fn reads_exposure_fields() {
    let f = Fixture::new();
    scanned(&f);
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&exposed_host(EXPOSURE_FIELDS), KEV),
    );
    let site = f.generate();
    let r = row(&site.read("index.html"), "skitarii");
    let c = cells(&r);
    assert_eq!(c[SEVERE_COL], "1", "{r}");
    assert!(
        r.contains("<a href=\"host/nixos/skitarii.html#severe\">1</a>"),
        "{r}"
    );
    assert!(r.contains("[6 images not scanned]"), "{r}");
    let p = site.read("host/nixos/skitarii.html");
    assert!(p.contains("via openssh, sshd"), "{p}");
    assert!(
        p.contains("<h3 id=\"severe\">severe, not exposed (1)</h3>"),
        "{p}"
    );
    assert!(p.contains("CVE-2026-1"), "{p}");
    assert!(
        p.contains("containers: 6 images, 0 scanned, 6 not scanned"),
        "{p}"
    );
}

#[test]
fn old_export_reads_without_exposure() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let site = f.generate();
    let r = row(&site.read("index.html"), "skitarii");
    assert_eq!(cells(&r)[SEVERE_COL], "?", "{r}");
    assert!(!r.contains("images not scanned"), "{r}");
    let p = site.read("host/nixos/skitarii.html");
    assert!(!p.contains("id=\"severe\""), "{p}");
    assert!(!p.contains("id=\"exposure\""), "{p}");
    assert!(
        p.contains("severe, not exposed: ? (exposure unknown, rescan: tabularium cve skitarii)"),
        "{p}"
    );
}

#[test]
fn ignores_malformed_exposure() {
    let f = Fixture::new();
    scanned(&f);
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&exposed_host(EXPOSURE_FIELDS), KEV),
    );
    let p = f.generate().read("host/nixos/skitarii.html");
    // 3 valid-or-skipped: only the two entries with a name become rows.
    assert_eq!(p.matches("<td>ssh</td>").count(), 1, "{p}");
    assert_eq!(p.matches("<td>web</td>").count(), 1, "{p}");
}

#[test]
fn exposure_table_escapes_and_labels() {
    let f = Fixture::new();
    scanned(&f);
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&exposed_host(EXPOSURE_FIELDS), KEV),
    );
    let p = f.generate().read("host/nixos/skitarii.html");
    assert!(p.contains("deduced"), "{p}");
    assert!(p.contains("not exposed"), "{p}");
    assert!(
        p.contains("&quot;&lt;b&gt;behind vpn&lt;/b&gt;&quot;")
            || p.contains("\"&lt;b&gt;behind vpn&lt;/b&gt;\""),
        "{p}"
    );
    assert!(!p.contains("<b>behind vpn"), "{p}");
}

#[test]
fn incomplete_exposure_shows_the_table_not_the_list() {
    let f = Fixture::new();
    scanned(&f);
    let extra = r#""exposure":"unknown","severeNotExposed":[],"exposureEntries":[{"name":"ssh","exposed":true,"origin":"deduced"}]"#;
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&exposed_host(extra), KEV),
    );
    let site = f.generate();
    let r = row(&site.read("index.html"), "skitarii");
    assert_eq!(cells(&r)[SEVERE_COL], "?", "{r}");
    let p = site.read("host/nixos/skitarii.html");
    assert!(
        p.contains("severe, not exposed: ? (exposure incomplete)"),
        "{p}"
    );
    assert!(p.contains("id=\"exposure\""), "{p}");
    assert!(!p.contains("id=\"severe\""), "{p}");
}

#[test]
fn outdated_urgency_hides_the_severe_figure_and_the_marker() {
    let f = Fixture::new();
    scanned(&f);
    let h = exposed_host(EXPOSURE_FIELDS).replace(SCAN, "2026-11-07T00:00:00Z");
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let r = row(&f.generate().read("index.html"), "skitarii");
    assert_eq!(cells(&r)[SEVERE_COL], "-", "{r}");
    assert!(!r.contains("images not scanned"), "{r}");
}

#[test]
fn fleet_has_severe_not_exposed_column() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let index = f.generate().read("index.html");
    let u = index.find("<th").map(|_| &index[..]).unwrap();
    let a = u.find(">urgent<").expect("urgent head");
    let b = u.find(">severe, not exposed<").expect("severe head");
    let n = u.find(">severe, no image fix<").expect("no fix head");
    let c = u.find(">exploited, no fix<").expect("exploited head");
    assert!(a < b && b < n && n < c, "{index}");
}

#[test]
fn an_empty_known_exposure_says_nothing_exposed() {
    let f = Fixture::new();
    scanned(&f);
    let extra = r#""exposure":"known","severeNotExposed":[],"exposureEntries":[],"images":0"#;
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&exposed_host(extra), KEV),
    );
    let p = f.generate().read("host/nixos/skitarii.html");
    assert!(p.contains("<p>exposure: nothing exposed</p>"), "{p}");
    assert!(!p.contains("exposure-table"), "{p}");
}

#[test]
fn an_empty_unknown_exposure_does_not_say_nothing_exposed() {
    let f = Fixture::new();
    scanned(&f);
    let extra = r#""exposure":"unknown","severeNotExposed":[],"exposureEntries":[],"images":0"#;
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&exposed_host(extra), KEV),
    );
    let p = f.generate().read("host/nixos/skitarii.html");
    assert!(!p.contains("nothing exposed"), "{p}");
    assert!(p.contains("id=\"exposure\""), "{p}");
}

/// A host with three images: web and cache scanned, db not; cache not scanned on main either.
/// CVE-2026-22 is in two packages of the first container.
fn image_host(container: &str) -> String {
    format!(
        r#"{{"scan":"{SCAN}","scanAgeDays":23,"coverage":"covered","unknown":[],"degraded":[],
"urgent":[{{"id":"CVE-2026-20","package":"openssl","version":"1.0","severity":9.8,"tier":"image","action":"deploy","reasons":["severity"],"via":["{container}"],"image":"{container}"}}],
"exploitedNoFix":[{{"id":"CVE-2026-24","package":"libk","version":"1.0","severity":5.0,"image":"{container}","fixUnknown":false}},{{"id":"CVE-2026-25","package":"libm","version":"1.0","severity":4.0,"image":"cache","fixUnknown":true}}],
"exposure":"known","severeNotExposed":[],
"exposureEntries":[{{"name":"{container}","package":null,"kind":"container","exposed":true,"origin":"deduced","reason":null}},{{"name":"nginx","package":"nginx","kind":null,"exposed":true,"origin":"deduced","reason":null}}],
"severeNoImageFix":[{{"id":"CVE-2026-23","package":"libx","version":"1.0","severity":9.4,"image":"cache","fix":"not-fixed","fixUnknown":true}},{{"id":"CVE-2026-22","package":"curl","version":"1.0","severity":9.3,"image":"{container}","fix":"not-fixed","fixUnknown":false}},{{"id":"CVE-2026-22","package":"libcurl","version":"1.0","severity":9.3,"image":"{container}","fix":"fixed","fixUnknown":false}},{{"id":"CVE-2026-21","package":"zlib","version":"1.0","severity":9.2,"image":"{container}","fix":"fixed","fixUnknown":false}},{{"id":"CVE-2026-26","package":"libw","version":"1.0","severity":9.6,"image":"{container}","fix":"wont-fix","fixUnknown":false}}],
"images":{{"declared":3,"scanned":2,"notScanned":[{{"name":"db","reason":"registry unreadable"}}],"mainNotScanned":[{{"name":"cache","reason":"scan failed"}}]}}}}"#
    )
}

fn with_images(container: &str) -> Fixture {
    let f = Fixture::new();
    scanned(&f);
    f.urgency(
        "nixos",
        "20261201T100000Z",
        &predicate(&image_host(container), KEV),
    );
    f
}

#[test]
fn no_fix_column_on_fleet() {
    let f = with_images("web");
    let r = row(&f.generate().read("index.html"), "skitarii");
    let c = cells(&r);
    assert_eq!(c[NO_FIX_COL], "3", "{r}");
    assert_eq!(c[EXPLOITED_COL], "2", "{r}");
    assert!(
        r.contains("<a href=\"host/nixos/skitarii.html#no-image-fix\">3</a>"),
        "{r}"
    );
    assert!(r.contains(" [1 image not scanned]"), "{r}");
    // An export without the list: unknown, never 0.
    let g = Fixture::new();
    scanned(&g);
    covered_urgency(&g);
    let r = row(&g.generate().read("index.html"), "skitarii");
    assert_eq!(cells(&r)[NO_FIX_COL], "?", "{r}");
}

#[test]
fn no_fix_table_on_host() {
    let p = with_images("web")
        .generate()
        .read("host/nixos/skitarii.html");
    assert!(
        p.contains("<h3 id=\"no-image-fix\">severe, no image fix (3; 1 the distribution will not fix)</h3>"),
        "{p}"
    );
    let t = &p[p.find("<table id=\"no-image-fix-table\"").expect("table")..];
    let t = &t[..t.find("</table>").unwrap()];
    for h in ["severity", "CVE", "container", "package", "version", "fix"] {
        assert!(t.contains(&format!(">{h}</th>")), "{h}: {t}");
    }
    let rows: Vec<&str> = t.split("<tr>").skip(2).collect();
    assert!(
        rows[0].contains("CVE-2026-23") && rows[0].contains("fix unknown"),
        "{t}"
    );
    assert!(
        rows[1].contains("CVE-2026-22") && rows[1].contains("no fix known"),
        "{t}"
    );
    // CVE-2026-22 sits in two packages of one container: two rows, one in the figure.
    assert_eq!(rows.len(), 5, "{t}");
    assert!(
        rows[2].contains("CVE-2026-22") && rows[2].contains("libcurl"),
        "{t}"
    );
    assert!(
        rows[3].contains("CVE-2026-21") && rows[3].contains("fix upstream"),
        "{t}"
    );
    assert!(rows[0].contains("<td>cache</td>"), "{t}");
    // CVE-2026-26 is the distribution's to not fix: listed, counted apart.
    assert!(
        rows[4].contains("CVE-2026-26") && rows[4].contains("will not fix"),
        "{t}"
    );
}

#[test]
fn no_fix_without_images_scan_says_how_to_rescan() {
    let f = Fixture::new();
    scanned(&f);
    covered_urgency(&f);
    let p = f.generate().read("host/nixos/skitarii.html");
    assert!(
        p.contains("severe, no image fix: ? (images not scanned, rescan: tabularium cve skitarii)"),
        "{p}"
    );
    assert!(!p.contains("id=\"no-image-fix\""), "{p}");
}

#[test]
fn image_entry_shows_container() {
    let p = with_images("web")
        .generate()
        .read("host/nixos/skitarii.html");
    let u = &p[p.find("<table id=\"urgent-table\"").unwrap()..];
    let u = &u[..u.find("</table>").unwrap()];
    assert!(u.contains("web: openssl"), "{u}");
    let e = &p[p.find("<table id=\"exploited-table\"").unwrap()..];
    let e = &e[..e.find("</table>").unwrap()];
    assert!(e.contains("cache: libm"), "{e}");
    assert!(e.contains("KEV, fix unknown"), "{e}");
    let x = &p[p.find("<table id=\"exposure-table\"").unwrap()..];
    let x = &x[..x.find("</table>").unwrap()];
    assert!(x.contains("container"), "{x}");
}

#[test]
fn containers_sentence() {
    let p = with_images("web")
        .generate()
        .read("host/nixos/skitarii.html");
    assert!(
        p.contains(
            "<p>containers: 3 images, 2 scanned, 1 not scanned (db: registry unreadable)</p>"
        ),
        "{p}"
    );
    assert!(p.contains("<p>main: cache: scan failed</p>"), "{p}");
    assert!(!p.contains("images declared, not scanned"), "{p}");
}

#[test]
fn image_name_is_escaped() {
    let p = with_images("<b>x")
        .generate()
        .read("host/nixos/skitarii.html");
    assert!(p.contains("&lt;b&gt;x: openssl"), "{p}");
    assert!(!p.contains("<b>x"), "{p}");
}

#[test]
fn an_image_entry_never_marks_the_host_package() {
    let f = Fixture::new();
    scanned(&f);
    // The host's openssl (KEV_ID) is fixed by nothing; the image web has the same CVE and package, urgent.
    let image_urgent = entry(
        KEV_ID,
        "openssl",
        "9.8",
        r#","tier":"image","action":"deploy","reasons":["severity"],"via":["web"],"image":"web""#,
    );
    let image_exploited = entry(
        KEV_ID,
        "openssl",
        "9.8",
        r#","image":"web","fixUnknown":false"#,
    );
    let h = host_json(SCAN, "[]", "[]", &image_urgent, &image_exploited);
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let site = f.generate();
    let cve = site.read(&format!("cve/{KEV_ID}.html"));
    assert!(!cve.contains("[urgent]"), "{cve}");
    assert!(!cve.contains("[exploited"), "{cve}");
    let host = site.read("host/nixos/skitarii.html");
    assert!(host.contains("web: openssl"), "{host}");
    assert!(!host.contains("openssl <span class=\"warn\">"), "{host}");
    let index = site.read("cve/index.html");
    let r = list_row(&index, KEV_ID);
    assert!(!r.contains("[urgent]") && !r.contains("[exploited"), "{r}");
}

#[test]
fn no_image_scanned_makes_the_no_fix_figure_unknown() {
    let h = image_host("web").replace(
        r#""images":{"declared":3,"scanned":2,"notScanned":[{"name":"db","reason":"registry unreadable"}]"#,
        r#""images":{"declared":3,"scanned":0,"notScanned":[{"name":"db","reason":"registry unreadable"}]"#,
    );
    assert!(h.contains(r#""scanned":0"#), "{h}");
    let f = Fixture::new();
    scanned(&f);
    f.urgency("nixos", "20261201T100000Z", &predicate(&h, KEV));
    let site = f.generate();
    let r = row(&site.read("index.html"), "skitarii");
    assert_eq!(cells(&r)[NO_FIX_COL], "?", "{r}");
    let p = site.read("host/nixos/skitarii.html");
    assert!(
        p.contains("severe, no image fix: ? (no image scanned)"),
        "{p}"
    );
    assert!(!p.contains("id=\"no-image-fix\""), "{p}");
}

const EXCEPTED_COL: usize = 7;

const NOT_AFFECTED: &str = r#"{"id":"CVE-2026-71","package":"zlib","version":"1.0","severity":9.1,"exception":{"kind":"not_affected","justification":"vulnerable_code_not_in_execute_path","reason":"only <script>alert(1)</script> built","reviewBy":null,"from":"skitarii.openvex.json"}}"#;
const LATER: &str = r#"{"id":"CVE-2026-72","package":"curl","version":"8.0","severity":7.5,"image":"web","exception":{"kind":"later","justification":null,"reason":null,"reviewBy":"2026-12-24","from":"skitarii.openvex.json"}}"#;
const LATER_AGAIN: &str = r#"{"id":"CVE-2026-72","package":"openssl","version":"3.0","severity":7.5,"image":"web","exception":{"kind":"later","justification":null,"reason":null,"reviewBy":"2026-12-24","from":"skitarii.openvex.json"}}"#;

/// A covered host with exception fields; `extra` is a list of JSON members.
fn excepted_host(extra: &str) -> String {
    format!(
        r#"{{"scan":"{SCAN}","scanAgeDays":23,"coverage":"covered","unknown":[],"degraded":[],"urgent":[],"exploitedNoFix":[],{extra}}}"#
    )
}

fn with_host(host: &str) -> Fixture {
    let f = Fixture::new();
    scanned(&f);
    f.urgency("nixos", "20261201T100000Z", &predicate(host, KEV));
    f
}

#[test]
fn fleet_shows_the_excepted_count_and_links_to_the_table() {
    let host = excepted_host(&format!(
        r#""excepted":[{NOT_AFFECTED},{LATER},{LATER_AGAIN}],"exceptions":{{"file":"skitarii.openvex.json","unreadable":false,"statements":2,"invalid":[],"nextReview":"2026-12-24"}}"#
    ));
    let r = row(&with_host(&host).generate().read("index.html"), "skitarii");
    // Image entries count once per container and CVE.
    assert_eq!(cells(&r)[EXCEPTED_COL], "2", "{r}");
    assert!(
        r.contains("<a href=\"host/nixos/skitarii.html#excepted\">2</a>"),
        "{r}"
    );
}

#[test]
fn an_export_without_excepted_shows_zero() {
    let r = row(
        &with_host(&excepted_host(r#""x":0"#))
            .generate()
            .read("index.html"),
        "skitarii",
    );
    assert_eq!(cells(&r)[EXCEPTED_COL], "0", "{r}");
    let p = with_host(&excepted_host(r#""x":0"#))
        .generate()
        .read("host/nixos/skitarii.html");
    assert!(p.contains("<h3 id=\"excepted\">excepted (0)</h3>"), "{p}");
}

#[test]
fn host_page_lists_one_row_per_excepted_entry_with_its_gesture() {
    let host = excepted_host(&format!(
        r#""excepted":[{NOT_AFFECTED},{LATER},{LATER_AGAIN}],"exceptions":{{"file":"skitarii.openvex.json","unreadable":false,"statements":2,"invalid":[{{"index":1,"vulnerability":"CVE-2026-73","why":"no <product>"}},{{"index":2,"vulnerability":null,"why":"no vulnerability"}}],"nextReview":"2026-12-24"}}"#
    ));
    let p = with_host(&host)
        .generate()
        .read("host/nixos/skitarii.html");
    assert!(p.contains("<h3 id=\"excepted\">excepted (2)</h3>"), "{p}");
    assert!(p.contains("not affected (vulnerable_code_not_in_execute_path)"), "{p}");
    assert!(p.contains("later until 2026-12-24"), "{p}");
    assert!(p.contains("<td>2026-12-24</td>"), "{p}");
    // One row per entry: the two packages of the container have their own.
    assert!(p.contains(">curl<") && p.contains(">openssl<"), "{p}");
    assert_eq!(p.matches("id=\"excepted-table\"").count(), 1, "{p}");
    assert!(
        p.contains("<p>exceptions: statement 1 invalid (no &lt;product&gt;) CVE-2026-73</p>"),
        "{p}"
    );
    assert!(
        p.contains("<p>exceptions: statement 2 invalid (no vulnerability)</p>"),
        "{p}"
    );
}

#[test]
fn a_reason_is_escaped() {
    let host = excepted_host(&format!(r#""excepted":[{NOT_AFFECTED}],"exceptions":{{"unreadable":false,"invalid":[]}}"#));
    let p = with_host(&host)
        .generate()
        .read("host/nixos/skitarii.html");
    assert!(p.contains("only &lt;script&gt;alert(1)&lt;/script&gt; built"), "{p}");
    assert!(!p.contains("<script>alert"), "{p}");
}

#[test]
fn unreadable_exceptions_are_unknown_never_zero() {
    let host = excepted_host(
        r#""excepted":[],"exceptions":{"file":"skitarii.openvex.json","unreadable":true,"statements":null,"invalid":[],"nextReview":null}"#,
    );
    let f = with_host(&host);
    let site = f.generate();
    let r = row(&site.read("index.html"), "skitarii");
    assert_eq!(cells(&r)[EXCEPTED_COL], "?", "{r}");
    let p = site.read("host/nixos/skitarii.html");
    assert!(p.contains("excepted: ? (exceptions unreadable)"), "{p}");
    assert!(!p.contains("id=\"excepted-table\""), "{p}");
}

#[test]
fn an_expired_exception_marks_the_cell_and_the_other_tables() {
    let expired = r#","exceptionExpired":"2026-11-30""#;
    let host = format!(
        r#"{{"scan":"{SCAN}","coverage":"covered","unknown":[],"degraded":[],"urgent":[{}],"exploitedNoFix":[],"severeNoImageFix":[{}],"exposure":"known","severeNotExposed":[],"exposureEntries":[],"excepted":[],"exceptions":{{"unreadable":false,"invalid":[],"nextReview":null}}}}"#,
        urgent_entry(URGENT_ID, "bind").replacen('}', &format!("{expired}}}"), 1),
        entry("CVE-2026-74", "curl", "9.1", &format!(r#","image":"web","fix":"fixed"{expired}"#)),
    );
    let f = with_host(&host);
    let site = f.generate();
    let r = row(&site.read("index.html"), "skitarii");
    assert_eq!(cells(&r)[EXCEPTED_COL], "0 [2 expired]", "{r}");
    let p = site.read("host/nixos/skitarii.html");
    assert_eq!(p.matches("[exception expired 2026-11-30]").count(), 2, "{p}");
}

#[test]
fn a_review_date_before_the_generation_day_makes_the_figures_outdated() {
    // The site is generated on 2026-12-05.
    let make = |next: &str| {
        with_host(&excepted_host(&format!(
            r#""excepted":[{LATER}],"exceptions":{{"unreadable":false,"invalid":[],"nextReview":"{next}"}}"#
        )))
    };
    let r = row(&make("2026-12-04").generate().read("index.html"), "skitarii");
    let c = cells(&r);
    assert_eq!(c[URGENT_COL], "outdated (tabularium urgent)", "{r}");
    assert_eq!(c[SEVERE_COL], "-", "{r}");
    assert_eq!(c[NO_FIX_COL], "-", "{r}");
    assert_eq!(c[EXPLOITED_COL], "-", "{r}");
    assert_eq!(c[EXCEPTED_COL], "-", "{r}");
    // The review day itself is not past.
    let r = row(&make("2026-12-05").generate().read("index.html"), "skitarii");
    assert_eq!(cells(&r)[EXCEPTED_COL], "1", "{r}");
    assert_eq!(cells(&r)[URGENT_COL], "0", "{r}");
}
