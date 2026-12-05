mod common;
use common::*;

const C2: &str = "81dccbb0000000000000000000000000000000aa";

fn cells(row: &str) -> Vec<String> {
    row.split("<td")
        .skip(1)
        .map(|c| {
            let c = &c[c.find('>').unwrap() + 1..];
            c[..c.find("</td>").unwrap()].to_string()
        })
        .collect()
}

/// Rows of the table `id` as cell vectors.
fn table_rows(page: &str, id: &str) -> Vec<Vec<String>> {
    let start = page.find(&format!("<table id=\"{id}\"")).expect("table");
    let t = &page[start..page[start..].find("</table>").unwrap() + start];
    t.split("<tr>").skip(2).map(cells).collect()
}

#[test]
fn packages_lists_every_component_of_every_host_sbom() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.record("nixos", "exampleHost", "20261107T213427Z", C2, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    f.sbom("nixos", "exampleHost", C2, COMPONENTS);
    let p = f.generate().read("packages.html");
    assert!(
        p.contains(
            "searched 2 of 2 hosts: 2 with a current SBOM, 0 with an outdated one, 0 without"
        ),
        "{p}"
    );
    assert!(p.contains(
        r#"<label for="q">package</label><input id="q" type="search" data-filter-for="packages">"#
    ));
    let rows = table_rows(&p, "packages");
    assert_eq!(rows.len(), 6);
    // sorted by package, version, repository, host
    let names: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(
        names,
        ["bash", "bash", "libidn2", "libidn2", "zlib", "zlib"]
    );
    assert_eq!(rows[0][3], "exampleHost");
    assert_eq!(rows[1][3], "skitarii");
    assert_eq!(
        rows[0],
        [
            "bash",
            "5.3",
            "nixos",
            "exampleHost",
            "GPL-3.0-or-later",
            "2026-11-07, 81dccbb"
        ]
    );
    assert_eq!(rows[1][5], "2026-11-07, 653ca74");
    assert_eq!(rows[4][4], "zlib custom");
}

#[test]
fn a_component_without_licence_says_unknown() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom(
        "nixos",
        "skitarii",
        C,
        r#"[{"name":"openssl","version":"3.0"}]"#,
    );
    let rows = table_rows(&f.generate().read("packages.html"), "packages");
    assert_eq!(rows[0][4], "unknown");
}

#[test]
fn an_outdated_sbom_is_searched_and_marked() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261101T100000Z", C, S);
    f.record("nixos", "skitarii", "20261107T213427Z", C2, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    let site = f.generate();
    let p = site.read("packages.html");
    assert!(
        p.contains(
            "searched 1 of 1 hosts: 0 with a current SBOM, 1 with an outdated one, 0 without"
        ),
        "{p}"
    );
    let rows = table_rows(&p, "packages");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0][5], "2026-11-01, 653ca74 (outdated)");
    let s = site.read("sbom.html");
    assert!(
        s.contains("download (earlier deployment, 2026-11-01)"),
        "{s}"
    );
}

#[test]
fn a_host_without_sbom_is_counted_out_in_the_coverage_line() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.record("nixos", "exampleHost", "20261107T213427Z", C2, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    let site = f.generate();
    let p = site.read("packages.html");
    assert!(
        p.contains(
            "searched 1 of 2 hosts: 1 with a current SBOM, 0 with an outdated one, 1 without"
        ),
        "{p}"
    );
    assert_eq!(table_rows(&p, "packages").len(), 3);
    let rows = table_rows(&site.read("sbom.html"), "sbom");
    let missing = rows.iter().find(|r| r[1] == "exampleHost").unwrap();
    assert_eq!(missing[6], "missing");
    assert_eq!(missing[4], "-");
}

#[test]
fn the_copied_file_is_byte_identical() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261101T100000Z", C, S);
    f.record("nixos", "skitarii", "20261107T213427Z", C2, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    f.sbom("nixos", "skitarii", C2, "[]");
    let site = f.generate();
    for c in [C, C2] {
        let original =
            std::fs::read(f.store().join(format!("nixos/sbom/skitarii/{c}.cdx.json"))).unwrap();
        let rel = format!("sbom/nixos/skitarii/{c}.cdx.json");
        assert!(site.exists(&rel), "{rel}");
        assert_eq!(site.read(&rel).as_bytes(), original.as_slice());
    }
    let s = site.read("sbom.html");
    assert!(
        s.contains(&format!(
            r#"<a href="sbom/nixos/skitarii/{C2}.cdx.json">download</a>"#
        )),
        "{s}"
    );
}

#[test]
fn an_unsafe_host_name_yields_a_file_inside_the_site() {
    let f = Fixture::new();
    f.record("nixos", "a b<c>", "20261107T213427Z", C, S);
    f.sbom("nixos", "a b<c>", C, COMPONENTS);
    let site = f.generate();
    assert!(
        site.files()
            .iter()
            .any(|p| p == &format!("sbom/nixos/a_b_c_/{C}.cdx.json")),
        "{:?}",
        site.files()
    );
}

#[test]
fn the_inventory_has_one_row_per_host_with_its_counts() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    let rows = table_rows(&f.generate().read("sbom.html"), "sbom");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], "nixos");
    assert_eq!(rows[0][1], "skitarii");
    assert_eq!(rows[0][2], "2026-11-07 21:34");
    assert_eq!(rows[0][3], "653ca74");
    assert_eq!(rows[0][4], "3");
    assert_eq!(rows[0][5], "3");
    assert!(rows[0][6].contains("download"));
}

#[test]
fn with_licence_counts_components_that_have_one() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom("nixos", "skitarii", C, r#"[{"name":"a","version":"1","licenses":[{"license":{"id":"MIT"}}]},{"name":"b","version":"1"}]"#);
    let rows = table_rows(&f.generate().read("sbom.html"), "sbom");
    assert_eq!((rows[0][4].as_str(), rows[0][5].as_str()), ("2", "1"));
}

#[test]
fn no_sbom_anywhere_gives_explicit_empty_pages() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    let site = f.generate();
    let p = site.read("packages.html");
    assert!(
        p.contains("No host has an SBOM yet (tabularium sbom &lt;host&gt;)"),
        "{p}"
    );
    assert!(p.contains(
        "searched 0 of 1 hosts: 0 with a current SBOM, 0 with an outdated one, 1 without"
    ));
    assert!(site.read("sbom.html").contains("missing"));
    let empty = Fixture::new().generate();
    assert!(empty
        .read("packages.html")
        .contains("No host has an SBOM yet"));
    assert!(empty.exists("sbom.html"));
}

#[test]
fn a_package_name_with_markup_is_shown_as_text() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom(
        "nixos",
        "skitarii",
        C,
        r#"[{"name":"a<b>&\"c","version":"1"}]"#,
    );
    let p = f.generate().read("packages.html");
    assert!(p.contains("a&lt;b&gt;&amp;&quot;c"), "{p}");
    assert!(!p.contains("a<b>"));
}

#[test]
fn the_sbom_page_opens_with_the_coverage_sentence() {
    let f = Fixture::new();
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.sbom("nixos", "skitarii", C, COMPONENTS);
    f.record("nixos", "clochette", "20261107T213427Z", C, S);
    let p = f.generate().read("sbom.html");
    let sentence = "<p>1 with a current SBOM, 0 with an outdated one, 1 without</p>";
    assert!(p.contains(sentence), "{p}");
    assert!(p.find(sentence).unwrap() < p.find("<table id=\"sbom\"").unwrap());
}
