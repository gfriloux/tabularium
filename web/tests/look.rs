mod common;
use common::*;

use std::collections::BTreeSet;

const STYLE: &str = include_str!("../assets/style.css");
const SCRIPT: &str = include_str!("../assets/site.js");

const OLD: &str =
    "/nix/store/11111111111111111111111111111111-nixos-system-skitarii-26.11.20261105.f9a75f4";
const OLD_COMMIT: &str = "1111111111111111111111111111111111111111";
const HOST: &str = "host/nixos/skitarii.html";

fn cve(id: &str, package: &str, severity: &str, sources: &str) -> String {
    format!(
        r#"{{"id":"{id}","package":"{package}","version":"1.0","severity":{severity},"sources":{sources}}}"#
    )
}

/// Two repositories: a scanned host (solid, triage, patch and kernel entries,
/// current SBOM), a host never scanned (no SBOM), a host with a stale scan
/// (outdated SBOM), and a repository of one host.
fn populated(f: &Fixture) {
    let two = r#"["a","b"]"#;
    let one = r#"["a"]"#;
    let cves = [
        cve("CVE-2026-1", "bind", "\"7.5\"", two),
        cve("CVE-2026-2", "openssl", "\"9.0\"", one),
        cve("CVE-2026-3", "zlib", "\"5.3\"", two),
        cve("CVE-2026-4", "curl", "null", one),
        cve("CVE-2026-5", "linux", "\"5.5\"", two),
        cve("CVE-2026-6", "linux", "\"7.8\"", two),
    ];
    let states = format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{S}","cves":[{}]}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#,
        cves.join(",")
    );
    f.record("nixos", "skitarii", "20261107T213427Z", C, S);
    f.cve(
        "nixos",
        "skitarii",
        "20261108T102706Z",
        MAIN,
        &states,
        DEPLOY6,
        UPDATE0,
    );
    f.sbom("nixos", "skitarii", C, COMPONENTS);

    f.record("nixos", "clochette", "20261107T213427Z", C, S);

    f.record("nixos", "redeployed", "20261101T080000Z", OLD_COMMIT, OLD);
    f.record("nixos", "redeployed", "20261107T213427Z", C, S);
    f.sbom("nixos", "redeployed", OLD_COMMIT, COMPONENTS);
    f.cve(
        "nixos",
        "redeployed",
        "20261102T080000Z",
        MAIN,
        &states.replace(S, OLD),
        DEPLOY6,
        UPDATE0,
    );

    f.freshness(
        "nixos",
        "20261107T215211Z",
        MAIN,
        r#"{"skitarii":{"status":"recorded","inputs":{"nixpkgs":{"status":"behind","days":15,"commits":11301}}}}"#,
        r#"{"nixpkgs":{"branch":"nixos-unstable","upstream":{"status":"behind","days":15,"commits":11301}}}"#,
    );

    f.record("infra", "forge", "20261107T213427Z", C, S);
}

fn site() -> (Fixture, Site) {
    let f = Fixture::new();
    populated(&f);
    let s = f.generate();
    (f, s)
}

/// Values of every ` <attr>="…"` in a page.
fn attrs(page: &str, attr: &str) -> Vec<String> {
    let needle = format!(" {attr}=\"");
    page.match_indices(&needle)
        .map(|(i, _)| {
            let rest = &page[i + needle.len()..];
            rest[..rest.find('"').unwrap()].to_string()
        })
        .collect()
}

/// The ids of the elements whose tag starts with `tag`.
fn ids_of(page: &str, tag: &str) -> Vec<String> {
    page.match_indices(tag)
        .map(|(i, _)| {
            let el = &page[i..i + page[i..].find('>').unwrap()];
            attrs(el, "id")
                .pop()
                .unwrap_or_else(|| panic!("no id on {el}"))
        })
        .collect()
}

#[test]
fn every_page_is_a_complete_document() {
    let (_f, site) = site();
    let pages: Vec<String> = site
        .files()
        .into_iter()
        .filter(|p| p.ends_with(".html"))
        .collect();
    assert!(pages.len() > 6, "{pages:?}");
    for rel in pages {
        let p = site.read(&rel);
        assert_eq!(p.matches("<h1").count(), 1, "{rel}");
        assert!(p.contains("<html lang=\"en\">"), "{rel}");
        assert!(p.contains("<title>") && p.contains("</title>"), "{rel}");
        assert!(p.contains("<main id=\"main\">"), "{rel}");
        assert!(p.contains("<a class=\"skip\" href=\"#main\">"), "{rel}");
        assert!(!p.contains("user-scalable=no"), "{rel}");
        assert!(!p.contains("maximum-scale"), "{rel}");
        let ids = attrs(&p, "id");
        let unique: BTreeSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len(), "duplicate id in {rel}: {ids:?}");
    }
}

#[test]
fn filters_are_labelled() {
    let (_f, site) = site();
    for rel in [HOST, "cve/index.html", "packages.html"] {
        let p = site.read(rel);
        let controls: Vec<String> = ids_of(&p, "<input")
            .into_iter()
            .chain(ids_of(&p, "<select"))
            .collect();
        assert!(!controls.is_empty(), "{rel}");
        for id in controls {
            assert!(
                p.contains(&format!("<label for=\"{id}\">")),
                "no label for {id} in {rel}"
            );
        }
    }
}

#[test]
fn filters_sit_above_the_cve_tables() {
    let (_f, site) = site();
    let host = site.read(HOST);
    let form = host
        .find("<form class=\"filters\"")
        .expect("filters on host");
    let section = host.find("<section id=\"cve\">").unwrap();
    let first = host.find("<table id=\"current\"").unwrap();
    assert!(section < form && form < first, "{host}");
    assert!(host.contains("data-filter-for=\"cve\""), "{host}");
    assert!(host.contains(">tier</label>"), "{host}");
    assert!(host.contains(">minimum severity</label>"), "{host}");
    assert!(!host.contains("show kernel"), "{host}");
    for opt in ["all", "solid", "triage", "patch"] {
        assert!(host.contains(&format!("<option>{opt}</option>")), "{opt}");
    }
    for opt in ["any", "4", "7", "9"] {
        assert!(host.contains(&format!("<option>{opt}</option>")), "{opt}");
    }

    let list = site.read("cve/index.html");
    let form = list
        .find("<form class=\"filters\"")
        .expect("filters on list");
    assert!(form < list.find("<table id=\"cves\"").unwrap());
    assert!(list.contains("data-filter-for=\"cves\""), "{list}");
    assert!(list.contains(">show kernel</label>"), "{list}");
    assert!(list.contains("<output"), "{list}");
}

#[test]
fn components_have_a_filter_above_their_table() {
    let (_f, site) = site();
    let host = site.read(HOST);
    let comp = &host[host.find("<section id=\"components\">").unwrap()..];
    let form = comp.find("<form class=\"filters\" hidden").expect("form");
    assert!(
        form < comp.find("<table id=\"components-table\"").unwrap(),
        "{comp}"
    );
    assert!(
        comp.contains("data-filter-for=\"components-table\""),
        "{comp}"
    );
    assert!(
        comp.contains("<label for=\"components-table-q\">name</label>"),
        "{comp}"
    );
    assert!(
        comp.contains("<input id=\"components-table-licence\" type=\"checkbox\" data-filter=\"licence\"><label for=\"components-table-licence\">with licence only</label>"),
        "{comp}"
    );
}

#[test]
fn controls_are_hidden_until_the_script_runs() {
    let (_f, site) = site();
    for rel in [HOST, "cve/index.html", "packages.html"] {
        let p = site.read(rel);
        assert!(p.contains("<form class=\"filters\" hidden"), "{rel}");
    }
}

#[test]
fn kernel_rows_of_the_list_are_marked() {
    let (_f, site) = site();
    let list = site.read("cve/index.html");
    let kernel: Vec<&str> = list
        .lines()
        .filter(|l| l.starts_with("<tr") && l.contains("CVE-2026-5"))
        .collect();
    assert_eq!(kernel.len(), 1, "{list}");
    assert!(kernel[0].starts_with("<tr data-kernel"), "{}", kernel[0]);
    assert!(kernel[0].contains("data-severity=\"5.5\""), "{}", kernel[0]);
}

#[test]
fn severity_is_coloured_by_class_next_to_its_number() {
    let (_f, site) = site();
    let host = site.read(HOST);
    assert!(
        host.contains("<span class=\"sev-high\">9.0</span>"),
        "{host}"
    );
    assert!(
        host.contains("<span class=\"sev-mid\">5.3</span>"),
        "{host}"
    );
    assert!(
        host.contains("<span class=\"sev-low\">3.2</span>"),
        "{host}"
    );
    assert!(host.contains("data-num>-</td>"), "{host}");
    let list = site.read("cve/index.html");
    assert!(
        list.contains("<span class=\"sev-high\">7.5</span>"),
        "{list}"
    );
    let one = site.read("cve/CVE-2026-2.html");
    assert!(
        one.contains("<dd><span class=\"sev-high\">9.0</span></dd>"),
        "{one}"
    );
}

#[test]
fn a_repository_says_host_or_hosts() {
    let (_f, site) = site();
    let index = site.read("index.html");
    assert!(index.contains("<p>3 hosts</p>"), "{index}");
    assert!(index.contains("<p>1 host</p>"), "{index}");
    assert!(!index.contains("1 hosts"), "{index}");
}

#[test]
fn the_stylesheet_follows_the_system_theme_and_prints_light() {
    assert!(STYLE.contains("prefers-color-scheme: dark"));
    assert!(STYLE.contains("@media print"));
    for word in ["url(", "@import", "http"] {
        assert!(!STYLE.contains(word), "{word}");
    }
}

#[test]
fn the_stylesheet_has_what_the_pages_use() {
    for sel in [
        ".warn",
        ".sev-low",
        ".sev-mid",
        ".sev-high",
        ".scroll",
        ".skip",
        ".filters",
        ":focus-visible",
        "tabular-nums",
        "cursor: pointer",
        "position: sticky",
    ] {
        assert!(STYLE.contains(sel), "{sel}");
    }
    assert!(!STYLE.contains('\u{2014}'));
}

#[test]
fn the_script_has_no_network_call() {
    for word in ["fetch(", "XMLHttpRequest", "WebSocket", "import(", "http"] {
        assert!(!SCRIPT.contains(word), "{word}");
    }
    assert!(SCRIPT.lines().count() < 200);
    assert!(SCRIPT.contains("aria-sort"));
    assert!(SCRIPT.contains("data-filter-for"));
}

#[test]
fn nothing_is_animated() {
    assert!(!STYLE.contains("animation"));
    assert!(!STYLE.contains("transition"));
    assert!(!SCRIPT.contains("smooth"));
}

/// Writes the demo site to `web/target/demo-site` (git-ignored) for a look in a browser:
/// `cargo test --test look -- --ignored`.
#[test]
#[ignore]
fn demo_site() {
    let (_f, site) = site();
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/demo-site");
    let _ = std::fs::remove_dir_all(&out);
    for rel in site.files() {
        let to = out.join(&rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(to, site.read(&rel)).unwrap();
    }
}
