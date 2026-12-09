//! `cve/index.html` and `cve/<id>.html`: the same CVE across every scanned host.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::cross::{cover, coverage, cve_index, Cover, Coverage, CveEntry, Outcome};
use crate::html::{esc, filters, page, slug, table, table_attrs, Nav};
use crate::model::*;
use crate::pages::urgency;
use crate::view::*;

/// Pages sit one directory below the site root.
const UP: &str = "../";

const LIST_HEAD: [(&str, bool); 6] = [
    ("severity", true),
    ("CVE", false),
    ("package", false),
    ("hosts affected", true),
    ("fixed by deploy", true),
    ("fixed by update", true),
];
const PAGE_HEAD: [(&str, bool); 8] = [
    ("repository", false),
    ("host", false),
    ("package", false),
    ("version deployed", false),
    ("tier", false),
    ("after deploying main", false),
    ("after updating nixpkgs", false),
    ("scanned", false),
];

pub fn render(store: &Store, now: &str) -> Vec<(PathBuf, String)> {
    let cov = coverage(store);
    let entries = cve_index(store);
    let mut files = vec![(
        PathBuf::from("cve/index.html"),
        page("CVE", 1, Nav::Cve, now, &list(store, &entries, &cov)),
    )];
    files.extend(entries.iter().map(|e| {
        (
            PathBuf::from(cve_href(&e.id)),
            page(&e.id, 1, Nav::Cve, now, &detail(store, e, &cov)),
        )
    }));
    files
}

fn coverage_line(c: &Coverage) -> String {
    let mut s = format!("scanned {} of {} hosts", c.scanned, c.total);
    if c.stale > 0 {
        s.push_str(&format!(", {} stale scan", c.stale));
    }
    if c.never > 0 {
        s.push_str(&format!(", {} never scanned", c.never));
    }
    s
}

fn warn(text: &str) -> String {
    format!("<span class=\"warn\">{}</span>", esc(text))
}

fn link(href: &str, text: &str) -> String {
    format!("<a href=\"{}\">{}</a>", esc(href), esc(text))
}

fn is_kernel_entry(e: &CveEntry) -> bool {
    e.packages.iter().all(|p| p == "linux")
}

fn list(store: &Store, entries: &[CveEntry], cov: &Coverage) -> String {
    let line = format!("<p>{}</p>", esc(&coverage_line(cov)));
    if cov.scanned == 0 {
        return format!(
            "<p>{}</p>\n{line}",
            esc("No host is scanned yet (tabularium cve <host>)")
        );
    }
    if entries.is_empty() {
        return format!("{line}\n<p>No CVE in the scanned hosts.</p>");
    }
    let rows: Vec<(String, Vec<String>)> = entries
        .iter()
        .map(|e| {
            let kernel = is_kernel_entry(e);
            let hosts: BTreeSet<(&str, &str)> = e
                .rows
                .iter()
                .map(|r| (r.repo.as_str(), r.host.as_str()))
                .collect();
            let count = |pick: fn(&crate::cross::CveHostRow) -> Outcome| {
                if kernel {
                    "-".to_string()
                } else {
                    e.rows
                        .iter()
                        .filter(|r| pick(r) == Outcome::Fixed)
                        .count()
                        .to_string()
                }
            };
            (
                format!(
                    "{} data-severity=\"{}\"",
                    if kernel { " data-kernel" } else { "" },
                    esc(&severity_text(e.severity))
                ),
                vec![
                    severity_html(e.severity),
                    link(&format!("{}.html", slug(&e.id)), &e.id),
                    format!(
                        "{}{}",
                        esc(&e.packages.join(", ")),
                        urgency::list_marker(store, e)
                    ),
                    hosts.len().to_string(),
                    count(|r| r.after_deploy),
                    count(|r| r.after_update),
                ],
            )
        })
        .collect();
    format!(
        "{line}\n{}\n{}",
        filters("cves", false, true, true),
        table_attrs("cves", &LIST_HEAD, &rows)
    )
}

fn detail(store: &Store, e: &CveEntry, cov: &Coverage) -> String {
    let affected: BTreeSet<(&str, &str)> = e
        .rows
        .iter()
        .map(|r| (r.repo.as_str(), r.host.as_str()))
        .collect();
    let clear = cov.scanned.saturating_sub(affected.len());
    let not_covered = cov.stale + cov.never;
    let nvd = if e.id.starts_with("CVE-") {
        format!(
            "<a href=\"https://nvd.nist.gov/vuln/detail/{}\" rel=\"noreferrer noopener\">NVD</a>",
            esc(&slug(&e.id))
        )
    } else {
        "-".to_string()
    };
    let items = [
        ("CVE", esc(&e.id)),
        ("severity", severity_html(e.severity)),
        ("packages", esc(&e.packages.join(", "))),
        ("NVD", nvd),
        (
            "coverage",
            esc(&format!(
                "{} affected, {clear} clear, {not_covered} not covered",
                affected.len()
            )),
        ),
    ];
    let dl: String = items
        .iter()
        .map(|(k, v)| format!("<dt>{k}</dt>\n<dd>{v}</dd>\n"))
        .collect();

    let mut rows: Vec<Vec<String>> = e
        .rows
        .iter()
        .map(|r| {
            let mark = store
                .repos
                .iter()
                .find(|repo| repo.name == r.repo)
                .and_then(|repo| {
                    let host = repo.hosts.iter().find(|h| h.name == r.host)?;
                    Some(urgency::marker(repo, host, &e.id, &r.package))
                })
                .unwrap_or_default();
            vec![
                esc(&r.repo),
                link(&format!("{UP}{}", host_href(&r.repo, &r.host)), &r.host),
                format!("{}{mark}", esc(&r.package)),
                esc(&r.version),
                esc(r.tier),
                esc(r.after_deploy.text()),
                esc(r.after_update.text()),
                esc(&crate::html::when(&r.scanned_at)),
            ]
        })
        .collect();
    let mut clear_rows = Vec::new();
    let mut uncovered_rows = Vec::new();
    for repo in &store.repos {
        for host in &repo.hosts {
            let href = link(
                &format!("{UP}{}", host_href(&repo.name, &host.name)),
                &host.name,
            );
            match (cover(host), &host.scan) {
                (Cover::Covered, Some(scan)) => {
                    if !affected.contains(&(repo.name.as_str(), host.name.as_str())) {
                        let dash = || "-".to_string();
                        clear_rows.push(vec![
                            esc(&repo.name),
                            href,
                            "clear".into(),
                            dash(),
                            dash(),
                            dash(),
                            dash(),
                            esc(&crate::html::when(&scan.generated_at)),
                        ]);
                    }
                }
                (cover, _) => {
                    let why = if cover == Cover::Stale {
                        "stale scan"
                    } else {
                        "not scanned"
                    };
                    let q = || "?".to_string();
                    uncovered_rows.push(vec![
                        esc(&repo.name),
                        href,
                        q(),
                        q(),
                        q(),
                        q(),
                        q(),
                        warn(why),
                    ]);
                }
            }
        }
    }
    rows.extend(clear_rows);
    rows.extend(uncovered_rows);
    format!("<dl>\n{dl}</dl>\n{}", table("cve-hosts", &PAGE_HEAD, &rows))
}
