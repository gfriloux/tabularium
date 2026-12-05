//! `packages.html`: every component of the one SBOM of each host, searchable.

use std::path::PathBuf;

use crate::cross::{sbom_coverage, SbomCoverage};
use crate::html::{esc, page, table, Nav};
use crate::model::*;
use crate::view::*;

const HEAD: [(&str, bool); 6] = [
    ("package", false),
    ("version", false),
    ("repository", false),
    ("host", false),
    ("licence", false),
    ("SBOM of", false),
];

pub fn render(store: &Store, now: &str) -> (PathBuf, String) {
    (
        PathBuf::from("packages.html"),
        page("Packages", 0, Nav::Packages, now, &body(store)),
    )
}

fn coverage_line(c: &SbomCoverage) -> String {
    format!(
        "searched {} of {} hosts: {} with a current SBOM, {} with an outdated one, {} without",
        c.current + c.outdated,
        c.current + c.outdated + c.missing,
        c.current,
        c.outdated,
        c.missing
    )
}

fn body(store: &Store) -> String {
    let line = format!("<p>{}</p>", esc(&coverage_line(&sbom_coverage(store))));
    let mut rows: Vec<[String; 6]> = Vec::new();
    for repo in &store.repos {
        for host in &repo.hosts {
            let Some((sbom, record, outdated)) = sbom_owner(host) else {
                continue;
            };
            let of = format!(
                "{}, {}{}",
                day(&record.deployed_at),
                sbom.commit.chars().take(7).collect::<String>(),
                if outdated { " (outdated)" } else { "" }
            );
            for c in &sbom.components {
                let licence = if c.licences.is_empty() {
                    "unknown".to_string()
                } else {
                    c.licences.join(", ")
                };
                rows.push([
                    c.name.clone(),
                    c.version.clone(),
                    repo.name.clone(),
                    host.name.clone(),
                    licence,
                    of.clone(),
                ]);
            }
        }
    }
    if rows.is_empty() {
        return format!(
            "{line}\n<p>{}</p>",
            esc("No host has an SBOM yet (tabularium sbom <host>)")
        );
    }
    rows.sort_by(|a, b| (&a[0], &a[1], &a[2], &a[3]).cmp(&(&b[0], &b[1], &b[2], &b[3])));
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| esc(c)).collect())
        .collect();
    format!(
        "{line}\n<form class=\"filters\" hidden>\n<p><label for=\"q\">package</label><input id=\"q\" type=\"search\" data-filter-for=\"packages\"></p>\n<p><output id=\"q-count\" for=\"q\" aria-live=\"polite\"></output></p>\n</form>\n{}",
        table("packages", &HEAD, &rows)
    )
}
