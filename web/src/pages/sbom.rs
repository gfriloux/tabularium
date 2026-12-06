//! `sbom.html`: one row per host, with what its SBOM holds and the file.

use std::path::PathBuf;

use crate::cross::sbom_coverage;
use crate::html::{esc, page, table, Nav};
use crate::model::*;
use crate::view::*;

const HEAD: [(&str, bool); 7] = [
    ("repository", false),
    ("host", false),
    ("deployed at", false),
    ("commit", false),
    ("components", true),
    ("with licence", true),
    ("file", false),
];

pub fn render(store: &Store, now: &str) -> (PathBuf, String) {
    (
        PathBuf::from("sbom.html"),
        page("SBOM", 0, Nav::Sbom, now, &body(store)),
    )
}

fn body(store: &Store) -> String {
    let mut rows = Vec::new();
    for repo in &store.repos {
        for host in &repo.hosts {
            let current = &host.records[0];
            let (components, licensed, file) = match sbom_owner(host) {
                None => ("-".to_string(), "-".to_string(), "missing".to_string()),
                Some((sbom, record, outdated)) => {
                    let href = esc(&sbom_href(&repo.name, &host.name, &sbom.commit));
                    let label = if outdated {
                        format!(
                            "download (earlier deployment, {})",
                            day(&record.deployed_at)
                        )
                    } else {
                        "download".to_string()
                    };
                    (
                        sbom.components.len().to_string(),
                        sbom.components
                            .iter()
                            .filter(|c| !c.licences.is_empty())
                            .count()
                            .to_string(),
                        format!("<a href=\"{href}\">{}</a>", esc(&label)),
                    )
                }
            };
            rows.push(vec![
                esc(&repo.name),
                esc(&host.name),
                esc(&crate::html::when(&current.deployed_at)),
                esc(&current.commit.chars().take(7).collect::<String>()),
                components,
                licensed,
                file,
            ]);
        }
    }
    if rows.is_empty() {
        return "<p>No deployment is recorded yet.</p>".to_string();
    }
    let c = sbom_coverage(store);
    format!(
        "<p>{} with a current SBOM, {} with an outdated one, {} without</p>\n{}",
        c.current,
        c.outdated,
        c.missing,
        table("sbom", &HEAD, &rows)
    )
}
