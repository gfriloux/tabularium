//! `index.html`: one block per repository, one row per host.

use std::path::PathBuf;

use crate::html::{esc, page, table, when, Nav};
use crate::model::*;
use crate::view::*;

const HEAD: [(&str, bool); 13] = [
    ("host", false),
    ("deployed", false),
    ("behind main", false),
    ("urgent", true),
    ("severe, not exposed", true),
    ("severe, no image fix", true),
    ("exploited, no fix", true),
    ("excepted", true),
    ("CVE", true),
    ("fixed by deploy", true),
    ("fixed by update", true),
    ("scanned", false),
    ("SBOM", false),
];

pub fn render(store: &Store, now: &str) -> (PathBuf, String) {
    let body = store
        .repos
        .iter()
        .map(repo_block)
        .collect::<Vec<_>>()
        .join("\n");
    (
        PathBuf::from("index.html"),
        page("Fleet", 0, Nav::Fleet, now, &body),
    )
}

fn warn(text: &str) -> String {
    format!("<span class=\"warn\">{}</span>", esc(text))
}

fn link(href: &str, text: &str) -> String {
    format!("<a href=\"{}\">{}</a>", esc(href), esc(text))
}

fn repo_block(repo: &Repo) -> String {
    let n = repo.hosts.len();
    let hosts = if n == 1 {
        "1 host".to_string()
    } else {
        format!("{n} hosts")
    };
    let inputs = match &repo.freshness {
        None => "<li>no freshness export</li>".to_string(),
        Some(f) => f
            .inputs
            .iter()
            .map(|(name, input)| {
                let upstream = match &input.upstream {
                    None => "?".to_string(),
                    Some(l) if l.status.as_deref() == Some("behind") => {
                        format!("behind upstream {}", lag_text(l))
                    }
                    Some(l) => lag_text(l),
                };
                format!(
                    "<li>{} ({}): {}, checked {}</li>",
                    esc(name),
                    esc(input.branch.as_deref().unwrap_or("?")),
                    esc(&upstream),
                    when(&f.generated_at)
                )
            })
            .collect(),
    };
    let rows: Vec<Vec<String>> = repo.hosts.iter().map(|h| row(repo, h)).collect();
    let id = format!("fleet-{}", crate::html::slug(&repo.name));
    format!(
        "<section>\n<h2>{}</h2>\n<p>{hosts}</p>\n<ul>\n{inputs}\n</ul>\n{}\n<p>{}</p>\n</section>",
        esc(&repo.name),
        table(&id, &HEAD, &rows),
        esc(&urgency_line(repo))
    )
}

fn urgency_line(repo: &Repo) -> String {
    match &repo.urgency {
        None => "no urgency computed (tabularium urgent)".to_string(),
        Some(u) => format!(
            "urgency computed {}, KEV catalogue {}",
            when(&u.generated_at),
            u.kev_version.as_deref().unwrap_or("unavailable")
        ),
    }
}

/// An urgency cell: a figure above 0 is a warning and links to its list on the host page.
fn urgency_figure(text: &str, href: &str, anchor: &str) -> String {
    if text == OUTDATED {
        return warn(text);
    }
    let (num, rest) = text.split_once(' ').unwrap_or((text, ""));
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return esc(text);
    }
    let figure = format!(
        "{}{}",
        link(&format!("{href}#{anchor}"), num),
        if rest.is_empty() {
            String::new()
        } else {
            format!(" {}", esc(rest))
        }
    );
    if num == "0" {
        figure
    } else {
        format!("<span class=\"warn\">{figure}</span>")
    }
}

/// The `excepted` cell: its count links to the table, only an expired exception is a warning.
fn excepted_figure(text: &str, href: &str) -> String {
    let (num, rest) = text.split_once(' ').unwrap_or((text, ""));
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return esc(text);
    }
    let figure = link(&format!("{href}#excepted"), num);
    if rest.is_empty() {
        figure
    } else {
        format!("<span class=\"warn\">{figure} {}</span>", esc(rest))
    }
}

fn row(repo: &Repo, host: &Host) -> Vec<String> {
    let href = host_href(&repo.name, &host.name);
    let status = scan_status(host);
    let fig = figures(host);
    let deployed_at = host
        .records
        .first()
        .map_or("?".to_string(), |r| when(&r.deployed_at));
    let deployed = deployed_at.split(' ').next().unwrap_or("?").to_string();

    let behind_cell = behind_cell(repo, host);

    let figure = |n: Option<usize>, degraded: bool, anchor: &str| match n {
        None => "?".to_string(),
        Some(n) => format!(
            "{}{}",
            link(&format!("{href}#{anchor}"), &n.to_string()),
            if degraded { " [degraded]" } else { "" }
        ),
    };
    let urgent = urgency_figure(&urgent_cell(repo, host), &href, "urgent");
    let severe = urgency_figure(&severe_cell(repo, host), &href, "severe");
    let no_fix = urgency_figure(&no_fix_cell(repo, host), &href, "no-image-fix");
    let exploited = urgency_figure(&exploited_cell(repo, host), &href, "exploited");
    let excepted = excepted_figure(&excepted_cell(repo, host), &href);
    let current = figure(fig.current, false, "current");
    let (by_deploy, by_update) = if status == ScanStatus::Stale {
        (warn("stale scan"), "-".to_string())
    } else {
        (
            figure(fig.fixed_by_deploy, fig.deploy_degraded, "fixed-by-deploy"),
            figure(fig.fixed_by_update, fig.update_degraded, "fixed-by-update"),
        )
    };
    let scanned = match &host.scan {
        None => warn("never"),
        Some(s) => format!(
            "{}{}",
            esc(&when(&s.generated_at)),
            if main_moved(repo, host) {
                " [main moved since scan]"
            } else {
                ""
            }
        ),
    };
    let scanned = format!("{scanned}{}", esc(&images_marker(repo, host)));
    let sbom = match sbom_status(host) {
        SbomStatus::Current(_) => "ok".to_string(),
        SbomStatus::Outdated(..) => warn("outdated"),
        SbomStatus::Missing => warn("missing"),
    };
    vec![
        link(&href, &host.name),
        esc(&deployed),
        behind_cell,
        urgent,
        severe,
        no_fix,
        exploited,
        excepted,
        current,
        by_deploy,
        by_update,
        scanned,
        sbom,
    ]
}
