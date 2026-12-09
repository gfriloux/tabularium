//! The urgency lists of a host page, and the markers of an entry in the other lists.

use crate::html::{esc, table};
use crate::model::*;
use crate::view::*;

/// Host pages sit two directories below the site root.
const UP: &str = "../../";

const URGENT_HEAD: [(&str, bool); 6] = [
    ("severity", true),
    ("CVE", false),
    ("package", false),
    ("version", false),
    ("action", false),
    ("why", false),
];
const EXPLOITED_HEAD: [(&str, bool); 5] = [
    ("severity", true),
    ("CVE", false),
    ("package", false),
    ("version", false),
    ("why", false),
];

fn p(text: &str) -> String {
    format!("<p>{}</p>", esc(text))
}

/// ` [urgent]` after a package, in the colour of a warning, or nothing.
pub fn marker(repo: &Repo, host: &Host, id: &str, package: &str) -> String {
    urgency_mark(repo, host, id, package).map_or(String::new(), |m| {
        format!(" <span class=\"warn\">{}</span>", esc(m))
    })
}

fn cve_link(id: &str) -> String {
    format!("<a href=\"{UP}{}\">{}</a>", esc(&cve_href(id)), esc(id))
}

fn rows(
    entries: &[UrgentEntry],
    with_action: bool,
    why: &dyn Fn(&UrgentEntry) -> String,
) -> Vec<Vec<String>> {
    entries
        .iter()
        .map(|e| {
            let mut cells = vec![
                severity_html(e.severity),
                cve_link(&e.id),
                esc(&e.package),
                esc(&e.version),
            ];
            if with_action {
                cells.push(esc(e.action.as_deref().unwrap_or("-")));
            }
            cells.push(esc(&why(e)));
            cells
        })
        .collect()
}

fn reasons(e: &UrgentEntry) -> String {
    if e.reasons.is_empty() {
        "-".to_string()
    } else {
        e.reasons.join(", ")
    }
}

/// The two lists, or the sentence saying why there is none.
pub fn section(repo: &Repo, host: &Host) -> String {
    let u = match urgency_state(repo, host) {
        UrgencyState::Absent => return p("no urgency computed (tabularium urgent)"),
        UrgencyState::Outdated => return p("urgency outdated (tabularium urgent)"),
        UrgencyState::Current(u) => u,
    };
    if u.coverage != "covered" {
        return p("urgency unknown: the deployed state is not covered by a scan");
    }
    let mut notes = Vec::new();
    if !u.unknown.is_empty() {
        notes.push(p(&format!("comparison unknown: {}", u.unknown.join(", "))));
    }
    if !u.degraded.is_empty() {
        notes.push(p(&format!(
            "comparison degraded: {}",
            u.degraded.join(", ")
        )));
    }
    let count = if u.unknown.len() >= 2 {
        "?".to_string()
    } else {
        u.urgent.len().to_string()
    };
    let urgent = format!(
        "<h3 id=\"urgent\">urgent ({count})</h3>\n{}\n{}",
        notes.join("\n"),
        table(
            "urgent-table",
            &URGENT_HEAD,
            &rows(&u.urgent, true, &reasons)
        )
    );
    let known = repo
        .urgency
        .as_ref()
        .is_some_and(|x| x.kev_version.is_some());
    let exploited = if known {
        format!(
            "<h3 id=\"exploited\">exploited, no fix ({})</h3>\n{}",
            u.exploited_no_fix.len(),
            table(
                "exploited-table",
                &EXPLOITED_HEAD,
                &rows(&u.exploited_no_fix, false, &|_| "KEV".to_string())
            )
        )
    } else {
        format!(
            "<h3 id=\"exploited\">exploited, no fix (?)</h3>\n{}",
            p("KEV catalogue unavailable")
        )
    };
    format!("{urgent}\n{exploited}")
}
