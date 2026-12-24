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

const NO_FIX_HEAD: [(&str, bool); 6] = [
    ("severity", true),
    ("CVE", false),
    ("container", false),
    ("package", false),
    ("version", false),
    ("fix", false),
];

const EXCEPTED_HEAD: [(&str, bool); 7] = [
    ("severity", true),
    ("CVE", false),
    ("container", false),
    ("package", false),
    ("gesture", false),
    ("reason", false),
    ("review date", false),
];

const EXPOSURE_HEAD: [(&str, bool); 4] = [
    ("name", false),
    ("exposure", false),
    ("why", false),
    ("kind", false),
];

fn p(text: &str) -> String {
    format!("<p>{}</p>", esc(text))
}

/// Markers after a package, in the colour of a warning, or nothing.
pub fn marker(repo: &Repo, host: &Host, id: &str, package: &str) -> String {
    marks_html(&urgency_marks(repo, host, id, package))
}

fn marks_html(marks: &[&str]) -> String {
    marks
        .iter()
        .map(|m| format!(" <span class=\"warn\">{}</span>", esc(m)))
        .collect()
}

/// Markers of a CVE of the list page: those of any of its hosts, urgent first.
pub fn list_marker(store: &Store, e: &crate::cross::CveEntry) -> String {
    let mut all: Vec<&'static str> = Vec::new();
    for r in &e.rows {
        let Some(repo) = store.repos.iter().find(|repo| repo.name == r.repo) else {
            continue;
        };
        let Some(host) = repo.hosts.iter().find(|h| h.name == r.host) else {
            continue;
        };
        for m in urgency_marks(repo, host, &e.id, &r.package) {
            if !all.contains(&m) {
                all.push(m);
            }
        }
    }
    all.sort_by_key(|m| *m != "[urgent]");
    marks_html(&all)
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
                format!("{}{}", esc(&entry_package(e)), expired_html(e)),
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

/// ` [exception expired <date>]` after the package of an entry whose only matching exceptions have expired.
fn expired_html(e: &UrgentEntry) -> String {
    match &e.exception_expired {
        Some(d) => marks_html(&[&format!("[exception expired {d}]")]),
        None => String::new(),
    }
}

/// What an exception says, as `exception_text` in `urgent-report.jq` without the reason.
fn gesture(x: &Exception) -> String {
    if x.kind == "not_affected" {
        format!("not affected ({})", x.justification.as_deref().unwrap_or(""))
    } else {
        format!("later until {}", x.review_by.as_deref().unwrap_or(""))
    }
}

/// The `excepted` table, or the sentence saying the document did not read; then one line per invalid statement.
fn excepted(u: &HostUrgency) -> String {
    if u.exceptions.unreadable {
        return p("excepted: ? (exceptions unreadable)");
    }
    let rows: Vec<Vec<String>> = u
        .excepted
        .iter()
        .filter_map(|e| {
            let x = e.exception.as_ref()?;
            Some(vec![
                severity_html(e.severity),
                cve_link(&e.id),
                esc(e.image.as_deref().unwrap_or("")),
                esc(&e.package),
                esc(&gesture(x)),
                esc(x.reason.as_deref().unwrap_or("")),
                esc(x.review_by.as_deref().unwrap_or("-")),
            ])
        })
        .collect();
    let mut out = vec![format!(
        "<h3 id=\"excepted\">excepted ({})</h3>\n{}",
        excepted_count(u),
        table("excepted-table", &EXCEPTED_HEAD, &rows)
    )];
    out.extend(u.exceptions.invalid.iter().map(|(index, cve, why)| {
        let named = cve.as_ref().map_or(String::new(), |c| format!(" {c}"));
        p(&format!(
            "exceptions: statement {index} invalid ({why}){named}"
        ))
    }));
    out.join("\n")
}

/// `<container>: <package>` for an entry that comes from an image, as `entry_text` in `urgent-report.jq`.
fn entry_package(e: &UrgentEntry) -> String {
    match &e.image {
        Some(i) => format!("{i}: {}", e.package),
        None => e.package.clone(),
    }
}

fn fix_text(e: &UrgentEntry) -> &'static str {
    if e.fix_unknown {
        "fix unknown"
    } else if e.fix.as_deref() == Some("wont-fix") {
        "will not fix"
    } else if e.fix.as_deref() == Some("fixed") {
        "fix upstream"
    } else {
        "no fix known"
    }
}

/// The `severe, no image fix` list, or the sentence saying why its figure is `?`.
fn no_image_fix(repo: &Repo, host: &Host, u: &HostUrgency) -> String {
    let Some(list) = u
        .severe_no_image_fix
        .as_ref()
        .filter(|_| no_fix_cell(repo, host) != "?")
    else {
        let why = if u.severe_no_image_fix.is_none() {
            format!("images not scanned, rescan: tabularium cve {}", host.name)
        } else if no_image_scanned(u) {
            "no image scanned".to_string()
        } else {
            "exposure unknown".to_string()
        };
        return p(&format!("severe, no image fix: ? ({why})"));
    };
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|e| {
            vec![
                severity_html(e.severity),
                cve_link(&e.id),
                esc(e.image.as_deref().unwrap_or("")),
                format!("{}{}", esc(&e.package), expired_html(e)),
                esc(&e.version),
                esc(fix_text(e)),
            ]
        })
        .collect();
    let wont = wont_fix_count(list);
    let apart = if wont > 0 {
        format!("; {wont} the distribution will not fix")
    } else {
        String::new()
    };
    format!(
        "<h3 id=\"no-image-fix\">severe, no image fix ({}{apart})</h3>\n{}",
        no_fix_count(list),
        table("no-image-fix-table", &NO_FIX_HEAD, &rows)
    )
}

/// The `containers:` sentence and the `main:` lines, as `containers_lines` in `urgent-report.jq`.
fn containers(i: &Images) -> Vec<String> {
    if i.declared == 0 {
        return Vec::new();
    }
    let unscanned = i.declared.saturating_sub(i.scanned);
    let mut line = format!("containers: {} images, {} scanned", i.declared, i.scanned);
    if unscanned > 0 {
        line.push_str(&format!(", {unscanned} not scanned"));
        if !i.not_scanned.is_empty() {
            let why: Vec<String> = i
                .not_scanned
                .iter()
                .map(|(n, r)| format!("{n}: {r}"))
                .collect();
            line.push_str(&format!(" ({})", why.join(", ")));
        }
    }
    let mut out = vec![p(&line)];
    out.extend(
        i.main_not_scanned
            .iter()
            .map(|(n, r)| p(&format!("main: {n}: {r}"))),
    );
    out
}

fn reasons(e: &UrgentEntry) -> String {
    let mut s = if e.reasons.is_empty() {
        "-".to_string()
    } else {
        e.reasons.join(", ")
    };
    if !e.via.is_empty() {
        s.push_str(&format!(" via {}", e.via.join(", ")));
    }
    s
}

/// The `severe, not exposed` list, or the sentence saying why its figure is `?`.
fn severe(repo: &Repo, host: &Host, u: &HostUrgency) -> String {
    if urgent_cell(repo, host) == "?" || u.exposure_known != Some(true) {
        let why = if u.exposure_entries.is_none() {
            format!("exposure unknown, rescan: tabularium cve {}", host.name)
        } else {
            "exposure incomplete".to_string()
        };
        return p(&format!("severe, not exposed: ? ({why})"));
    }
    format!(
        "<h3 id=\"severe\">severe, not exposed ({})</h3>\n{}",
        u.severe_not_exposed.len(),
        table(
            "severe-table",
            &URGENT_HEAD,
            &rows(&u.severe_not_exposed, true, &reasons)
        )
    )
}

/// The exposure table; "nothing exposed" only when the exposure is known
/// (unreadable entries are filtered out of the list).
fn exposure_table(entries: &[ExposureEntry], known: bool) -> String {
    if entries.is_empty() && known {
        return format!(
            "<h3 id=\"exposure\">exposure</h3>\n{}",
            p("exposure: nothing exposed")
        );
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                esc(&e.name),
                esc(if e.exposed { "exposed" } else { "not exposed" }),
                if e.origin == "deduced" {
                    esc("deduced")
                } else {
                    esc(&format!("\"{}\"", e.reason.as_deref().unwrap_or("")))
                },
                esc(if e.container { "container" } else { "" }),
            ]
        })
        .collect();
    format!(
        "<h3 id=\"exposure\">exposure</h3>\n{}",
        table("exposure-table", &EXPOSURE_HEAD, &rows)
    )
}

/// The two lists, or the sentence saying why there is none.
pub fn section(repo: &Repo, host: &Host) -> String {
    let u = match urgency_state(repo, host) {
        UrgencyState::Absent => return p("no urgency computed (tabularium urgent)"),
        UrgencyState::Stale => {
            return p(&format!(
                "urgency unknown: the scan predates the last deploy (tabularium cve {})",
                host.name
            ))
        }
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
                &rows(&u.exploited_no_fix, false, &|e| {
                    if e.fix_unknown {
                        "KEV, fix unknown".to_string()
                    } else {
                        "KEV".to_string()
                    }
                })
            )
        )
    } else {
        format!(
            "<h3 id=\"exploited\">exploited, no fix (?)</h3>\n{}",
            p("KEV catalogue unavailable")
        )
    };
    let mut out = vec![
        urgent,
        severe(repo, host, u),
        no_image_fix(repo, host, u),
        exploited,
        excepted(u),
    ];
    if let Some(entries) = &u.exposure_entries {
        out.push(exposure_table(entries, u.exposure_known == Some(true)));
    }
    if let Some(i) = &u.images {
        out.extend(containers(i));
    }
    out.join("\n")
}
