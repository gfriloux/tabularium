//! `host/<repo>/<host>.html`: one host in full, as `tabularium status <host>` does.

use std::cmp::Ordering;
use std::path::PathBuf;

use crate::html::{esc, filters, licence_filters, page, table, table_attrs, when, Nav};
use crate::model::*;
use crate::pages::urgency;
use crate::view::*;

/// Pages sit two directories below the site root.
const UP: &str = "../../";
const DEPLOY: &str = "deployed → main";
const UPDATE: &str = "main → update";

const CVE_HEAD: [(&str, bool); 6] = [
    ("severity", true),
    ("CVE", false),
    ("package", false),
    ("version", false),
    ("tier", false),
    ("sources", false),
];
const CMP_HEAD: [(&str, bool); 7] = [
    ("comparison", false),
    ("severity", true),
    ("CVE", false),
    ("package", false),
    ("version", false),
    ("tier", false),
    ("sources", false),
];

pub fn render(store: &Store, now: &str) -> Vec<(PathBuf, String)> {
    store
        .repos
        .iter()
        .flat_map(|repo| {
            repo.hosts.iter().map(move |host| {
                let body = format!(
                    "{}\n{}\n{}\n{}\n{}",
                    header(repo, host),
                    cve_section(repo, host),
                    images_section(host),
                    components_section(host),
                    deployments_section(repo, host)
                );
                (
                    PathBuf::from(host_href(&repo.name, &host.name)),
                    page(&host.name, 2, Nav::None, now, &body),
                )
            })
        })
        .collect()
}

fn warn(text: &str) -> String {
    format!("<span class=\"warn\">{}</span>", esc(text))
}

fn download(repo: &str, host: &str, commit: &str) -> String {
    format!(
        "<a href=\"{UP}{}\">download</a>",
        esc(&sbom_href(repo, host, commit))
    )
}

fn day(deployed_at: &str) -> String {
    when(deployed_at)
        .split(' ')
        .next()
        .unwrap_or("?")
        .to_string()
}

fn short(commit: &str) -> String {
    commit.chars().take(7).collect()
}

fn header(repo: &Repo, host: &Host) -> String {
    let deployed = host.records.first().map_or("?".to_string(), |r| {
        format!(
            "{}, commit {}, nixpkgs {}{}",
            when(&r.deployed_at),
            short(&r.commit),
            nixpkgs_date(&r.subject).unwrap_or_else(|| "?".to_string()),
            if r.dirty { ", dirty" } else { "" }
        )
    });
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
    let sbom = match sbom_status(host) {
        SbomStatus::Current(s) => format!(
            "{} components, {}",
            s.components.len(),
            download(&repo.name, &host.name, &s.commit)
        ),
        SbomStatus::Outdated(_, rec) => warn(&outdated_label(rec)),
        SbomStatus::Missing => warn("missing"),
    };
    let rows = [
        ("repository", esc(&repo.name)),
        ("deployed", esc(&deployed)),
        ("behind main", behind_cell(repo, host)),
        ("scanned", scanned),
        ("SBOM", sbom),
    ];
    let items: String = rows
        .iter()
        .map(|(k, v)| format!("<dt>{k}</dt>\n<dd>{v}</dd>\n"))
        .collect();
    format!("<dl>\n{items}</dl>")
}

fn outdated_label(rec: &Record) -> String {
    format!("SBOM of an earlier deployment, {}", day(&rec.deployed_at))
}

// --- CVE section -----------------------------------------------------------

fn by_severity(a: &Cve, b: &Cve) -> Ordering {
    match (a.severity, b.severity) {
        (Some(x), Some(y)) => y.total_cmp(&x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
    .then_with(|| a.id.cmp(&b.id))
}

/// One table row: the attributes, then the cells (without the comparison column).
fn cve_row(c: &Cve, tier: &str, sources: &str, mark: &str) -> (String, Vec<String>) {
    let sev = severity_text(c.severity);
    (
        format!(
            " data-tier=\"{}\" data-severity=\"{}\"",
            esc(tier),
            esc(&sev)
        ),
        vec![
            severity_html(c.severity),
            format!(
                "<a href=\"{UP}{}\">{}</a>",
                esc(&cve_href(&c.id)),
                esc(&c.id)
            ),
            format!("{}{mark}", esc(&c.package)),
            esc(&c.version),
            esc(tier),
            esc(sources),
        ],
    )
}

fn sorted<'a>(cves: &'a [Cve]) -> Vec<&'a Cve> {
    let mut v: Vec<&Cve> = cves.iter().collect();
    v.sort_by(|a, b| by_severity(a, b));
    v
}

/// Rows of the CVEs of a state, sources joined, tier from the sources.
fn state_rows(cves: &[&Cve]) -> Vec<(String, Vec<String>)> {
    cves.iter()
        .map(|c| cve_row(c, tier(c), &c.sources.join(", "), ""))
        .collect()
}

/// Rows of comparison lists: the tier is the list the entry is in.
fn list_rows(
    lists: &[(&str, &[Cve])],
    mark: &dyn Fn(&Cve) -> String,
) -> Vec<(String, Vec<String>)> {
    let mut all: Vec<(&Cve, &str)> = lists
        .iter()
        .flat_map(|(tier, cves)| cves.iter().map(move |c| (c, *tier)))
        .collect();
    all.sort_by(|a, b| by_severity(a.0, b.0));
    all.into_iter()
        .map(|(c, t)| cve_row(c, t, "", &mark(c)))
        .collect()
}

fn with_comparison(label: &str, rows: Vec<(String, Vec<String>)>) -> Vec<(String, Vec<String>)> {
    rows.into_iter()
        .map(|(attrs, mut cells)| {
            cells.insert(0, esc(label));
            (attrs, cells)
        })
        .collect()
}

fn state_reason(name: &str, s: &State) -> Option<String> {
    (s.status != "scanned").then(|| {
        format!(
            "{name}: {}",
            s.reason.as_deref().unwrap_or(s.status.as_str())
        )
    })
}

/// `unavailable (deployed: <reason>, main: <reason>)`, as `report.jq` prints it.
fn unavailable_text(label: &str, from: (&str, &State), to: (&str, &State)) -> String {
    let why: Vec<String> = [from, to]
        .iter()
        .filter_map(|(n, s)| state_reason(n, s))
        .collect();
    format!("{label}: unavailable ({})", why.join(", "))
}

fn comparisons(scan: &Scan) -> [(&'static str, &Comparison, String); 2] {
    [
        (
            DEPLOY,
            &scan.deploy,
            unavailable_text(DEPLOY, ("deployed", &scan.deployed), ("main", &scan.main)),
        ),
        (
            UPDATE,
            &scan.update_cmp,
            unavailable_text(UPDATE, ("main", &scan.main), ("update", &scan.update)),
        ),
    ]
}

fn p(text: &str) -> String {
    format!("<p>{}</p>", esc(text))
}

fn cve_section(repo: &Repo, host: &Host) -> String {
    let body = match (scan_status(host), &host.scan) {
        (ScanStatus::Never, _) | (_, None) => {
            p(&format!("no CVE scan (tabularium cve {})", host.name))
        }
        (ScanStatus::Stale, _) => p(&format!(
            "CVE scan predates the last deploy (tabularium cve {})",
            host.name
        )),
        (ScanStatus::Scanned, Some(scan)) => [
            filters("cve", true, true, false),
            current(scan),
            fixed(
                repo,
                host,
                "fixed by deploy",
                "fixed-by-deploy",
                &scan.deploy,
                &scan.deployed,
                &scan.main,
                ("deployed", "main"),
            ),
            fixed(
                repo,
                host,
                "fixed by update",
                "fixed-by-update",
                &scan.update_cmp,
                &scan.main,
                &scan.update,
                ("main", "update"),
            ),
            new_cves(scan),
            uncertain(scan),
            bumps(scan),
        ]
        .join("\n"),
    };
    format!(
        "<section id=\"cve\">\n<h2>CVE</h2>\n{}\n{body}\n</section>",
        urgency::section(repo, host)
    )
}

fn current(scan: &Scan) -> String {
    let st = &scan.deployed;
    if st.status != "scanned" {
        let why = state_reason("deployed", st).unwrap_or_default();
        return format!("<h3>current</h3>\n{}", p(&why));
    }
    let (kernel, rest): (Vec<&Cve>, Vec<&Cve>) =
        sorted(&st.cves).into_iter().partition(|c| is_kernel(c));
    format!(
        "<h3>current ({})</h3>\n{}\n<details>\n<summary>kernel: {} entries, counted apart</summary>\n{}\n</details>",
        rest.len(),
        table_attrs("current", &CVE_HEAD, &state_rows(&rest)),
        kernel.len(),
        table_attrs("kernel", &CVE_HEAD, &state_rows(&kernel)),
    )
}

#[allow(clippy::too_many_arguments)]
fn fixed(
    repo: &Repo,
    host: &Host,
    title: &str,
    id: &str,
    cmp: &Comparison,
    from: &State,
    to: &State,
    names: (&str, &str),
) -> String {
    let label = format!("{} → {}", names.0, names.1);
    match cmp {
        Comparison::Unavailable => format!(
            "<h3>{}</h3>\n{}",
            esc(title),
            p(&unavailable_text(&label, (names.0, from), (names.1, to)))
        ),
        Comparison::Available(d) => {
            let rows = list_rows(
                &[
                    ("solid", &d.fixed_solid),
                    ("triage", &d.fixed_triage),
                    ("patch", &d.fixed_patch),
                ],
                &|c| urgency::marker(repo, host, &c.id, &c.package),
            );
            format!(
                "<h3>{} ({}){}</h3>\n{}{}",
                esc(title),
                rows.len(),
                degraded_tag(d),
                kernel_line(d),
                table_attrs(id, &CVE_HEAD, &rows)
            )
        }
    }
}

/// `kernel: 193 → 190`, as the CLI prints it, or nothing when the counts are unknown.
fn kernel_line(d: &Diff) -> String {
    d.kernel.map_or(String::new(), |(from, to)| {
        format!("<p>kernel: {from} → {to}</p>\n")
    })
}

fn degraded_tag(d: &Diff) -> String {
    if d.degraded {
        format!(" [degraded: {}]", esc(&d.missing_sources.join(", ")))
    } else {
        String::new()
    }
}

fn new_cves(scan: &Scan) -> String {
    let mut rows = Vec::new();
    let mut notes = Vec::new();
    let mut known = false;
    for (label, cmp, why) in comparisons(scan) {
        match cmp {
            Comparison::Unavailable => notes.push(p(&why)),
            Comparison::Available(d) => {
                known = true;
                rows.extend(with_comparison(
                    label,
                    list_rows(
                        &[("solid", &d.new_solid), ("triage", &d.new_triage)],
                        &|_| String::new(),
                    ),
                ));
            }
        }
    }
    let count = if known {
        rows.len().to_string()
    } else {
        "?".to_string()
    };
    let table = if known {
        table_attrs("new", &CMP_HEAD, &rows)
    } else {
        String::new()
    };
    format!("<h3>new ({count})</h3>\n{table}\n{}", notes.join("\n"))
}

fn uncertain(scan: &Scan) -> String {
    let mut rows = Vec::new();
    for (label, cmp, _) in comparisons(scan) {
        if let Comparison::Available(d) = cmp {
            rows.extend(with_comparison(
                label,
                list_rows(&[("uncertain", &d.uncertain)], &|_| String::new()),
            ));
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "<h3>uncertain ({})</h3>\n{}",
        rows.len(),
        table_attrs("uncertain", &CMP_HEAD, &rows)
    )
}

fn bumps(scan: &Scan) -> String {
    let mut out = vec!["<h3>bumps of important packages</h3>".to_string()];
    for (label, cmp, _) in comparisons(scan) {
        let Comparison::Available(d) = cmp else {
            continue;
        };
        match &d.bumps {
            None => out.push(p(&format!("{label}: unknown"))),
            Some(b) if b.is_empty() => out.push(p(&format!("{label}: none"))),
            Some(b) => {
                let rows: Vec<Vec<String>> = b
                    .iter()
                    .map(|x| vec![esc(&x.name), esc(&x.from), esc(&x.to)])
                    .collect();
                let id = format!(
                    "bumps-{}",
                    if label == DEPLOY { "deploy" } else { "update" }
                );
                out.push(p(&format!("{label}:")));
                out.push(table(
                    &id,
                    &[("package", false), ("from", false), ("to", false)],
                    &rows,
                ));
            }
        }
    }
    out.join("\n")
}

// --- Components and deployments ---------------------------------------------

/// The container images of the deployed state; nothing for a scan made before images.
fn images_section(host: &Host) -> String {
    let Some(scan) = host
        .scan
        .as_ref()
        .filter(|_| scan_status(host) == ScanStatus::Scanned)
    else {
        return String::new();
    };
    let images = match &scan.deployed.images {
        Some(i) if !i.is_empty() => i,
        _ => return String::new(),
    };
    let rows: Vec<Vec<String>> = images
        .iter()
        .map(|i| {
            let status = match (&i.reason, i.scanned) {
                (_, true) => "scanned".to_string(),
                (Some(r), false) => format!("not scanned ({r})"),
                (None, false) => "not scanned".to_string(),
            };
            vec![
                esc(&i.name),
                esc(i.image.as_deref().unwrap_or("-")),
                esc(if i.pinned { "pinned" } else { "tag only" }),
                esc(&status),
                i.cves.map_or("-".to_string(), |n| n.to_string()),
            ]
        })
        .collect();
    format!(
        "<section id=\"images\">\n<h2>Images</h2>\n{}\n</section>",
        table(
            "images-table",
            &[
                ("name", false),
                ("image", false),
                ("pinned", false),
                ("status", false),
                ("CVE", true),
            ],
            &rows,
        )
    )
}

fn components_section(host: &Host) -> String {
    let (note, sbom) = match sbom_status(host) {
        SbomStatus::Current(s) => (String::new(), Some(s)),
        SbomStatus::Outdated(s, rec) => (p(&outdated_label(rec)), Some(s)),
        SbomStatus::Missing => (String::new(), None),
    };
    let body = match sbom {
        None => p(&format!("no SBOM (tabularium sbom {})", host.name)),
        Some(s) => {
            let rows: Vec<(String, Vec<String>)> = s
                .components
                .iter()
                .map(|c| {
                    let known = u8::from(!c.licences.is_empty());
                    let lic = if c.licences.is_empty() {
                        "unknown".to_string()
                    } else {
                        c.licences.join(", ")
                    };
                    (
                        format!(" data-licence=\"{known}\""),
                        vec![esc(&c.name), esc(&c.version), esc(&lic)],
                    )
                })
                .collect();
            format!(
                "{}\n{}",
                licence_filters("components-table"),
                table_attrs(
                    "components-table",
                    &[("name", false), ("version", false), ("licence", false)],
                    &rows,
                )
            )
        }
    };
    format!("<section id=\"components\">\n<h2>Components</h2>\n{note}\n{body}\n</section>")
}

fn deployments_section(repo: &Repo, host: &Host) -> String {
    let rows: Vec<Vec<String>> = host
        .records
        .iter()
        .map(|r| {
            let sbom = match &r.sbom {
                Some(s) => download(&repo.name, &host.name, &s.commit),
                None => warn("missing"),
            };
            vec![
                esc(&when(&r.deployed_at)),
                esc(&short(&r.commit)),
                esc(&nixpkgs_date(&r.subject).unwrap_or_else(|| "?".to_string())),
                (if r.dirty { "yes" } else { "no" }).to_string(),
                sbom,
            ]
        })
        .collect();
    format!(
        "<section id=\"deployments\">\n<h2>Deployments</h2>\n{}\n</section>",
        table(
            "deployments-table",
            &[
                ("deployed at", false),
                ("commit", false),
                ("nixpkgs", false),
                ("dirty", false),
                ("SBOM", false),
            ],
            &rows,
        )
    )
}
