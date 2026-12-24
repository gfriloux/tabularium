//! Figures derived from the model, with the rules of `src/jq/status.jq`.

use crate::model::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    Never,
    /// The deployed state was scanned on another toplevel than the newest record's.
    Stale,
    Scanned,
}

pub fn scan_status(host: &Host) -> ScanStatus {
    let Some(scan) = &host.scan else {
        return ScanStatus::Never;
    };
    match (&scan.deployed.toplevel, host.records.first()) {
        (Some(top), Some(rec)) if *top != rec.subject => ScanStatus::Stale,
        _ => ScanStatus::Scanned,
    }
}

/// `…-26.11.20261105.f9a75f4` -> `2026-11-05`.
pub fn nixpkgs_date(subject: &str) -> Option<String> {
    let (rest, rev) = subject.rsplit_once('.')?;
    if rev.is_empty()
        || !rev
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let (_, d) = rest.rsplit_once('.')?;
    if d.len() != 8 || !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{}-{}-{}", &d[0..4], &d[4..6], &d[6..8]))
}

pub fn lag_text(lag: &Lag) -> String {
    let n = |v: Option<i64>| v.map_or("?".to_string(), |v| v.to_string());
    let parts = || format!("{} d, {} c", n(lag.days), n(lag.commits));
    match lag.status.as_deref() {
        Some("behind") => parts(),
        Some("ahead") => format!("ahead {}", parts()),
        Some(s) => s.to_string(),
        None => "?".to_string(),
    }
}

pub fn behind_main(repo: &Repo, host: &Host) -> String {
    let Some(fresh) = &repo.freshness else {
        return "?".to_string();
    };
    let Some(Some(lag)) = fresh.hosts.get(&host.name) else {
        return "?".to_string();
    };
    match host.records.first() {
        Some(rec) if fresh.generated_at < rec.deployed_at => "stale".to_string(),
        _ => lag_text(lag),
    }
}

/// The `behind main` cell shared by the fleet and host pages: `stale` and a lag in days and
/// commits are warnings, `?`, `up-to-date` and `ahead` are not.
pub fn behind_cell(repo: &Repo, host: &Host) -> String {
    let behind = behind_main(repo, host);
    let text = crate::html::esc(&behind);
    if behind == "stale"
        || (behind != "?" && behind != "up-to-date" && !behind.starts_with("ahead"))
    {
        format!("<span class=\"warn\">{text}</span>")
    } else {
        text
    }
}

/// `main` is known to have moved since the scan when a freshness export made
/// after it names another commit. An older export says nothing: `main` moved
/// before the scan, not since. Timestamps are ISO 8601 UTC and compare as text.
pub fn main_moved(repo: &Repo, host: &Host) -> bool {
    let (Some(scan), Some(fresh)) = (host.scan.as_ref(), repo.freshness.as_ref()) else {
        return false;
    };
    fresh.generated_at > scan.generated_at
        && matches!((&scan.main_commit, &fresh.main_commit), (Some(a), Some(b)) if a != b)
}

/// What the urgency export says of a host.
pub enum UrgencyState<'a> {
    /// No export, or the host is not in it.
    Absent,
    /// The scan the export rests on predates the last deploy: nothing is known.
    Stale,
    /// The host was scanned again since the export: its figures are old.
    Outdated,
    Current(&'a HostUrgency),
}

/// A review date of the host's exceptions is before the generation day (the review day itself is not past), as `review_passed` in `status.jq`.
fn review_passed(repo: &Repo, u: &HostUrgency) -> bool {
    !repo.today.is_empty()
        && u.exceptions
            .next_review
            .as_deref()
            .is_some_and(|d| d < repo.today.as_str())
}

pub fn urgency_state<'a>(repo: &'a Repo, host: &Host) -> UrgencyState<'a> {
    let Some(u) = repo.urgency.as_ref().and_then(|u| u.hosts.get(&host.name)) else {
        return UrgencyState::Absent;
    };
    if scan_status(host) == ScanStatus::Stale {
        UrgencyState::Stale
    } else if u.scan.as_deref() != host.scan.as_ref().map(|s| s.generated_at.as_str())
        || review_passed(repo, u)
    {
        UrgencyState::Outdated
    } else {
        UrgencyState::Current(u)
    }
}

pub const OUTDATED: &str = "outdated (tabularium urgent)";

/// The `urgent` cell as text, the one of `urgent_figure` in `status.jq`.
pub fn urgent_cell(repo: &Repo, host: &Host) -> String {
    match urgency_state(repo, host) {
        UrgencyState::Absent | UrgencyState::Stale => "?".to_string(),
        UrgencyState::Outdated => OUTDATED.to_string(),
        UrgencyState::Current(u) => {
            if u.coverage != "covered" || u.unknown.len() >= 2 {
                return "?".to_string();
            }
            let mut s = u.urgent.len().to_string();
            if let Some(first) = u.unknown.first() {
                s.push_str(&format!(" [{first} unknown]"));
            }
            if !u.degraded.is_empty() {
                s.push_str(" [degraded]");
            }
            s
        }
    }
}

/// The `exploited, no fix` cell as text.
pub fn exploited_cell(repo: &Repo, host: &Host) -> String {
    let kev_known = repo
        .urgency
        .as_ref()
        .is_some_and(|u| u.kev_version.is_some());
    match urgency_state(repo, host) {
        UrgencyState::Absent | UrgencyState::Stale => "?".to_string(),
        UrgencyState::Outdated => "-".to_string(),
        UrgencyState::Current(u) if u.coverage == "covered" && kev_known => {
            u.exploited_no_fix.len().to_string()
        }
        UrgencyState::Current(_) => "?".to_string(),
    }
}

/// The `severe, not exposed` cell as text, the one of `severe_cell` in `urgency.jq`.
pub fn severe_cell(repo: &Repo, host: &Host) -> String {
    match urgency_state(repo, host) {
        UrgencyState::Absent | UrgencyState::Stale => "?".to_string(),
        UrgencyState::Outdated => "-".to_string(),
        UrgencyState::Current(u) => {
            if urgent_cell(repo, host) == "?" || u.exposure_known != Some(true) {
                "?".to_string()
            } else {
                u.severe_not_exposed.len().to_string()
            }
        }
    }
}

/// Entries in the unit of the lists: a host entry once, an image entry once per container and CVE, as `entry_count` in `urgency.jq`.
fn entry_count<'a>(list: impl Iterator<Item = &'a UrgentEntry>) -> usize {
    let mut host = 0;
    let mut images = std::collections::BTreeSet::new();
    for e in list {
        match &e.image {
            None => host += 1,
            Some(i) => {
                images.insert((i.as_str(), e.id.as_str()));
            }
        }
    }
    host + images.len()
}

/// Entries excepted, as `excepted_count` in `urgency.jq`.
pub fn excepted_count(u: &HostUrgency) -> usize {
    entry_count(u.excepted.iter())
}

/// Entries of the four lists whose only matching statements have expired, as `expired_count` in `urgency.jq`.
fn expired_count(u: &HostUrgency) -> usize {
    entry_count(
        u.urgent
            .iter()
            .chain(&u.severe_not_exposed)
            .chain(u.severe_no_image_fix.iter().flatten())
            .chain(&u.exploited_no_fix)
            .filter(|e| e.exception_expired.is_some()),
    )
}

/// The `excepted` cell as text, the one of `excepted_cell` in `urgency.jq`.
pub fn excepted_cell(repo: &Repo, host: &Host) -> String {
    match urgency_state(repo, host) {
        UrgencyState::Absent | UrgencyState::Stale => "?".to_string(),
        UrgencyState::Outdated => "-".to_string(),
        UrgencyState::Current(u) => {
            if u.coverage != "covered" || u.exceptions.unreadable {
                return "?".to_string();
            }
            let mut s = excepted_count(u).to_string();
            let expired = expired_count(u);
            if expired > 0 {
                s.push_str(&format!(" [{expired} expired]"));
            }
            s
        }
    }
}

/// The (container, CVE) pairs of `severe, no image fix` whose every entry the distribution will not fix, as `wont_fix_groups` in `urgency.jq`.
fn wont_fix_groups(list: &[UrgentEntry]) -> std::collections::BTreeSet<(Option<&str>, &str)> {
    let mut groups: std::collections::BTreeMap<(Option<&str>, &str), bool> = Default::default();
    for e in list {
        let wont = e.fix.as_deref() == Some("wont-fix") && !e.fix_unknown;
        let all = groups
            .entry((e.image.as_deref(), e.id.as_str()))
            .or_insert(true);
        *all &= wont;
    }
    groups
        .into_iter()
        .filter_map(|(k, all)| all.then_some(k))
        .collect()
}

/// CVEs the distribution will not fix, counted apart, as `wont_fix_count` in `urgency.jq`.
pub fn wont_fix_count(list: &[UrgentEntry]) -> usize {
    wont_fix_groups(list).len()
}

/// One per CVE and container, without the ones the distribution will not fix, as `no_fix_count` in `urgency.jq`.
pub fn no_fix_count(list: &[UrgentEntry]) -> usize {
    list.iter()
        .map(|e| (e.image.as_deref(), e.id.as_str()))
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        - wont_fix_count(list)
}

/// The `severe, no image fix` cell as text, the one of `no_fix_cell` in `urgency.jq`.
pub fn no_fix_cell(repo: &Repo, host: &Host) -> String {
    match urgency_state(repo, host) {
        UrgencyState::Absent | UrgencyState::Stale => "?".to_string(),
        UrgencyState::Outdated => "-".to_string(),
        UrgencyState::Current(u) => match &u.severe_no_image_fix {
            Some(l)
                if urgent_cell(repo, host) != "?"
                    && u.exposure_known == Some(true)
                    && !no_image_scanned(u) =>
            {
                no_fix_count(l).to_string()
            }
            _ => "?".to_string(),
        },
    }
}

/// Images declared and none read (`--no-images`, every image failed): no figure, never 0.
pub fn no_image_scanned(u: &HostUrgency) -> bool {
    u.images
        .as_ref()
        .is_some_and(|i| i.declared > 0 && i.scanned == 0)
}

/// ` [N images not scanned]` marker of the host's row (`images_marker` in `urgency.jq`), empty
/// unless the urgency is current.
pub fn images_marker(repo: &Repo, host: &Host) -> String {
    let UrgencyState::Current(u) = urgency_state(repo, host) else {
        return String::new();
    };
    match u
        .images
        .as_ref()
        .map_or(0, |i| i.declared.saturating_sub(i.scanned))
    {
        0 => String::new(),
        1 => " [1 image not scanned]".to_string(),
        n => format!(" [{n} images not scanned]"),
    }
}

/// The markers an entry of a host carries in the lists of CVEs, urgent first; none unless the
/// host's urgency is current. Only the host's own packages: an image entry of the same CVE and
/// package name is another package.
pub fn urgency_marks(repo: &Repo, host: &Host, id: &str, package: &str) -> Vec<&'static str> {
    let UrgencyState::Current(u) = urgency_state(repo, host) else {
        return Vec::new();
    };
    let named = |l: &[UrgentEntry]| {
        l.iter()
            .any(|e| e.image.is_none() && e.id == id && e.package == package)
    };
    [
        (named(&u.urgent), "[urgent]"),
        (named(&u.exploited_no_fix), "[exploited, no fix]"),
    ]
    .into_iter()
    .filter_map(|(on, m)| on.then_some(m))
    .collect()
}

pub fn is_kernel(c: &Cve) -> bool {
    c.package == "linux"
}

pub fn tier(c: &Cve) -> &'static str {
    if c.sources.len() >= 2 {
        "solid"
    } else {
        "triage"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figures {
    pub current: Option<usize>,
    pub kernel: Option<usize>,
    pub fixed_by_deploy: Option<usize>,
    pub fixed_by_update: Option<usize>,
    pub deploy_degraded: bool,
    pub update_degraded: bool,
}

pub fn figures(host: &Host) -> Figures {
    let mut f = Figures {
        current: None,
        kernel: None,
        fixed_by_deploy: None,
        fixed_by_update: None,
        deploy_degraded: false,
        update_degraded: false,
    };
    let (ScanStatus::Scanned, Some(scan)) = (scan_status(host), &host.scan) else {
        return f;
    };
    if scan.deployed.status == "scanned" {
        let kernel = scan.deployed.cves.iter().filter(|c| is_kernel(c)).count();
        f.kernel = Some(kernel);
        f.current = Some(scan.deployed.cves.len() - kernel);
    }
    let count = |c: &Comparison| match c {
        Comparison::Unavailable => (None, false),
        Comparison::Available(d) => (
            Some(d.fixed_solid.len() + d.fixed_triage.len() + d.fixed_patch.len()),
            d.degraded,
        ),
    };
    (f.fixed_by_deploy, f.deploy_degraded) = count(&scan.deploy);
    (f.fixed_by_update, f.update_degraded) = count(&scan.update_cmp);
    f
}

pub enum SbomStatus<'a> {
    Current(&'a Sbom),
    Outdated(&'a Sbom, &'a Record),
    Missing,
}

pub fn sbom_status(host: &Host) -> SbomStatus<'_> {
    if let Some(s) = host.records.first().and_then(|r| r.sbom.as_ref()) {
        return SbomStatus::Current(s);
    }
    host.records
        .iter()
        .skip(1)
        .find_map(|r| r.sbom.as_ref().map(|s| SbomStatus::Outdated(s, r)))
        .unwrap_or(SbomStatus::Missing)
}

/// `2026-11-07` of a deployment time, `?` when unreadable.
pub fn day(deployed_at: &str) -> String {
    crate::html::when(deployed_at).chars().take(10).collect()
}

/// The SBOM a host is searched by, the deployment it belongs to, and whether that one is
/// an earlier deployment.
pub fn sbom_owner(host: &Host) -> Option<(&Sbom, &Record, bool)> {
    match sbom_status(host) {
        SbomStatus::Current(s) => host.records.first().map(|r| (s, r, false)),
        SbomStatus::Outdated(s, r) => Some((s, r, true)),
        SbomStatus::Missing => None,
    }
}

pub fn host_href(repo: &str, host: &str) -> String {
    let h = crate::html::slug(host);
    format!("host/{}/{h}.html", crate::html::slug(repo))
}

/// Path of a CVE page relative to the site root.
pub fn cve_href(id: &str) -> String {
    format!("cve/{}.html", crate::html::slug(id))
}

/// Path of a cached SBOM relative to the site root.
pub fn sbom_href(repo: &str, host: &str, commit: &str) -> String {
    use crate::html::slug;
    format!(
        "sbom/{}/{}/{}.cdx.json",
        slug(repo),
        slug(host),
        slug(commit)
    )
}

pub fn severity_text(s: Option<f64>) -> String {
    s.map_or("-".to_string(), |v| format!("{v:.1}"))
}

/// The severity as a table cell: the number, in the colour of its level (none when unknown).
pub fn severity_html(s: Option<f64>) -> String {
    match s {
        None => severity_text(s),
        Some(v) => {
            let level = if v >= 7.0 {
                "high"
            } else if v >= 4.0 {
                "mid"
            } else {
                "low"
            };
            format!("<span class=\"sev-{level}\">{}</span>", severity_text(s))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lag(status: &str, days: Option<i64>, commits: Option<i64>) -> Lag {
        Lag {
            status: Some(status.to_string()),
            days,
            commits,
        }
    }

    #[test]
    fn nixpkgs_date_reads_the_toplevel_name() {
        assert_eq!(
            nixpkgs_date("/nix/store/x-nixos-system-skitarii-26.11.20261105.f9a75f4").as_deref(),
            Some("2026-11-05")
        );
        assert_eq!(nixpkgs_date("/nix/store/x-nixos-system-clochette"), None);
    }

    #[test]
    fn lag_text_follows_status_jq() {
        assert_eq!(
            lag_text(&lag("behind", Some(25), Some(24822))),
            "25 d, 24822 c"
        );
        assert_eq!(lag_text(&lag("ahead", Some(2), Some(3))), "ahead 2 d, 3 c");
        assert_eq!(lag_text(&lag("behind", None, None)), "? d, ? c");
        assert_eq!(lag_text(&lag("up-to-date", Some(0), Some(0))), "up-to-date");
        assert_eq!(
            lag_text(&Lag {
                status: None,
                days: None,
                commits: None
            }),
            "?"
        );
    }

    fn repo_host(fresh_at: &str) -> (Repo, Host) {
        let record = Record {
            deployed_at: "2026-11-07T21:34:27Z".into(),
            commit: "c".into(),
            subject: "s".into(),
            dirty: false,
            sbom: None,
        };
        let host = Host {
            name: "h".into(),
            records: vec![record],
            scan: None,
        };
        let freshness = Freshness {
            generated_at: fresh_at.into(),
            main_commit: None,
            inputs: Default::default(),
            hosts: [("h".to_string(), Some(lag("behind", Some(15), Some(11301))))].into(),
        };
        let repo = Repo {
            name: "r".into(),
            freshness: Some(freshness),
            urgency: None,
            today: String::new(),
            hosts: vec![host.clone()],
        };
        (repo, host)
    }

    #[test]
    fn behind_main_is_stale_when_freshness_predates_the_record() {
        let (repo, host) = repo_host("2026-11-06T00:00:00Z");
        assert_eq!(behind_main(&repo, &host), "stale");
        let (repo, host) = repo_host("2026-11-07T21:52:11Z");
        assert_eq!(behind_main(&repo, &host), "15 d, 11301 c");
    }

    #[test]
    fn behind_main_is_unknown_without_freshness() {
        let (mut repo, host) = repo_host("2026-11-07T21:52:11Z");
        repo.freshness = None;
        assert_eq!(behind_main(&repo, &host), "?");
    }

    #[test]
    fn severity_text_has_one_decimal_or_a_dash() {
        assert_eq!(severity_text(Some(8.1)), "8.1");
        assert_eq!(severity_text(Some(9.0)), "9.0");
        assert_eq!(severity_text(None), "-");
    }

    #[test]
    fn hrefs_are_slugged() {
        assert_eq!(cve_href("../x"), "cve/_._x.html");
        assert_eq!(sbom_href("nixos", "h", "abc"), "sbom/nixos/h/abc.cdx.json");
    }

    #[test]
    fn host_href_slugs_both_names() {
        assert_eq!(host_href("nixos", "skitarii"), "host/nixos/skitarii.html");
        assert_eq!(host_href("a/b", "../x"), "host/a_b/_._x.html");
    }
}
