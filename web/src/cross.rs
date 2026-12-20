//! The cross-host index of CVEs: one entry per id, one row per (repository, host, package).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::model::*;
use crate::view::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Fixed,
    StillAffected,
    Uncertain,
    Kernel,
    Unknown,
}

impl Outcome {
    pub fn text(self) -> &'static str {
        match self {
            Outcome::Fixed => "fixed",
            Outcome::StillAffected => "still affected",
            Outcome::Uncertain => "uncertain",
            Outcome::Kernel => "-",
            Outcome::Unknown => "?",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CveHostRow {
    pub repo: String,
    pub host: String,
    pub package: String,
    pub version: String,
    pub tier: &'static str,
    pub after_deploy: Outcome,
    pub after_update: Outcome,
    pub scanned_at: String,
}

#[derive(Debug, Clone)]
pub struct CveEntry {
    pub id: String,
    /// Highest known.
    pub severity: Option<f64>,
    pub packages: Vec<String>,
    pub rows: Vec<CveHostRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    pub total: usize,
    pub scanned: usize,
    pub stale: usize,
    pub never: usize,
}

/// What a host brings to the CVE pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cover {
    /// Scanned on the deployed toplevel, deployed state scanned.
    Covered,
    Stale,
    /// Never scanned, or the deployed state could not be scanned.
    Never,
}

pub fn cover(host: &Host) -> Cover {
    match (scan_status(host), &host.scan) {
        (ScanStatus::Scanned, Some(scan)) if scan.deployed.status == "scanned" => Cover::Covered,
        (ScanStatus::Stale, _) => Cover::Stale,
        _ => Cover::Never,
    }
}

pub fn coverage(store: &Store) -> Coverage {
    let mut c = Coverage {
        total: 0,
        scanned: 0,
        stale: 0,
        never: 0,
    };
    for host in store.repos.iter().flat_map(|r| &r.hosts) {
        c.total += 1;
        match cover(host) {
            Cover::Covered => c.scanned += 1,
            Cover::Stale => c.stale += 1,
            Cover::Never => c.never += 1,
        }
    }
    c
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomCoverage {
    pub current: usize,
    pub outdated: usize,
    pub missing: usize,
}

pub fn sbom_coverage(store: &Store) -> SbomCoverage {
    let mut c = SbomCoverage {
        current: 0,
        outdated: 0,
        missing: 0,
    };
    for host in store.repos.iter().flat_map(|r| &r.hosts) {
        match sbom_status(host) {
            SbomStatus::Current(_) => c.current += 1,
            SbomStatus::Outdated(..) => c.outdated += 1,
            SbomStatus::Missing => c.missing += 1,
        }
    }
    c
}

fn listed(list: &[Cve], c: &Cve) -> bool {
    list.iter().any(|x| x.id == c.id && x.package == c.package)
}

fn after_update(cmp: &Comparison, c: &Cve) -> Outcome {
    let Comparison::Available(d) = cmp else {
        return Outcome::Unknown;
    };
    if is_fixed(d, c) {
        Outcome::Fixed
    } else if listed(&d.uncertain, c) {
        Outcome::Uncertain
    } else if listed(&d.remaining_solid, c) || listed(&d.remaining_triage, c) {
        Outcome::StillAffected
    } else {
        Outcome::Unknown
    }
}

fn is_fixed(d: &Diff, c: &Cve) -> bool {
    listed(&d.fixed_solid, c) || listed(&d.fixed_triage, c) || listed(&d.fixed_patch, c)
}

/// `(after_deploy, after_update)` of an entry of the deployed state.
pub fn outcomes(scan: &Scan, c: &Cve) -> (Outcome, Outcome) {
    if is_kernel(c) {
        return (Outcome::Kernel, Outcome::Kernel);
    }
    let update = after_update(&scan.update_cmp, c);
    match &scan.deploy {
        Comparison::Unavailable => (Outcome::Unknown, update),
        Comparison::Available(d) if is_fixed(d, c) => (Outcome::Fixed, Outcome::Fixed),
        Comparison::Available(d) if listed(&d.uncertain, c) => (Outcome::Uncertain, update),
        Comparison::Available(_) => (Outcome::StillAffected, update),
    }
}

fn severity_order(a: Option<f64>, b: Option<f64>) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => y.total_cmp(&x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Severity high first (unknown last), then id.
pub fn cve_index(store: &Store) -> Vec<CveEntry> {
    let mut by_id: BTreeMap<String, CveEntry> = BTreeMap::new();
    for repo in &store.repos {
        for host in &repo.hosts {
            let (Cover::Covered, Some(scan)) = (cover(host), &host.scan) else {
                continue;
            };
            for c in &scan.deployed.cves {
                let (after_deploy, after_update) = outcomes(scan, c);
                let entry = by_id.entry(c.id.clone()).or_insert_with(|| CveEntry {
                    id: c.id.clone(),
                    severity: None,
                    packages: Vec::new(),
                    rows: Vec::new(),
                });
                if let Some(s) = c.severity {
                    entry.severity = Some(entry.severity.map_or(s, |e| e.max(s)));
                }
                if !entry.packages.contains(&c.package) {
                    entry.packages.push(c.package.clone());
                }
                entry.rows.push(CveHostRow {
                    repo: repo.name.clone(),
                    host: host.name.clone(),
                    package: c.package.clone(),
                    version: c.version.clone(),
                    tier: tier(c),
                    after_deploy,
                    after_update,
                    scanned_at: scan.generated_at.clone(),
                });
            }
        }
    }
    let mut entries: Vec<CveEntry> = by_id.into_values().collect();
    for e in &mut entries {
        e.packages.sort();
        e.rows
            .sort_by(|a, b| (&a.repo, &a.host, &a.package).cmp(&(&b.repo, &b.host, &b.package)));
    }
    entries.sort_by(|a, b| severity_order(a.severity, b.severity).then_with(|| a.id.cmp(&b.id)));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cve(id: &str, package: &str) -> Cve {
        Cve {
            id: id.into(),
            package: package.into(),
            version: "1.0".into(),
            severity: None,
            sources: vec!["a".into()],
        }
    }

    fn diff() -> Diff {
        Diff {
            degraded: false,
            missing_sources: vec![],
            fixed_solid: vec![],
            fixed_triage: vec![],
            fixed_patch: vec![],
            new_solid: vec![],
            new_triage: vec![],
            remaining_solid: vec![],
            remaining_triage: vec![],
            uncertain: vec![],
            kernel: None,
            bumps: None,
        }
    }

    fn state() -> State {
        State {
            status: "scanned".into(),
            reason: None,
            toplevel: None,
            cves: vec![],
            images: None,
        }
    }

    fn scan(deploy: Comparison, update_cmp: Comparison) -> Scan {
        Scan {
            generated_at: "2026-11-08T10:27:06Z".into(),
            main_commit: None,
            deployed: state(),
            main: state(),
            update: state(),
            deploy,
            update_cmp,
        }
    }

    fn avail(f: impl FnOnce(&mut Diff)) -> Comparison {
        let mut d = diff();
        f(&mut d);
        Comparison::Available(d)
    }

    use Comparison::Unavailable;
    use Outcome::*;

    fn x() -> Cve {
        cve("CVE-1", "bind")
    }

    #[test]
    fn kernel_is_a_dash_on_both_sides() {
        let s = scan(
            avail(|d| d.fixed_triage.push(cve("CVE-1", "linux"))),
            Unavailable,
        );
        assert_eq!(outcomes(&s, &cve("CVE-1", "linux")), (Kernel, Kernel));
    }

    #[test]
    fn fixed_by_deploy_is_fixed_after_update_too() {
        for list in 0..3 {
            let s = scan(
                avail(|d| match list {
                    0 => d.fixed_solid.push(x()),
                    1 => d.fixed_triage.push(x()),
                    _ => d.fixed_patch.push(x()),
                }),
                Unavailable,
            );
            assert_eq!(outcomes(&s, &x()), (Fixed, Fixed));
        }
    }

    #[test]
    fn uncertain_by_deploy_takes_the_update_outcome() {
        let s = scan(
            avail(|d| d.uncertain.push(x())),
            avail(|d| d.fixed_solid.push(x())),
        );
        assert_eq!(outcomes(&s, &x()), (Uncertain, Fixed));
    }

    #[test]
    fn available_deploy_without_the_entry_is_still_affected() {
        let s = scan(avail(|_| {}), avail(|d| d.remaining_solid.push(x())));
        assert_eq!(outcomes(&s, &x()), (StillAffected, StillAffected));
    }

    #[test]
    fn unavailable_deploy_is_unknown_never_still_affected() {
        let s = scan(Unavailable, avail(|d| d.fixed_triage.push(x())));
        assert_eq!(outcomes(&s, &x()), (Unknown, Fixed));
    }

    #[test]
    fn update_lists_give_fixed_uncertain_or_still_affected() {
        let s = scan(avail(|_| {}), avail(|d| d.fixed_patch.push(x())));
        assert_eq!(outcomes(&s, &x()).1, Fixed);
        let s = scan(avail(|_| {}), avail(|d| d.uncertain.push(x())));
        assert_eq!(outcomes(&s, &x()).1, Uncertain);
        let s = scan(avail(|_| {}), avail(|d| d.remaining_triage.push(x())));
        assert_eq!(outcomes(&s, &x()).1, StillAffected);
    }

    #[test]
    fn update_unavailable_or_without_the_entry_is_unknown() {
        let s = scan(avail(|_| {}), Unavailable);
        assert_eq!(outcomes(&s, &x()).1, Unknown);
        let s = scan(avail(|_| {}), avail(|_| {}));
        assert_eq!(outcomes(&s, &x()).1, Unknown);
    }

    #[test]
    fn membership_is_by_id_and_package() {
        let s = scan(
            avail(|d| d.fixed_triage.push(cve("CVE-1", "libraw"))),
            Unavailable,
        );
        assert_eq!(outcomes(&s, &x()), (StillAffected, Unknown));
    }

    #[test]
    fn outcome_texts() {
        let t: Vec<&str> = [Fixed, StillAffected, Uncertain, Kernel, Unknown]
            .iter()
            .map(|o| o.text())
            .collect();
        assert_eq!(t, ["fixed", "still affected", "uncertain", "-", "?"]);
    }
}
