//! The typed view of a tabularium store: a function of the directory, nothing else.

use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Store {
    /// Sorted by name.
    pub repos: Vec<Repo>,
    pub warnings: Vec<String>,
}

impl Store {
    /// The generation day of the site, from `now` (`YYYYMMDDTHHMMSSZ`).
    pub fn set_today(&mut self, now: &str) {
        let today = match (now.get(0..4), now.get(4..6), now.get(6..8)) {
            (Some(y), Some(m), Some(d)) => format!("{y}-{m}-{d}"),
            _ => String::new(),
        };
        for repo in &mut self.repos {
            repo.today = today.clone();
        }
    }
}

#[derive(Debug, Clone)]
pub struct Repo {
    pub name: String,
    pub freshness: Option<Freshness>,
    /// The newest readable `urgency/*.json`.
    pub urgency: Option<Urgency>,
    /// Generation day (`YYYY-MM-DD`), empty until `Store::set_today`: review dates are compared with it.
    pub today: String,
    /// Sorted by name.
    pub hosts: Vec<Host>,
}

#[derive(Debug, Clone)]
pub struct Lag {
    pub status: Option<String>,
    pub days: Option<i64>,
    pub commits: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct InputLag {
    pub branch: Option<String>,
    pub upstream: Option<Lag>,
}

#[derive(Debug, Clone)]
pub struct Freshness {
    pub generated_at: String,
    pub main_commit: Option<String>,
    /// `.predicate.inputs`
    pub inputs: BTreeMap<String, InputLag>,
    /// `.predicate.hosts[h].inputs.nixpkgs`
    pub hosts: BTreeMap<String, Option<Lag>>,
}

#[derive(Debug, Clone)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub licences: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Sbom {
    pub path: PathBuf,
    pub commit: String,
    pub components: Vec<Component>,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub deployed_at: String,
    pub commit: String,
    pub subject: String,
    pub dirty: bool,
    pub sbom: Option<Sbom>,
}

#[derive(Debug, Clone)]
pub struct Cve {
    pub id: String,
    pub package: String,
    pub version: String,
    pub severity: Option<f64>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct State {
    pub status: String,
    pub reason: Option<String>,
    pub toplevel: Option<String>,
    pub cves: Vec<Cve>,
    /// Container images of the state; `None` for a scan made before images.
    pub images: Option<Vec<ImageScan>>,
}

/// One container image of a scanned state.
#[derive(Debug, Clone)]
pub struct ImageScan {
    pub name: String,
    pub image: Option<String>,
    pub pinned: bool,
    pub scanned: bool,
    pub reason: Option<String>,
    /// Number of CVEs, `None` when the image was not scanned.
    pub cves: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct Bump {
    pub name: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone)]
pub struct Diff {
    pub degraded: bool,
    pub missing_sources: Vec<String>,
    pub fixed_solid: Vec<Cve>,
    pub fixed_triage: Vec<Cve>,
    pub fixed_patch: Vec<Cve>,
    pub new_solid: Vec<Cve>,
    pub new_triage: Vec<Cve>,
    pub remaining_solid: Vec<Cve>,
    pub remaining_triage: Vec<Cve>,
    pub uncertain: Vec<Cve>,
    pub kernel: Option<(u64, u64)>,
    pub bumps: Option<Vec<Bump>>,
}

#[derive(Debug, Clone)]
pub enum Comparison {
    Unavailable,
    Available(Diff),
}

#[derive(Debug, Clone)]
pub struct Scan {
    pub generated_at: String,
    pub main_commit: Option<String>,
    pub deployed: State,
    pub main: State,
    pub update: State,
    pub deploy: Comparison,
    pub update_cmp: Comparison,
}

#[derive(Debug, Clone)]
pub struct Host {
    pub name: String,
    /// Newest first, never empty.
    pub records: Vec<Record>,
    pub scan: Option<Scan>,
}

/// One CVE of an urgency export.
#[derive(Debug, Clone)]
pub struct UrgentEntry {
    pub id: String,
    pub package: String,
    pub version: String,
    pub severity: Option<f64>,
    pub tier: Option<String>,
    pub action: Option<String>,
    pub reasons: Vec<String>,
    /// The packages through which the CVE is reached (empty when not recorded).
    pub via: Vec<String>,
    /// The container the entry comes from, `None` for a package of the host.
    pub image: Option<String>,
    /// `fixed`, `not-fixed`, `wont-fix` or `unknown` (`severeNoImageFix` only).
    pub fix: Option<String>,
    pub fix_unknown: bool,
    /// What excepts the entry (`excepted` only).
    pub exception: Option<Exception>,
    /// Review date of the latest expired exception that matches the entry.
    pub exception_expired: Option<String>,
}

/// The statement that excepts an entry.
#[derive(Debug, Clone)]
pub struct Exception {
    /// `not_affected` or `later`.
    pub kind: String,
    pub justification: Option<String>,
    pub reason: Option<String>,
    pub review_by: Option<String>,
}

/// What the exceptions document of a host said, as the urgency export records it.
#[derive(Debug, Clone, Default)]
pub struct Exceptions {
    pub unreadable: bool,
    /// (statement index, CVE named, why)
    pub invalid: Vec<(usize, Option<String>, String)>,
    pub next_review: Option<String>,
}

/// One line of the exposure of a configuration.
#[derive(Debug, Clone)]
pub struct ExposureEntry {
    pub name: String,
    pub package: Option<String>,
    pub exposed: bool,
    /// A declared container, not a service.
    pub container: bool,
    pub origin: String,
    pub reason: Option<String>,
}

/// What `tabularium urgent` concluded about one host.
#[derive(Debug, Clone)]
pub struct HostUrgency {
    /// `generatedAt` of the scan the figures come from.
    pub scan: Option<String>,
    pub scan_age_days: Option<i64>,
    pub coverage: String,
    pub unknown: Vec<String>,
    pub degraded: Vec<String>,
    pub urgent: Vec<UrgentEntry>,
    pub exploited_no_fix: Vec<UrgentEntry>,
    pub severe_not_exposed: Vec<UrgentEntry>,
    /// `None` for a scan without images.
    pub severe_no_image_fix: Option<Vec<UrgentEntry>>,
    /// Entries an exception removed from the lists; empty for an export without exceptions.
    pub excepted: Vec<UrgentEntry>,
    pub exceptions: Exceptions,
    /// `None` when the export predates exposure (field absent).
    pub exposure_known: Option<bool>,
    pub exposure_entries: Option<Vec<ExposureEntry>>,
    pub images: Option<Images>,
}

/// The containers of the deployed state, as the urgency export counts them.
#[derive(Debug, Clone)]
pub struct Images {
    pub declared: u64,
    pub scanned: u64,
    /// (name, reason)
    pub not_scanned: Vec<(String, String)>,
    pub main_not_scanned: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Urgency {
    pub generated_at: String,
    /// `rule.kev.catalogVersion`, `None` when the catalogue was unavailable.
    pub kev_version: Option<String>,
    pub hosts: BTreeMap<String, HostUrgency>,
}
