//! The typed view of a tabularium store: a function of the directory, nothing else.

use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Store {
    /// Sorted by name.
    pub repos: Vec<Repo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Repo {
    pub name: String,
    pub freshness: Option<Freshness>,
    /// The newest readable `urgency/*.json`.
    pub urgency: Option<Urgency>,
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
}

/// One line of the exposure of a configuration.
#[derive(Debug, Clone)]
pub struct ExposureEntry {
    pub name: String,
    pub package: Option<String>,
    pub exposed: bool,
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
    /// `None` when the export predates exposure (field absent).
    pub exposure_known: Option<bool>,
    pub exposure_entries: Option<Vec<ExposureEntry>>,
    pub images: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Urgency {
    pub generated_at: String,
    /// `rule.kev.catalogVersion`, `None` when the catalogue was unavailable.
    pub kev_version: Option<String>,
    pub hosts: BTreeMap<String, HostUrgency>,
}
