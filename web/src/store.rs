//! Reads a store directory into the model. Odd files are skipped with a
//! warning; missing fields degrade to `None` or empty, never to an error.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::model::*;

pub fn load(store: &Path) -> Store {
    let mut warnings = Vec::new();
    let mut repos = Vec::new();
    for (name, dir) in subdirs(store) {
        if let Some(repo) = load_repo(&name, &dir, &mut warnings) {
            repos.push(repo);
        }
    }
    Store { repos, warnings }
}

/// Visible subdirectories, sorted by name.
fn subdirs(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let path = e.path();
            (!name.starts_with('.') && path.is_dir()).then_some((name, path))
        })
        .collect();
    out.sort();
    out
}

/// `*<suffix>` files not starting with `.`, as (file name, path), sorted by name.
fn files(dir: &Path, suffix: &str) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let path = e.path();
            (!name.starts_with('.') && name.ends_with(suffix) && path.is_file())
                .then_some((name, path))
        })
        .collect();
    out.sort();
    out
}

fn unreadable(path: &Path) -> String {
    format!("tabularium: {} is unreadable, skipped", path.display())
}

/// One JSON object from a file, or a warning.
fn read_object(path: &Path, warnings: &mut Vec<String>) -> Option<Value> {
    let doc = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object);
    if doc.is_none() {
        warnings.push(unreadable(path));
    }
    doc
}

/// `20261107T213427Z.json` -> `2026-11-07T21:34:27Z`, else the stem unchanged.
fn iso_from_name(name: &str) -> String {
    let stem = name.strip_suffix(".json").unwrap_or(name);
    let b = stem.as_bytes();
    let ok = b.len() == 16
        && b[8] == b'T'
        && b[15] == b'Z'
        && b[..8].iter().chain(&b[9..15]).all(u8::is_ascii_digit);
    if !ok {
        return stem.to_string();
    }
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &stem[0..4],
        &stem[4..6],
        &stem[6..8],
        &stem[9..11],
        &stem[11..13],
        &stem[13..15]
    )
}

fn str_of(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.as_str().map(str::to_string)
}

/// `name` is the store directory: the repository key, each `/` written `+`.
fn load_repo(name: &str, dir: &Path, warnings: &mut Vec<String>) -> Option<Repo> {
    let mut hosts: BTreeMap<String, Host> = BTreeMap::new();
    for (host, hdir) in subdirs(&dir.join("deployments")) {
        let mut records = Vec::new();
        for (fname, path) in files(&hdir, ".json") {
            let Some(doc) = read_object(&path, warnings) else {
                continue;
            };
            match record_of(&doc, &fname) {
                Some(r) => records.push(r),
                None => warnings.push(unreadable(&path)),
            }
        }
        records.reverse();
        if !records.is_empty() {
            hosts.insert(
                host.clone(),
                Host {
                    name: host,
                    records,
                    scan: None,
                },
            );
        }
    }
    for host in hosts.values_mut() {
        host.scan = load_scan(
            &dir.join("cve").join(&host.name),
            &host.records[0],
            warnings,
        );
    }
    load_sboms(&dir.join("sbom"), &mut hosts, warnings);
    if hosts.is_empty() {
        return None;
    }
    Some(Repo {
        name: name.replace('+', "/"),
        freshness: load_freshness(&dir.join("freshness"), warnings),
        urgency: load_urgency(&dir.join("urgency"), warnings),
        today: String::new(),
        hosts: hosts.into_values().collect(),
    })
}

fn record_of(doc: &Value, fname: &str) -> Option<Record> {
    let p = doc.get("predicate")?;
    Some(Record {
        commit: str_of(p, "gitCommit")?,
        subject: doc
            .get("subject")?
            .get(0)?
            .get("name")?
            .as_str()?
            .to_string(),
        dirty: p.get("dirty")?.as_bool()?,
        deployed_at: str_of(p, "deployedAt").unwrap_or_else(|| iso_from_name(fname)),
        sbom: None,
    })
}

fn load_sboms(dir: &Path, hosts: &mut BTreeMap<String, Host>, warnings: &mut Vec<String>) {
    for (host, hdir) in subdirs(dir) {
        for (fname, path) in files(&hdir, ".cdx.json") {
            let commit = fname.trim_end_matches(".cdx.json").to_string();
            let Some(h) = hosts.get_mut(&host) else {
                warnings.push(format!(
                    "tabularium: {} has no record for host {host}, skipped",
                    path.display()
                ));
                continue;
            };
            if !h.records.iter().any(|r| r.commit == commit) {
                warnings.push(format!(
                    "tabularium: {} matches no record, skipped",
                    path.display()
                ));
                continue;
            }
            let Some(doc) = read_object(&path, warnings) else {
                continue;
            };
            let sbom = Sbom {
                path: path.clone(),
                commit: commit.clone(),
                components: doc
                    .get("components")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(component).collect())
                    .unwrap_or_default(),
            };
            for r in h.records.iter_mut().filter(|r| r.commit == commit) {
                r.sbom = Some(sbom.clone());
            }
        }
    }
}

fn component(c: &Value) -> Component {
    let licences = c
        .get("licenses")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|l| {
                    let lic = l.get("license");
                    lic.and_then(|x| str_of(x, "id"))
                        .or_else(|| lic.and_then(|x| str_of(x, "name")))
                        .or_else(|| str_of(l, "expression"))
                })
                .collect()
        })
        .unwrap_or_default();
    Component {
        name: str_of(c, "name").unwrap_or_default(),
        version: str_of(c, "version").unwrap_or_default(),
        licences,
    }
}

fn lag(v: &Value) -> Lag {
    Lag {
        status: str_of(v, "status"),
        days: v.get("days").and_then(Value::as_i64),
        commits: v.get("commits").and_then(Value::as_i64),
    }
}

fn load_freshness(dir: &Path, warnings: &mut Vec<String>) -> Option<Freshness> {
    for (fname, path) in files(dir, ".json").into_iter().rev() {
        let Some(doc) = read_object(&path, warnings) else {
            continue;
        };
        let p = doc.get("predicate").unwrap_or(&Value::Null);
        let inputs = p
            .get("inputs")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            InputLag {
                                branch: str_of(v, "branch"),
                                upstream: v.get("upstream").filter(|u| u.is_object()).map(lag),
                            },
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let hosts = p
            .get("hosts")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        let l = v
                            .get("inputs")
                            .and_then(|i| i.get("nixpkgs"))
                            .filter(|n| n.is_object())
                            .map(lag);
                        (k.clone(), l)
                    })
                    .collect()
            })
            .unwrap_or_default();
        return Some(Freshness {
            generated_at: str_of(p, "generatedAt").unwrap_or_else(|| iso_from_name(&fname)),
            main_commit: str_of(p, "mainCommit"),
            inputs,
            hosts,
        });
    }
    None
}

/// Mirrors `usable_cve` of `src/tabularium.sh`.
fn load_scan(dir: &Path, newest: &Record, warnings: &mut Vec<String>) -> Option<Scan> {
    let mut scans: Vec<(String, Value)> = Vec::new(); // newest first
    for (fname, path) in files(dir, ".json").into_iter().rev() {
        if let Some(doc) = read_object(&path, warnings) {
            if doc.get("predicate").is_some_and(Value::is_object) {
                scans.push((fname, doc));
            } else {
                warnings.push(unreadable(&path));
            }
        }
    }
    let usable = scans.iter().position(|(_, doc)| {
        let p = &doc["predicate"];
        p["states"]["deployed"]["toplevel"].as_str() == Some(newest.subject.as_str())
            && p["comparisons"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .any(|c| {
                    c.get("status")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s != "unavailable")
                })
    });
    let (fname, doc) = scans.get(usable.unwrap_or(0))?;
    let p = &doc["predicate"];
    Some(Scan {
        generated_at: str_of(p, "generatedAt").unwrap_or_else(|| iso_from_name(fname)),
        main_commit: str_of(p, "mainCommit"),
        deployed: state(&p["states"]["deployed"]),
        main: state(&p["states"]["main"]),
        update: state(&p["states"]["update"]),
        deploy: comparison(&p["comparisons"]["deploy"]),
        update_cmp: comparison(&p["comparisons"]["update"]),
    })
}

fn state(v: &Value) -> State {
    State {
        status: str_of(v, "status").unwrap_or_else(|| "unknown".to_string()),
        reason: str_of(v, "reason"),
        toplevel: str_of(v, "toplevel"),
        cves: cves(v.get("cves")),
        images: v
            .get("images")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(image_scan).collect()),
    }
}

fn image_scan(v: &Value) -> Option<ImageScan> {
    let scanned = str_of(v, "status").as_deref() == Some("scanned");
    Some(ImageScan {
        name: str_of(v, "name")?,
        image: str_of(v, "image"),
        pinned: v.get("pinned").and_then(Value::as_bool).unwrap_or(false),
        scanned,
        reason: str_of(v, "reason"),
        cves: v
            .get("cves")
            .and_then(Value::as_array)
            .filter(|_| scanned)
            // Every entry counts, readable or not: never fewer than the export holds.
            .map(Vec::len),
    })
}

fn cves(v: Option<&Value>) -> Vec<Cve> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(cve).collect())
        .unwrap_or_default()
}

fn cve(v: &Value) -> Option<Cve> {
    let severity = match v.get("severity") {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite());
    Some(Cve {
        id: str_of(v, "id")?,
        package: str_of(v, "package").unwrap_or_default(),
        version: str_of(v, "version").unwrap_or_default(),
        severity,
        sources: v
            .get("sources")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn comparison(v: &Value) -> Comparison {
    let status = v.get("status").and_then(Value::as_str);
    if !v.is_object() || matches!(status, None | Some("unavailable")) {
        return Comparison::Unavailable;
    }
    let k = |v: &Value| v.as_u64();
    Comparison::Available(Diff {
        degraded: status == Some("degraded"),
        missing_sources: v
            .get("missingSources")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        fixed_solid: cves(v["fixed"].get("solid")),
        fixed_triage: cves(v["fixed"].get("triage")),
        fixed_patch: cves(v["fixed"].get("patch")),
        new_solid: cves(v["new"].get("solid")),
        new_triage: cves(v["new"].get("triage")),
        remaining_solid: cves(v["remaining"].get("solid")),
        remaining_triage: cves(v["remaining"].get("triage")),
        uncertain: cves(v.get("uncertain")),
        kernel: match (
            v["kernel"].get("from").and_then(k),
            v["kernel"].get("to").and_then(k),
        ) {
            (Some(a), Some(b)) => Some((a, b)),
            _ => None,
        },
        bumps: v.get("bumps").and_then(Value::as_array).map(|a| {
            a.iter()
                .map(|b| Bump {
                    name: str_of(b, "name").unwrap_or_default(),
                    from: str_of(b, "from").unwrap_or_default(),
                    to: str_of(b, "to").unwrap_or_default(),
                })
                .collect()
        }),
    })
}

/// The newest `urgency/*.json` by name. If it does not read, the repository has no urgency:
/// an older export would show figures that are no longer the last word.
fn load_urgency(dir: &Path, warnings: &mut Vec<String>) -> Option<Urgency> {
    let (fname, path) = files(dir, ".json").pop()?;
    let doc = read_object(&path, warnings)?;
    let p = doc.get("predicate").unwrap_or(&Value::Null);
    let kev = p
        .get("rule")
        .and_then(|r| r.get("kev"))
        .filter(|k| k.is_object());
    let hosts = p
        .get("hosts")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter(|(_, v)| v.is_object())
                .map(|(k, v)| (k.clone(), host_urgency(v)))
                .collect()
        })
        .unwrap_or_default();
    Some(Urgency {
        generated_at: str_of(p, "generatedAt").unwrap_or_else(|| iso_from_name(&fname)),
        kev_version: kev.and_then(|k| str_of(k, "catalogVersion")),
        hosts,
    })
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn host_urgency(v: &Value) -> HostUrgency {
    let entries = |key: &str| -> Vec<UrgentEntry> {
        v.get(key)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(urgent_entry).collect())
            .unwrap_or_default()
    };
    HostUrgency {
        scan: str_of(v, "scan"),
        scan_age_days: v.get("scanAgeDays").and_then(Value::as_i64),
        coverage: str_of(v, "coverage").unwrap_or_default(),
        unknown: strings(v.get("unknown")),
        degraded: strings(v.get("degraded")),
        urgent: entries("urgent"),
        exploited_no_fix: entries("exploitedNoFix"),
        severe_not_exposed: entries("severeNotExposed"),
        exposure_known: match v.get("exposure").and_then(Value::as_str) {
            Some("known") => Some(true),
            Some("unknown") => Some(false),
            _ => None,
        },
        exposure_entries: v
            .get("exposureEntries")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(exposure_entry).collect()),
        severe_no_image_fix: v
            .get("severeNoImageFix")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(urgent_entry).collect()),
        images: images(v.get("images")),
        excepted: entries("excepted"),
        exceptions: exceptions(v.get("exceptions")),
    }
}

fn exceptions(v: Option<&Value>) -> Exceptions {
    let Some(v) = v.filter(|v| v.is_object()) else {
        return Exceptions::default();
    };
    Exceptions {
        unreadable: v.get("unreadable").and_then(Value::as_bool) == Some(true),
        invalid: v
            .get("invalid")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|i| {
                        Some((
                            usize::try_from(i.get("index")?.as_u64()?).ok()?,
                            str_of(i, "vulnerability"),
                            str_of(i, "why")?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default(),
        next_review: str_of(v, "nextReview"),
    }
}

/// The count of an older export (none of them scanned), or `{declared, scanned, …}`.
fn images(v: Option<&Value>) -> Option<Images> {
    let v = v?;
    if let Some(n) = v.as_u64() {
        return Some(Images {
            declared: n,
            scanned: 0,
            not_scanned: Vec::new(),
            main_not_scanned: Vec::new(),
        });
    }
    let pairs = |key: &str| -> Vec<(String, String)> {
        v.get(key)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| {
                        Some((str_of(e, "name")?, str_of(e, "reason").unwrap_or_default()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(Images {
        declared: v.get("declared").and_then(Value::as_u64)?,
        scanned: v.get("scanned").and_then(Value::as_u64)?,
        not_scanned: pairs("notScanned"),
        main_not_scanned: pairs("mainNotScanned"),
    })
}

fn urgent_entry(v: &Value) -> Option<UrgentEntry> {
    let c = cve(v)?;
    Some(UrgentEntry {
        id: c.id,
        package: c.package,
        version: c.version,
        severity: c.severity,
        tier: str_of(v, "tier"),
        action: str_of(v, "action"),
        reasons: strings(v.get("reasons")),
        via: strings(v.get("via")),
        image: str_of(v, "image"),
        fix: str_of(v, "fix"),
        fix_unknown: v.get("fixUnknown").and_then(Value::as_bool) == Some(true),
        exception: v
            .get("exception")
            .filter(|e| e.is_object())
            .and_then(|e| {
                Some(Exception {
                    kind: str_of(e, "kind")?,
                    justification: str_of(e, "justification"),
                    reason: str_of(e, "reason"),
                    review_by: str_of(e, "reviewBy"),
                })
            }),
        exception_expired: str_of(v, "exceptionExpired"),
    })
}

fn exposure_entry(v: &Value) -> Option<ExposureEntry> {
    Some(ExposureEntry {
        name: str_of(v, "name")?,
        package: str_of(v, "package"),
        exposed: v.get("exposed").and_then(Value::as_bool).unwrap_or(false),
        container: str_of(v, "kind").as_deref() == Some("container"),
        origin: str_of(v, "origin").unwrap_or_default(),
        reason: str_of(v, "reason"),
    })
}
