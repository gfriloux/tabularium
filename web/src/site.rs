use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::html;

const MARKER: &str = ".tabularium-web";

pub fn generate(store: &Path, out: &Path, explicit_out: bool, now: &str) -> Result<(), String> {
    let mut loaded = crate::store::load(store);
    loaded.set_today(now);
    for w in &loaded.warnings {
        eprintln!("{w}");
    }
    let (index_path, index) = if loaded.repos.is_empty() {
        let body = "<p>Nothing is recorded yet.</p>\n<p>Record a deployment with: <code>tabularium record &lt;host&gt; -- &lt;deploy command&gt;</code></p>";
        (
            PathBuf::from("index.html"),
            html::page("Fleet", 0, html::Nav::Fleet, now, body),
        )
    } else {
        crate::pages::fleet::render(&loaded, now)
    };
    let hosts = crate::pages::host::render(&loaded, now);
    let cves = crate::pages::cve::render(&loaded, now);
    let packages = crate::pages::packages::render(&loaded, now);
    let sbom = crate::pages::sbom::render(&loaded, now);
    // Order matters: the first file for a path wins (see `keep_first`), so the list pages
    // (`cve/index.html` leads `cves`) come before the pages named after store data.
    let mut files: Vec<(PathBuf, Vec<u8>)> = vec![(index_path, index.into_bytes())];
    files.extend(hosts.into_iter().map(|(p, h)| (p, h.into_bytes())));
    files.extend(cves.into_iter().map(|(p, h)| (p, h.into_bytes())));
    files.extend(
        [packages, sbom]
            .into_iter()
            .map(|(p, h)| (p, h.into_bytes())),
    );
    files.extend(sbom_copies(&loaded));
    files.extend([
        (
            PathBuf::from("style.css"),
            include_str!("../assets/style.css").as_bytes().to_vec(),
        ),
        (
            PathBuf::from("site.js"),
            include_str!("../assets/site.js").as_bytes().to_vec(),
        ),
    ]);
    write_site(out, explicit_out, &keep_first(files))
}

/// Names from the store are slugged, so two of them can give one path: keep the first file
/// of a path, say so for each later one.
fn keep_first(files: Vec<(PathBuf, Vec<u8>)>) -> Vec<(PathBuf, Vec<u8>)> {
    let mut seen = std::collections::BTreeSet::new();
    files
        .into_iter()
        .filter(|(path, _)| {
            let fresh = seen.insert(path.clone());
            if !fresh {
                eprintln!(
                    "tabularium: {} collides with another page, skipped",
                    path.display()
                );
            }
            fresh
        })
        .collect()
}

/// Every SBOM attached to a record, unchanged, where `view::sbom_href` points.
fn sbom_copies(store: &crate::model::Store) -> Vec<(PathBuf, Vec<u8>)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    for repo in &store.repos {
        for host in &repo.hosts {
            for sbom in host.records.iter().filter_map(|r| r.sbom.as_ref()) {
                let rel =
                    PathBuf::from(crate::view::sbom_href(&repo.name, &host.name, &sbom.commit));
                if !seen.insert(rel.clone()) {
                    continue;
                }
                match fs::read(&sbom.path) {
                    Ok(bytes) => files.push((rel, bytes)),
                    Err(_) => {
                        eprintln!("tabularium: {} is unreadable, skipped", sbom.path.display())
                    }
                }
            }
        }
    }
    files
}

pub fn write_site(out: &Path, check_git: bool, files: &[(PathBuf, Vec<u8>)]) -> Result<(), String> {
    // `Path` drops a trailing `.`, so `<dir>/.` would pass as `<dir>`.
    let dot_last = out
        .as_os_str()
        .as_encoded_bytes()
        .rsplit(|b| *b == b'/')
        .next()
        == Some(b".");
    if dot_last || out.file_name().is_none() || out.components().any(|c| c == Component::ParentDir)
    {
        return Err(format!(
            "tabularium: {} is not a usable output directory (needs a final name and no `..`)",
            out.display()
        ));
    }
    let out = if out.is_absolute() {
        out.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("tabularium: {e}"))?
            .join(out)
    };
    if check_git && out.ancestors().any(|dir| dir.join(".git").exists()) {
        return Err(format!(
            "tabularium: {} is inside a git checkout",
            out.display()
        ));
    }
    if out.exists() {
        let not_site = || {
            format!(
                "tabularium: {} is not a tabularium site, not replaced",
                out.display()
            )
        };
        if !out.is_dir() {
            return Err(not_site());
        }
        let empty = fs::read_dir(&out)
            .map_err(|e| format!("tabularium: {}: {e}", out.display()))?
            .next()
            .is_none();
        if !empty && !out.join(MARKER).exists() {
            return Err(not_site());
        }
    }

    let pid = std::process::id();
    let sibling = |tag: &str| {
        let mut name = out.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".{tag}.{pid}"));
        out.with_file_name(name)
    };
    let new = sibling("new");
    let old = sibling("old");
    let io = |e: std::io::Error| format!("tabularium: {}: {e}", out.display());

    let _ = fs::remove_dir_all(&new);
    let built = (|| -> std::io::Result<()> {
        fs::create_dir_all(&new)?;
        for (rel, bytes) in files {
            let path = new.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, bytes)?;
        }
        fs::write(new.join(MARKER), b"")
    })();
    if let Err(e) = built {
        let _ = fs::remove_dir_all(&new);
        return Err(io(e));
    }

    let had_old = out.exists();
    if had_old {
        fs::rename(&out, &old).map_err(io)?;
    }
    if let Err(e) = fs::rename(&new, &out) {
        if had_old {
            let _ = fs::rename(&old, &out);
        }
        let _ = fs::remove_dir_all(&new);
        return Err(io(e));
    }
    if had_old {
        let _ = fs::remove_dir_all(&old);
    }
    Ok(())
}

/// Current UTC time as `YYYYMMDDTHHMMSSZ`, without a date crate.
pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}
