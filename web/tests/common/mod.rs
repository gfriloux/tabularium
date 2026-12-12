#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Values of `tests/status.nix`.
pub const S: &str =
    "/nix/store/ddb38n9z26qmkh78my9sacgnaxd7cwi8-nixos-system-skitarii-26.11.20261020.02c087f";
pub const C: &str = "653ca74b06a375f755a4dfb5a57822bcac494941";
pub const MAIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const UPDATE0: &str = r#"{"status":"ok","missingSources":[],"fixed":{"solid":[],"triage":[],"patch":[]},"new":{"solid":[],"triage":[]},"remaining":{"solid":[],"triage":[]},"uncertain":[],"kernel":{"from":193,"to":193},"bumps":[]}"#;
pub const DEPLOY6: &str = r#"{"status":"ok","missingSources":[],"fixed":{"solid":[],"triage":[{"id":"CVE-2026-94300","package":"bind","version":"1.0","severity":"8.1"},{"id":"CVE-2026-19630","package":"bind","version":"1.0","severity":"7.5"},{"id":"CVE-2026-96888","package":"bind","version":"1.0","severity":"7.5"},{"id":"CVE-2026-97313","package":"bind","version":"1.0","severity":"7.5"},{"id":"CVE-2026-111272","package":"libraw","version":"1.0","severity":"6.8"}],"patch":[{"id":"CVE-2025-46394","package":"busybox","version":"1.0","severity":"3.2"}]},"new":{"solid":[],"triage":[]},"remaining":{"solid":[],"triage":[]},"uncertain":[],"kernel":{"from":193,"to":193},"bumps":[{"name":"linux","from":"6.18.57","to":"6.18.60"}]}"#;
/// Three components, as the fake SBOM of the script tests.
pub const COMPONENTS: &str = r#"[{"name":"libidn2","version":"2.3.8","licenses":[{"license":{"id":"LGPL-3.0-or-later"}}]},{"name":"zlib","version":"1.3.1","licenses":[{"license":{"name":"zlib custom"}}]},{"name":"bash","version":"5.3","licenses":[{"expression":"GPL-3.0-or-later"}]}]"#;

/// States of a scan: deployed at `toplevel`, everything else scanned.
pub fn states(toplevel: &str) -> String {
    format!(
        r#"{{"deployed":{{"status":"scanned","toplevel":"{toplevel}"}},"main":{{"status":"scanned"}},"update":{{"status":"scanned"}}}}"#
    )
}

/// `20261107T213427Z` -> `2026-11-07T21:34:27Z`
pub fn iso(ts: &str) -> String {
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &ts[0..4],
        &ts[4..6],
        &ts[6..8],
        &ts[9..11],
        &ts[11..13],
        &ts[13..15]
    )
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Removes the test directory once the fixture and every site it produced are gone.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Fixture {
    cleanup: Arc<Cleanup>,
    store: PathBuf,
}

pub struct Site {
    _cleanup: Arc<Cleanup>,
    root: PathBuf,
    pub stderr: String,
}

impl Fixture {
    pub fn new() -> Fixture {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("tabularium-web-test-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&root);
        let store = root.join("store");
        std::fs::create_dir_all(&store).unwrap();
        Fixture {
            cleanup: Arc::new(Cleanup(root)),
            store,
        }
    }

    pub fn store(&self) -> &Path {
        &self.store
    }

    pub fn write(&self, rel: &str, content: &str) {
        let path = self.store.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A deployment record, as `rec` of `tests/status.nix`.
    pub fn record(&self, repo: &str, host: &str, ts: &str, commit: &str, subject: &str) {
        self.write(
            &format!("{repo}/deployments/{host}/{ts}.json"),
            &format!(
                r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[{{"name":"{subject}","digest":{{}}}}],"predicateType":"https://github.com/gfriloux/tabularium/predicates/deployment/v0.1","predicate":{{"host":"{host}","repository":"{repo}","gitCommit":"{commit}","dirty":false,"deployedAt":"{}","command":["true"]}}}}"#,
                iso(ts)
            ),
        );
    }

    /// A freshness export, as `fresh`.
    pub fn freshness(&self, repo: &str, ts: &str, main: &str, hosts_json: &str, inputs_json: &str) {
        self.write(
            &format!("{repo}/freshness/{ts}.json"),
            &format!(
                r#"{{"predicate":{{"repository":"{repo}","generatedAt":"{}","mainCommit":"{main}","inputs":{inputs_json},"hosts":{hosts_json}}}}}"#,
                iso(ts)
            ),
        );
    }

    /// A cve export, as `cvex`; `states_json` is the whole `states` object.
    #[allow(clippy::too_many_arguments)]
    pub fn cve(
        &self,
        repo: &str,
        host: &str,
        ts: &str,
        main: &str,
        states_json: &str,
        deploy_json: &str,
        update_json: &str,
    ) {
        self.write(
            &format!("{repo}/cve/{host}/{ts}.json"),
            &format!(
                r#"{{"predicateType":"https://github.com/gfriloux/tabularium/predicates/cve/v0.1","predicate":{{"host":"{host}","repository":"{repo}","generatedAt":"{}","mainCommit":"{main}","states":{states_json},"comparisons":{{"deploy":{deploy_json},"update":{update_json}}}}}}}"#,
                iso(ts)
            ),
        );
    }

    /// An urgency export; `predicate_json` is the whole predicate.
    pub fn urgency(&self, repo: &str, ts: &str, predicate_json: &str) {
        self.write(
            &format!("{repo}/urgency/{ts}.json"),
            &format!(
                r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"https://github.com/gfriloux/tabularium/predicates/urgency/v0.1","predicate":{predicate_json}}}"#
            ),
        );
    }

    /// A CycloneDX SBOM cached for `commit`.
    pub fn sbom(&self, repo: &str, host: &str, commit: &str, components_json: &str) {
        self.write(
            &format!("{repo}/sbom/{host}/{commit}.cdx.json"),
            &format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","components":{components_json}}}"#
            ),
        );
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tabularium-web"));
        cmd.env("TABULARIUM_NOW", "20261205T120000Z")
            .arg("--store")
            .arg(&self.store);
        cmd
    }

    pub fn generate(&self) -> Site {
        let run = self.command().output().unwrap();
        assert!(
            run.status.success(),
            "generation failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        Site {
            _cleanup: self.cleanup.clone(),
            root: self.store.join(".web"),
            stderr: String::from_utf8_lossy(&run.stderr).into_owned(),
        }
    }

    pub fn generate_to(&self, out: &Path) -> Output {
        self.command().arg("--out").arg(out).output().unwrap()
    }
}

impl Site {
    pub fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.root.join(rel).exists()
    }

    pub fn files(&self) -> Vec<String> {
        fn walk(base: &Path, dir: &Path, acc: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(base, &path, acc);
                } else {
                    acc.push(
                        path.strip_prefix(base)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        let mut acc = Vec::new();
        walk(&self.root, &self.root, &mut acc);
        acc.sort();
        acc
    }
}
