#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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
