mod common;
use common::Fixture;

#[test]
fn empty_store_gives_one_page() {
    let site = Fixture::new().generate();
    let index = site.read("index.html");
    assert!(index.contains("Nothing is recorded yet"));
    assert!(index.contains("tabularium record"));
    assert!(index.contains("generated 2026-12-05 12:00"));
    assert!(site.exists(".tabularium-web"));
}

#[test]
fn default_out_is_dot_web_in_the_store() {
    let f = Fixture::new();
    let site = f.generate();
    assert!(f.store().join(".web/index.html").is_file());
    drop(site);
}

#[test]
fn regenerating_replaces_the_previous_site() {
    let f = Fixture::new();
    f.generate();
    std::fs::write(f.store().join(".web/stale.html"), "old").unwrap();
    let site = f.generate();
    assert!(!site.exists("stale.html"));
}

#[test]
fn refuses_a_directory_that_is_not_a_site() {
    let f = Fixture::new();
    let out = f.store().join("mine");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("keep.txt"), "x").unwrap();
    let run = f.generate_to(&out);
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("is not a tabularium site"));
    assert!(out.join("keep.txt").is_file());
}

#[test]
fn refuses_a_path_inside_a_git_checkout() {
    let f = Fixture::new();
    let repo = f.store().join("checkout");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    let run = f.generate_to(&repo.join("site"));
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("inside a git checkout"));
    assert!(!repo.join("site").exists());
}

#[test]
fn refuses_a_file_as_output() {
    let f = Fixture::new();
    let out = f.store().join("afile");
    std::fs::write(&out, "x").unwrap();
    assert_eq!(f.generate_to(&out).status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "x");
}

#[test]
fn refuses_an_output_without_a_final_name() {
    let f = Fixture::new();
    let parent = f.store().parent().unwrap().to_path_buf();
    let before = std::fs::read_dir(&parent).unwrap().count();
    for out in [
        f.store().join("sub").join(".."),
        f.store().join("."),
        "/".into(),
    ] {
        let run = f.generate_to(&out);
        assert_eq!(run.status.code(), Some(1), "{}", out.display());
        assert!(String::from_utf8_lossy(&run.stderr).starts_with("tabularium: "));
    }
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), before);
    assert!(!f.store().join("index.html").exists());
}

#[test]
fn refuses_a_parent_component_in_the_output() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.store().join("a")).unwrap();
    let run = f.generate_to(&f.store().join("a/../site"));
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("tabularium: "));
    assert!(!f.store().join("site").exists());
}

#[test]
fn assets_are_written_and_nothing_is_remote() {
    let site = Fixture::new().generate();
    assert!(site.exists("style.css") && site.exists("site.js"));
    let index = site.read("index.html");
    assert!(!index.contains("http://") && !index.contains("https://"));
    assert!(index.contains(r#"aria-current="page""#));
}
