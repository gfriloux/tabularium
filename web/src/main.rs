#[allow(dead_code)] // helpers used by the pages of later tasks
mod html;
mod site;

use std::path::PathBuf;
use std::process::exit;

fn usage() -> ! {
    eprintln!("usage: tabularium-web --store <dir> [--out <dir>]");
    exit(64);
}

fn main() {
    let mut store: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--store") => store = Some(args.next().unwrap_or_else(|| usage()).into()),
            Some("--out") => out = Some(args.next().unwrap_or_else(|| usage()).into()),
            _ => usage(),
        }
    }
    let store = store.unwrap_or_else(|| usage());
    let explicit_out = out.is_some();
    let out = out.unwrap_or_else(|| store.join(".web"));
    let now = std::env::var("TABULARIUM_NOW")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(site::utc_now);
    match site::generate(&store, &out, explicit_out, &now) {
        Ok(()) => println!("site: {}", out.join("index.html").display()),
        Err(e) => {
            eprintln!("{e}");
            exit(1);
        }
    }
}
