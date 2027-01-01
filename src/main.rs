//! CLI entrypoint for `sigmaos-apparmor`.

#![forbid(unsafe_code)]
#![deny(clippy::all)]

use sigmaos_apparmor_lib::{parse_profile, PolicyStore, ProfileMode};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!(
        "sigmaos-apparmor {} — MAC profile validator and status tool\n\
         Usage: sigmaos-apparmor [--profile FILE] [--profiles-dir DIR]... \\\n                [--mode enforce|complain|disable] [--json] [--version]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("sigmaos-apparmor {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let mut profile_path: Option<PathBuf> = None;
    let mut profile_dirs: Vec<PathBuf> = Vec::new();
    let mut mode_override: Option<ProfileMode> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("error: --profile requires a value");
                    return ExitCode::from(2);
                };
                profile_path = Some(PathBuf::from(v));
            }
            "--profiles-dir" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("error: --profiles-dir requires a value");
                    return ExitCode::from(2);
                };
                profile_dirs.push(PathBuf::from(v));
            }
            "--mode" => {
                i += 1;
                let Some(m) = args.get(i) else {
                    eprintln!("error: --mode requires a value");
                    return ExitCode::from(2);
                };
                match ProfileMode::parse(m) {
                    Ok(pm) => mode_override = Some(pm),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--json" => json = true,
            other => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let mut store = PolicyStore::default();
    for dir in &profile_dirs {
        match store.load_dir(dir) {
            Ok(n) => eprintln!("loaded {n} profile(s) from {}", dir.display()),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(path) = profile_path {
        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error reading {}: {e}", path.display());
                return ExitCode::from(1);
            }
        };
        let mut prof = match parse_profile(&content) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error parsing {}: {e}", path.display());
                return ExitCode::from(1);
            }
        };
        if let Some(m) = mode_override {
            prof.mode = m;
        }
        store.insert(prof);
    }

    if json {
        println!("{}", store.status_json());
        if !profile_dirs.is_empty() {
            println!("{}", store.profiles_json());
        }
    } else {
        for p in store.iter() {
            println!("{}\t{}", p.name, p.mode.as_str());
        }
        let (e, c, d) = store.counts();
        println!("enforce={e} complain={c} disable={d}");
    }
    ExitCode::SUCCESS
}
