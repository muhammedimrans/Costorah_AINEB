//! aineb-scan — find silent fail-opens in AI-agent gateway configurations.
//!
//!   aineb-scan quick [DIR]                     scan a directory in at most 60 s, print a summary   (default DIR: .)
//!   aineb-scan check [--json|--sarif] [--strict] [--agent-uid N] PATH...
//!
//! Exit code: 0 no FAIL (REVIEW counts too with --strict), 1 at least one FAIL, 2 usage error.
use aineb_token::scan::{scan, to_json, to_sarif, to_text, Opts, Status};
use std::path::PathBuf;
use std::time::Duration;

fn usage() -> ! {
    eprintln!("usage: aineb-scan quick [DIR] | aineb-scan check [--json|--sarif] [--strict] [--agent-uid N] PATH...");
    std::process::exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = a.first() else { usage() };
    let (mut fmt, mut strict, mut opts, mut paths) = ("text", false, Opts::default(), Vec::<PathBuf>::new());
    let mut i = 1;
    while i < a.len() {
        match a[i].as_str() {
            "--json" => fmt = "json",
            "--sarif" => fmt = "sarif",
            "--strict" => strict = true,
            "--agent-uid" => {
                i += 1;
                opts.agent_uid = Some(a.get(i).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()));
            }
            p if p.starts_with("--") => usage(),
            p => paths.push(PathBuf::from(p)),
        }
        i += 1;
    }
    match cmd.as_str() {
        "quick" => {
            if paths.is_empty() {
                paths.push(PathBuf::from("."));
            }
            opts.time_budget = Some(Duration::from_secs(60));
        }
        "check" if !paths.is_empty() => {}
        _ => usage(),
    }
    let r = scan(&paths, &opts);
    match fmt {
        "json" => println!("{}", serde_json::to_string_pretty(&to_json(&r)).unwrap()),
        "sarif" => println!("{}", serde_json::to_string_pretty(&to_sarif(&r)).unwrap()),
        _ => print!("{}", to_text(&r)),
    }
    let bad = r.count(Status::Fail) > 0 || (strict && r.count(Status::Review) > 0) || (strict && r.truncated);
    std::process::exit(if bad { 1 } else { 0 })
}
