use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use loam::schema::HostManifest;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => run_check(&args[1..]),
        _ => {
            eprintln!("usage: loam check <manifest.toml> [--json]");
            ExitCode::from(2)
        }
    }
}

fn run_check(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut path: Option<PathBuf> = None;

    for arg in args {
        if arg == "--json" {
            json_mode = true;
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            eprintln!("unexpected argument: {arg}");
            return ExitCode::from(2);
        }
    }

    let Some(path) = path else {
        eprintln!("usage: loam check <manifest.toml> [--json]");
        return ExitCode::from(2);
    };

    let manifest = match HostManifest::from_file(&path) {
        Ok(m) => m,
        Err(err) => {
            if json_mode {
                let out = serde_json::json!({
                    "ok": false,
                    "diagnostics": [{ "code": "E_DECODE", "message": err }],
                });
                println!("{out}");
            } else {
                eprintln!("error[E_DECODE]: {err}");
            }
            return ExitCode::FAILURE;
        }
    };

    let diags = manifest.validate_basic();
    let ok = diags.is_empty();
    if json_mode {
        let out = serde_json::json!({
            "ok": ok,
            "host": manifest.host.name,
            "target": manifest.host.target,
            "runners": manifest.runners.len(),
            "diagnostics": diags,
        });
        println!("{out}");
    } else if ok {
        println!(
            "ok: host={} target={} runners={}",
            manifest.host.name,
            manifest.host.target,
            manifest.runners.len()
        );
    } else {
        for d in &diags {
            eprintln!("error[{}]: {}", d.code, d.message);
        }
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
