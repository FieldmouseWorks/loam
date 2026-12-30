mod compose;
mod finalize;
mod pacman;

use std::env;
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use loam_core::{REPORT_BEGIN, REPORT_END};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct AgentError {
    ok: bool,
    mode: String,
    error: String,
}

fn emit_report<T: Serialize>(report: &T) {
    let json = serde_json::to_string(report)
        .unwrap_or_else(|e| format!(r#"{{"ok":false,"error":"serialize failed: {e}"}}"#));
    println!("\n{REPORT_BEGIN}\n{json}\n{REPORT_END}");
}

fn main() {
    if env::var("LOAM_BUILDER_GUEST").as_deref() != Ok("1") {
        eprintln!("loam-agent: refusing to run outside disposable KVM builder guest");
        std::process::exit(1);
    }

    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().cloned().unwrap_or_else(|| "unknown".into());
    if let Err(err) = run(&mode, &args[1..]) {
        emit_report(&AgentError {
            ok: false,
            mode,
            error: format!("{err:#}"),
        });
        std::process::exit(1);
    }
}

fn run(mode: &str, args: &[String]) -> Result<()> {
    let cargo_home =
        flag_path(args, "--cargo-home")?.unwrap_or_else(|| PathBuf::from("/mnt/cargo-home"));
    let in_dir = flag_path(args, "--in-dir")?.unwrap_or_else(|| PathBuf::from("/mnt/in"));
    let store_dev = flag_path(args, "--store-dev")?.unwrap_or_else(|| PathBuf::from("/dev/vdb"));

    match mode {
        "build-step2" => {
            let report = compose::run_build_step2(&in_dir, &cargo_home, &store_dev)?;
            emit_report(&report);
            Ok(())
        }
        other => bail!("unsupported loam-agent mode '{other}'"),
    }
}

fn flag_path(args: &[String], name: &str) -> Result<Option<PathBuf>> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            let val = args
                .get(i + 1)
                .with_context(|| format!("{name} requires a path"))?;
            ensure!(!val.is_empty(), "{name} path must not be empty");
            return Ok(Some(PathBuf::from(val)));
        }
        i += 1;
    }
    Ok(None)
}
