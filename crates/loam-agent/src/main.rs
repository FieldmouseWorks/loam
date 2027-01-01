mod compose;
mod elf_abi;
mod finalize;
mod install;
mod install_ops;
mod openzfs;
mod pack_initrd;
mod pacman;
mod rpc_daemon;
mod tier2;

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
    if is_helper_mode(&mode) {
        if let Err(err) = run(&mode, &args[1..]) {
            eprintln!("loam-agent {mode}: {err:#}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(err) = run(&mode, &args[1..]) {
        emit_report(&AgentError {
            ok: false,
            mode,
            error: format!("{err:#}"),
        });
        std::process::exit(1);
    }
}

fn is_helper_mode(mode: &str) -> bool {
    matches!(
        mode,
        "rpc-daemon"
            | "tier2-verify-helper"
            | "build-apps-helper"
            | "abi-negative-helper"
            | "appref-escape-helper"
    )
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
        "rpc-daemon" => rpc_daemon::run_rpc_daemon(&in_dir, &cargo_home, &store_dev),
        "tier2-verify-helper" => {
            let req = PathBuf::from(args.first().context("missing request JSON path")?);
            tier2::run_tier2_verify_helper(&req)
        }
        "build-apps-helper" => {
            let req = PathBuf::from(args.first().context("missing request JSON path")?);
            tier2::run_build_apps_helper(&req)
        }
        "abi-negative-helper" => {
            let req = PathBuf::from(args.first().context("missing request JSON path")?);
            tier2::run_abi_negative_helper(&req)
        }
        "appref-escape-helper" => {
            let req = PathBuf::from(args.first().context("missing request JSON path")?);
            tier2::run_appref_escape_helper(&req)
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
