//! Trusted base boot-lifecycle binary (`/usr/bin/loam-boot`, `M3_SPEC.md` §2, §6).
//!
//! Subcommands:
//! - `status [--json]`
//! - `stage --bundle <dir> [--json]`
//! - `trial <boot_id> [--seed <sha256>] [--force] [--retry-failed] [--allow-degraded-esp] [--no-reboot] [--json]`
//! - `repair-esp [--json]`
//! - `settle [--json]`
//! - `gc [--timeout-secs <N>] [--json]`
//! - `disk-replace --role <primary|fallback> --serial <new_serial> [--json]`
//! - `rescue-rebuild-store --bundle <dir> [--reconcile-abandoned-trial] [--json]`
//! - `internal-trial-timeout`
//! - `internal-gc-worker`

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};
use loam_boot::{disk_replace, esp, gc, rescue_rebuild, settle, stage, status, trial};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    if cmd == "status" {
        return match status::run_status(json_mode) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(err) => report_err(json_mode, err),
        };
    }

    let res = match cmd {
        "stage" => dispatch_stage(&args[1..], json_mode),
        "trial" => dispatch_trial(&args[1..], json_mode),
        "settle" => settle::run_settle(json_mode),
        "internal-trial-timeout" => settle::run_internal_trial_timeout(),
        "repair-esp" => esp::run_repair_esp(json_mode),
        "gc" => dispatch_gc(&args[1..], json_mode),
        "internal-gc-worker" => dispatch_internal_gc_worker(&args[1..]),
        "disk-replace" => dispatch_disk_replace(&args[1..], json_mode),
        "rescue-rebuild-store" => dispatch_rescue_rebuild(&args[1..], json_mode),
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => report_err(json_mode, err),
    }
}

fn print_usage() {
    eprintln!(
        "usage: loam-boot <status|stage|trial|repair-esp|settle|gc|disk-replace|rescue-rebuild-store|internal-trial-timeout> [options]"
    );
}

fn report_err(json_mode: bool, err: anyhow::Error) -> ExitCode {
    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": false,
                "error": format!("{err:#}"),
            })
        );
    } else {
        eprintln!("loam-boot error: {err:#}");
    }
    ExitCode::FAILURE
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    *i += 1;
    let Some(v) = args.get(*i) else {
        bail!("{flag} requires an argument");
    };
    Ok(v.as_str())
}

fn dispatch_stage(args: &[String], json_mode: bool) -> Result<()> {
    let mut bundle: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            other => bail!("unexpected argument for stage: {other}"),
        }
        i += 1;
    }
    let Some(bundle) = bundle else {
        bail!("--bundle <dir> is required for loam-boot stage");
    };
    stage::run_stage(&bundle, json_mode)
}

fn dispatch_trial(args: &[String], json_mode: bool) -> Result<()> {
    let mut boot_id: Option<String> = None;
    let mut expected_seed_sha256: Option<String> = None;
    let mut force = false;
    let mut retry_failed = false;
    let mut allow_degraded_esp = false;
    let mut no_reboot = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--seed" => {
                expected_seed_sha256 = Some(next_arg(args, &mut i, "--seed")?.to_string());
            }
            "--force" => force = true,
            "--retry-failed" => retry_failed = true,
            "--allow-degraded-esp" => allow_degraded_esp = true,
            "--no-reboot" => no_reboot = true,
            other if !other.starts_with("--") && boot_id.is_none() => {
                boot_id = Some(other.to_string());
            }
            other => bail!("unexpected argument for trial: {other}"),
        }
        i += 1;
    }
    let Some(boot_id) = boot_id else {
        bail!("<boot_id> is required for loam-boot trial");
    };
    trial::run_trial(&trial::TrialOptions {
        boot_id,
        expected_seed_sha256,
        force,
        retry_failed,
        allow_degraded_esp,
        no_reboot,
        json_mode,
    })
}

fn dispatch_gc(args: &[String], json_mode: bool) -> Result<()> {
    let mut timeout_secs = gc::DEFAULT_GC_TIMEOUT_SECS;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--timeout-secs" => {
                let raw = next_arg(args, &mut i, "--timeout-secs")?;
                timeout_secs = raw.parse().map_err(|_| {
                    anyhow::anyhow!("invalid --timeout-secs value '{raw}' (expected u64)")
                })?;
            }
            other => bail!("unexpected argument for gc: {other}"),
        }
        i += 1;
    }
    gc::run_gc(timeout_secs, json_mode)
}

fn dispatch_internal_gc_worker(args: &[String]) -> Result<()> {
    let mut request_file: Option<PathBuf> = None;
    let mut supervisor_pid: Option<u32> = None;
    let mut store_lock_dev: Option<u64> = None;
    let mut store_lock_ino: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--request-file" => {
                request_file = Some(PathBuf::from(next_arg(args, &mut i, "--request-file")?));
            }
            "--supervisor-pid" => {
                let raw = next_arg(args, &mut i, "--supervisor-pid")?;
                supervisor_pid = Some(
                    raw.parse()
                        .map_err(|_| anyhow::anyhow!("invalid --supervisor-pid '{raw}'"))?,
                );
            }
            "--store-lock-dev" => {
                let raw = next_arg(args, &mut i, "--store-lock-dev")?;
                store_lock_dev = Some(
                    raw.parse()
                        .map_err(|_| anyhow::anyhow!("invalid --store-lock-dev '{raw}'"))?,
                );
            }
            "--store-lock-ino" => {
                let raw = next_arg(args, &mut i, "--store-lock-ino")?;
                store_lock_ino = Some(
                    raw.parse()
                        .map_err(|_| anyhow::anyhow!("invalid --store-lock-ino '{raw}'"))?,
                );
            }
            other => bail!("unexpected argument for internal-gc-worker: {other}"),
        }
        i += 1;
    }
    gc::run_internal_gc_worker(&gc::InternalGcWorkerArgs {
        request_file: request_file
            .ok_or_else(|| anyhow::anyhow!("--request-file is required for internal-gc-worker"))?,
        supervisor_pid: supervisor_pid.ok_or_else(|| {
            anyhow::anyhow!("--supervisor-pid is required for internal-gc-worker")
        })?,
        store_lock_dev: store_lock_dev.ok_or_else(|| {
            anyhow::anyhow!("--store-lock-dev is required for internal-gc-worker")
        })?,
        store_lock_ino: store_lock_ino.ok_or_else(|| {
            anyhow::anyhow!("--store-lock-ino is required for internal-gc-worker")
        })?,
    })
}

fn dispatch_disk_replace(args: &[String], json_mode: bool) -> Result<()> {
    let mut role: Option<String> = None;
    let mut serial: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--role" => role = Some(next_arg(args, &mut i, "--role")?.to_string()),
            "--serial" => serial = Some(next_arg(args, &mut i, "--serial")?.to_string()),
            other => bail!("unexpected argument for disk-replace: {other}"),
        }
        i += 1;
    }
    let Some(role) = role else {
        bail!("--role <primary|fallback> is required for loam-boot disk-replace");
    };
    let Some(serial) = serial else {
        bail!("--serial <new_serial> is required for loam-boot disk-replace");
    };
    disk_replace::run_disk_replace(&role, &serial, json_mode)
}

fn dispatch_rescue_rebuild(args: &[String], json_mode: bool) -> Result<()> {
    let mut bundle: Option<PathBuf> = None;
    let mut reconcile_abandoned_trial = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--reconcile-abandoned-trial" => reconcile_abandoned_trial = true,
            other => bail!("unexpected argument for rescue-rebuild-store: {other}"),
        }
        i += 1;
    }
    let Some(bundle) = bundle else {
        bail!("--bundle <dir> is required for loam-boot rescue-rebuild-store");
    };
    rescue_rebuild::run_rescue_rebuild_store(&bundle, reconcile_abandoned_trial, json_mode)
}
