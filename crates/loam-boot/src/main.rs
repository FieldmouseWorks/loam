//! Trusted base boot-lifecycle binary (`/usr/bin/loam-boot`, `M3_SPEC.md` §6).
//!
//! Step 3 surface: `status`, baseline `settle`, `internal-trial-timeout`, and
//! `repair-esp` (Step 4 extends with `stage`, `trial`, `gc`, `disk-replace`,
//! and `rescue-rebuild-store`).

mod esp;
mod i9;
mod settle;
mod status;

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let res = match args.first().map(String::as_str) {
        Some("status") => match status::run_status(json_mode) {
            Ok(true) => return ExitCode::SUCCESS,
            Ok(false) => return ExitCode::FAILURE,
            Err(err) => Err(err),
        },
        Some("settle") => settle::run_settle(json_mode),
        Some("internal-trial-timeout") => settle::run_internal_trial_timeout(),
        Some("repair-esp") => settle::run_repair_esp(json_mode),
        _ => {
            eprintln!(
                "usage: loam-boot <status|settle|internal-trial-timeout|repair-esp> [--json]"
            );
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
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
    }
}
