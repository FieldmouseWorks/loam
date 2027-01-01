//! `loam-switch` — boot verification and dead-man's-switch live switch runtime
//! (`M2_SPEC.md` §4–§6).

#![forbid(unsafe_code)]

mod boot_verify;
mod dbus_props;
mod dbus_systemd;
mod dir_scan;
mod error;
mod escalate;
mod held;
mod p2p_socket;
mod reconcile;
mod recovery;
mod stage;
mod state;
mod switch_ctl;
mod switch_ops;
mod user_reexec;
mod verify_recovery;
mod verify_systemd;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use error::{SwitchError, SwitchExit, emit_switch_error};
use state::{DEFAULT_WINDOW_SECS, parse_window_secs};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        eprintln!(
            "usage: loam-switch <switch|confirm|abort|status|internal-activate|internal-activation-stopped|internal-revert|internal-escalate-reboot|internal-verify-boot>"
        );
        return SwitchExit::Usage.to_exit_code();
    };
    let rest = &args[2..];

    match cmd {
        "switch" => cmd_switch(rest),
        "confirm" => cmd_confirm(rest),
        "abort" => cmd_abort(rest),
        "status" => cmd_status(rest),
        "internal-activate" => cmd_internal_tx("internal-activate", rest, |tx| {
            recovery::run_internal_activate(tx)
        }),
        "internal-activation-stopped" => {
            cmd_internal_tx("internal-activation-stopped", rest, |tx| {
                recovery::run_internal_activation_stopped(tx)
            })
        }
        "internal-revert" => cmd_internal_tx("internal-revert", rest, |tx| {
            recovery::run_internal_revert(tx)
        }),
        "internal-escalate-reboot" => cmd_internal_tx("internal-escalate-reboot", rest, |tx| {
            escalate::run_internal_escalate_reboot(tx, "escalation_timer")
        }),
        "internal-verify-boot" => {
            if !rest.is_empty() {
                eprintln!("usage: loam-switch internal-verify-boot");
                return SwitchExit::Usage.to_exit_code();
            }
            if let Err(err) = boot_verify::run_internal_verify_boot() {
                eprintln!("loam-switch internal-verify-boot failed: {err:#}");
                return ExitCode::FAILURE;
            }
            SwitchExit::Ok.to_exit_code()
        }
        other => {
            eprintln!("loam-switch: unsupported subcommand '{other}'");
            SwitchExit::Usage.to_exit_code()
        }
    }
}

fn cmd_switch(args: &[String]) -> ExitCode {
    let mut seed_path: Option<PathBuf> = None;
    let mut window_secs = DEFAULT_WINDOW_SECS;
    let mut allow_downgrade = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--window" => {
                let Some(val) = args.get(i + 1) else {
                    return emit_switch_error(
                        &SwitchError::new(SwitchExit::Usage, "--window requires a value"),
                        json_mode,
                    );
                };
                match parse_window_secs(val) {
                    Ok(secs) => window_secs = secs,
                    Err(e) => {
                        return emit_switch_error(
                            &SwitchError::new(SwitchExit::Usage, format!("{e:#}")),
                            json_mode,
                        );
                    }
                }
                i += 2;
            }
            "--allow-downgrade" => {
                allow_downgrade = true;
                i += 1;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return emit_switch_error(
                    &SwitchError::new(SwitchExit::Usage, format!("unknown option '{other}'")),
                    json_mode,
                );
            }
            path => {
                if seed_path.is_some() {
                    return emit_switch_error(
                        &SwitchError::new(SwitchExit::Usage, "unexpected extra positional arg"),
                        json_mode,
                    );
                }
                seed_path = Some(PathBuf::from(path));
                i += 1;
            }
        }
    }

    let Some(seed_path) = seed_path else {
        return emit_switch_error(
            &SwitchError::new(
                SwitchExit::Usage,
                "usage: loam-switch switch <seed.json> [--window <secs>] [--allow-downgrade] [--json]",
            ),
            json_mode,
        );
    };

    match switch_ops::run_switch(&seed_path, window_secs, allow_downgrade) {
        Ok(out) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out).expect("json"));
            } else {
                println!(
                    "loam-switch: {} (tx={:?}, seed={})",
                    out.status, out.tx_id, out.cand_seed_sha256
                );
            }
            SwitchExit::Ok.to_exit_code()
        }
        Err(err) => emit_switch_error(&err, json_mode),
    }
}

fn cmd_confirm(args: &[String]) -> ExitCode {
    let mut tx_id: Option<String> = None;
    let mut json_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tx" => {
                let Some(val) = args.get(i + 1) else {
                    return emit_switch_error(
                        &SwitchError::new(SwitchExit::Usage, "--tx requires a value"),
                        json_mode,
                    );
                };
                tx_id = Some(val.clone());
                i += 2;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            other => {
                return emit_switch_error(
                    &SwitchError::new(SwitchExit::Usage, format!("unknown argument '{other}'")),
                    json_mode,
                );
            }
        }
    }
    let Some(tx_id) = tx_id else {
        return emit_switch_error(
            &SwitchError::new(
                SwitchExit::Usage,
                "usage: loam-switch confirm --tx <tx-id> [--json]",
            ),
            json_mode,
        );
    };

    match switch_ctl::run_confirm(&tx_id) {
        Ok(out) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out).expect("json"));
            } else {
                println!(
                    "loam-switch: confirmed tx={} seed={} rev={}",
                    out.tx_id, out.seed_sha256, out.authorized_revision
                );
            }
            SwitchExit::Ok.to_exit_code()
        }
        Err(err) => emit_switch_error(&err, json_mode),
    }
}

fn cmd_abort(args: &[String]) -> ExitCode {
    let mut tx_id: Option<String> = None;
    let mut json_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tx" => {
                let Some(val) = args.get(i + 1) else {
                    return emit_switch_error(
                        &SwitchError::new(SwitchExit::Usage, "--tx requires a value"),
                        json_mode,
                    );
                };
                tx_id = Some(val.clone());
                i += 2;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            other => {
                return emit_switch_error(
                    &SwitchError::new(SwitchExit::Usage, format!("unknown argument '{other}'")),
                    json_mode,
                );
            }
        }
    }

    match switch_ctl::run_abort(tx_id.as_deref()) {
        Ok(out) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out).expect("json"));
            } else {
                println!(
                    "loam-switch: {} tx={} state={:?}",
                    out.status, out.tx_id, out.terminal_state
                );
            }
            SwitchExit::Ok.to_exit_code()
        }
        Err(err) => emit_switch_error(&err, json_mode),
    }
}

fn cmd_status(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json_mode = true,
            other => {
                return emit_switch_error(
                    &SwitchError::new(SwitchExit::Usage, format!("unknown argument '{other}'")),
                    json_mode,
                );
            }
        }
    }

    match switch_ctl::run_status() {
        Ok(out) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out).expect("json"));
            } else {
                println!(
                    "loam-switch status: boot_id={} current={} confirmed={:?} active_tx={:?}",
                    out.boot_id,
                    out.current_target,
                    out.current_confirmed_seed,
                    out.active_tx.as_ref().map(|t| (&t.tx_id, t.state))
                );
            }
            SwitchExit::Ok.to_exit_code()
        }
        Err(err) => emit_switch_error(&err, json_mode),
    }
}

fn cmd_internal_tx(
    name: &str,
    args: &[String],
    f: impl FnOnce(&str) -> anyhow::Result<()>,
) -> ExitCode {
    if args.len() != 2 || args[0] != "--tx" {
        eprintln!("usage: loam-switch {name} --tx <tx-id>");
        return SwitchExit::Usage.to_exit_code();
    }
    if let Err(err) = f(&args[1]) {
        let msg = format!("loam-switch {name} failed: {err:#}");
        eprintln!("{msg}");
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/console") {
            use std::io::Write;
            let _ = writeln!(f, "{msg}");
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
