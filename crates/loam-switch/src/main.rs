//! `loam-switch` — boot verification and live-switch runtime (`M2_SPEC.md` §4–§6).

mod boot_verify;
mod dbus_systemd;
mod dir_scan;
mod p2p_socket;
mod verify_systemd;

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        eprintln!("usage: loam-switch <internal-verify-boot>");
        return ExitCode::from(2);
    };

    match cmd {
        "internal-verify-boot" => {
            if args.len() != 2 {
                eprintln!("usage: loam-switch internal-verify-boot");
                return ExitCode::from(2);
            }
            if let Err(err) = boot_verify::run_internal_verify_boot() {
                eprintln!("loam-switch internal-verify-boot failed: {err:#}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("loam-switch: unsupported subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}
