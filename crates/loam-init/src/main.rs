mod spike0;
mod sys;

use anyhow::{Context, Result, bail};

fn main() {
    if std::process::id() != 1 {
        eprintln!(
            "loam-init: refusing to run outside PID 1 (current pid={})",
            std::process::id()
        );
        std::process::exit(1);
    }

    if let Err(err) = run() {
        spike0::emit_report(&spike0::FatalReport {
            ok: false,
            mode: "fatal".to_string(),
            kernel_release: sys::kernel_release(),
            error: format!("{err:#}"),
        });
    }
    sys::power_off();
}

fn run() -> Result<()> {
    sys::mount_early_filesystems()?;
    sys::load_storage_modules()?;

    let cmdline = sys::parse_cmdline()?;
    let mode = cmdline
        .get("loam.mode")
        .map(String::as_str)
        .unwrap_or("unknown");

    match mode {
        "spike0-setup" => {
            let report = spike0::run_setup()?;
            spike0::emit_report(&report);
        }
        "spike0-verify" => {
            let expected = cmdline
                .get("loam.expected")
                .context("missing loam.expected on cmdline")?;
            let report = spike0::run_verify(expected, false);
            spike0::emit_report(&report);
        }
        "spike0-verify-explicit-only" => {
            let expected = cmdline
                .get("loam.expected")
                .context("missing loam.expected on cmdline")?;
            let report = spike0::run_verify(expected, true);
            spike0::emit_report(&report);
        }
        "spike0-tamper" => {
            let report = spike0::run_tamper(&cmdline)?;
            spike0::emit_report(&report);
        }
        other => bail!("unsupported loam.mode '{other}'"),
    }
    Ok(())
}
