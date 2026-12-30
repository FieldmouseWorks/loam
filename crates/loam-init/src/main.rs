mod spike0;
mod sys;
mod tier3;
mod tier3_sysroot;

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

    let cmdline = sys::parse_cmdline()?;
    let mode = cmdline
        .get("loam.mode")
        .map(String::as_str)
        .unwrap_or("unknown");

    match mode {
        "spike0-setup" => {
            sys::load_storage_modules()?;
            let report = spike0::run_setup()?;
            spike0::emit_report(&report);
        }
        "spike0-verify" => {
            sys::load_storage_modules()?;
            let expected = cmdline
                .get("loam.expected")
                .context("missing loam.expected on cmdline")?;
            let report = spike0::run_verify(expected, false);
            spike0::emit_report(&report);
        }
        "spike0-verify-explicit-only" => {
            sys::load_storage_modules()?;
            let expected = cmdline
                .get("loam.expected")
                .context("missing loam.expected on cmdline")?;
            let report = spike0::run_verify(expected, true);
            spike0::emit_report(&report);
        }
        "spike0-tamper" => {
            sys::load_storage_modules()?;
            let report = spike0::run_tamper(&cmdline)?;
            spike0::emit_report(&report);
        }
        "builder-boot" => {
            tier3::run_builder_boot(&cmdline)?;
        }
        "tier3-boot" => {
            tier3::run_tier3_boot(&cmdline)?;
        }
        "tier3-tamper" => {
            // ext4 + fs-verity + virtio-blk are built into linux-lts (=y).
            let report = spike0::run_tamper(&cmdline)?;
            spike0::emit_report(&report);
        }
        "tier3-verify-explicit-only" => {
            tier3::run_tier3_verify_explicit_only(&cmdline)?;
        }
        other => bail!("unsupported loam.mode '{other}'"),
    }
    Ok(())
}
