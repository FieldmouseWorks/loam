mod boot_mode;
mod m2_probes_a;
mod m2_probes_b;
mod m2_smoke;
mod m3_e3_guest;
mod m3_e3_workloads;
mod rescue;
mod spike0;
mod sys;
mod tier3;
mod tier3_sysroot;
mod watchdog;
mod zfs_boot;
mod zfs_disk;

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

const M2_FAULT_CAPABILITY_PATH: &str = "/etc/loam/m2/fault-suite-enabled";

fn main() {
    if std::process::id() != 1 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if let Some(code) = m3_e3_guest::maybe_run_suite_helper(&args) {
            std::process::exit(code);
        }
        eprintln!(
            "loam-init: refusing to run outside PID 1 (current pid={})",
            std::process::id()
        );
        std::process::exit(1);
    }

    let mut reboot_on_fatal = false;
    if let Err(err) = run(&mut reboot_on_fatal) {
        spike0::emit_report(&spike0::FatalReport {
            ok: false,
            mode: "fatal".to_string(),
            kernel_release: sys::kernel_release(),
            error: format!("{err:#}"),
        });
        if reboot_on_fatal {
            sys::reboot_now();
        }
    }
    sys::power_off();
}

fn run(reboot_on_fatal: &mut bool) -> Result<()> {
    sys::mount_early_filesystems()?;

    let cmdline = sys::parse_cmdline()?;
    match cmdline.get("loam.mode").map(String::as_str) {
        Some("spike0-setup") => {
            sys::load_storage_modules()?;
            let report = spike0::run_setup()?;
            spike0::emit_report(&report);
        }
        Some("spike0-verify") => {
            sys::load_storage_modules()?;
            let expected = cmdline
                .get("loam.expected")
                .context("missing loam.expected on cmdline")?;
            let report = spike0::run_verify(expected, false);
            spike0::emit_report(&report);
        }
        Some("spike0-verify-explicit-only") => {
            sys::load_storage_modules()?;
            let expected = cmdline
                .get("loam.expected")
                .context("missing loam.expected on cmdline")?;
            let report = spike0::run_verify(expected, true);
            spike0::emit_report(&report);
        }
        Some("spike0-tamper") => {
            sys::load_storage_modules()?;
            let report = spike0::run_tamper(&cmdline)?;
            spike0::emit_report(&report);
        }
        Some("builder-boot") => {
            tier3::run_builder_boot(&cmdline)?;
        }
        Some("installer-rpc") => {
            zfs_boot::run_installer_rpc()?;
        }
        Some("rescue") => {
            rescue::run_rescue_boot(&cmdline)?;
        }
        Some("tier3-boot") => {
            tier3::run_tier3_boot(&cmdline)?;
        }
        None if cmdline.contains_key("loam.zfs_pool") => {
            let suite_cap = fs::symlink_metadata(Path::new(M2_FAULT_CAPABILITY_PATH))
                .is_ok_and(|m| m.file_type().is_file());
            let poweroff_override =
                suite_cap && cmdline.get("loam.on_failure").map(String::as_str) == Some("poweroff");
            *reboot_on_fatal = !poweroff_override;
            zfs_boot::run_zfs_production_boot(&cmdline)?;
        }
        None if cmdline.contains_key("loam.boot") || cmdline.contains_key("loam.seed") => {
            // M1/M2 direct-launch production boot command line (`loam.boot=` or `loam.seed=`).
            tier3::run_tier3_boot(&cmdline)?;
        }
        Some("tier3-tamper") => {
            // ext4 + fs-verity + virtio-blk are built into linux-lts (=y).
            let report = spike0::run_tamper(&cmdline)?;
            spike0::emit_report(&report);
        }
        Some("tier3-verify-explicit-only") => {
            tier3::run_tier3_verify_explicit_only(&cmdline)?;
        }
        Some(other) => bail!("unsupported loam.mode '{other}'"),
        None => bail!("missing loam.mode, loam.boot, or loam.seed on kernel cmdline"),
    }
    Ok(())
}
