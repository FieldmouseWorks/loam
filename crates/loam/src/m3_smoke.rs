//! Milestone 3 Step 3 end-to-end KVM smoke suite (`--tier m3-smoke`,
//! `M3_SPEC.md` §9 Step 3):
//!
//! - Build-time per-image closure negatives (`M3-E1(a)`).
//! - Disposable two-disk ZFS mirror installation (`loam install`).
//! - SeaBIOS cold boot of installed disks (`ONLINE` `rpool`, `zfs_arc_max`,
//!   identity-pinned `i6300esb` watchdog, dual-ESP parity, `loam-boot-verify`,
//!   `loam-boot-settle`, and `m1-probe.service`, planting `/should-vanish` and
//!   `/persist/m3-smoke-probe.txt`).
//! - OVMF UEFI cold boot of the same disks proving `/sys/firmware/efi`,
//!   `@blank` wipe-on-boot (`/should-vanish` vanished), and durable `/persist`
//!   with confined identities.
//! - Independent `loam-rescue` boot selected interactively from GRUB serial
//!   menu proving `rpool` import + `I9` + zero `seed-store`/EROFS mount.
//! - Non-destructive `loam build --boot-identity` production cleanliness check.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::builder::create_unique_subdir;
use crate::initrd::list_cpio_paths;
use crate::install::{
    BootIdentityBuildOptions, DEFAULT_M3_DISK_SIZE_MIB, InstallOptions, load_disk_config_file,
    run_build_with_boot_identity, run_loam_install,
};
use crate::m3_qemu::{FirmwareMode, M3DiskAttachment, M3VmOptions, run_m3_installed_vm};
use crate::scratch::ensure_confined_dir;

#[derive(Debug, Clone, Serialize)]
pub struct M3SmokeCase {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct M3SmokeReport {
    pub ok: bool,
    pub host: String,
    pub pool_name: String,
    pub pool_guid: String,
    pub active_boot_id: String,
    pub cases: Vec<M3SmokeCase>,
    pub elapsed_ms: f64,
}

pub fn run_m3_smoke_suite(
    manifest_path: &Path,
    disk_config_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M3SmokeReport> {
    let total_start = Instant::now();
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let suite_dir = create_unique_subdir(&scratch_dir, "m3-smoke")?;

    let disk_cfg = load_disk_config_file(disk_config_path)?;

    let disk_a = suite_dir.join("disk-a.raw");
    let disk_b = suite_dir.join("disk-b.raw");
    let install_out = suite_dir.join("install-out");

    // 1 + 2: Closure negatives + two-disk ZFS mirror installation.
    let install_start = Instant::now();
    let install_rep = run_loam_install(&InstallOptions {
        manifest_path: manifest_path.to_path_buf(),
        disk_config_path: disk_config_path.to_path_buf(),
        lock_path: lock_path.to_path_buf(),
        disk_a_path: disk_a.clone(),
        disk_b_path: disk_b.clone(),
        out_dir: install_out.clone(),
        scratch_dir: scratch_dir.clone(),
        wipe: true,
        disk_size_mib: DEFAULT_M3_DISK_SIZE_MIB,
        enable_test_smoke_auto: true,
        run_closure_negatives: true,
    })?;
    let install_ms = install_start.elapsed().as_secs_f64() * 1000.0;

    let mut cases = Vec::new();
    let neg_ok = install_rep.closure_negatives.as_ref().is_some_and(|n| {
        n.missing_elf_lib_rejected && n.missing_module_dep_rejected && n.missing_data_asset_rejected
    });
    cases.push(M3SmokeCase {
        name: "closure_negatives".into(),
        passed: neg_ok,
        detail: format!("closure_negatives={:?}", install_rep.closure_negatives),
        elapsed_ms: 0.0,
    });
    cases.push(M3SmokeCase {
        name: "two_disk_zfs_install".into(),
        passed: install_rep.ok
            && install_rep.esp_count == 2
            && install_rep.bios_installed
            && install_rep.uefi_installed,
        detail: format!(
            "pool={} guid={} boot_id={} backend={} esps={}",
            install_rep.pool_name,
            install_rep.pool_guid,
            install_rep.active_boot_id,
            install_rep.store_backend,
            install_rep.esp_count
        ),
        elapsed_ms: install_ms,
    });

    let disks = vec![
        M3DiskAttachment {
            path: disk_a,
            serial: disk_cfg.disks[0].serial.clone(),
            readonly: false,
            bootindex: Some(1),
        },
        M3DiskAttachment {
            path: disk_b,
            serial: disk_cfg.disks[1].serial.clone(),
            readonly: false,
            bootindex: Some(2),
        },
    ];
    cases.extend(run_installed_boot_checks(
        &disks,
        &suite_dir,
        &tmpdir,
        disk_cfg.pool.arc_max_bytes,
        &install_rep.pool_guid,
    )?);

    // 6: Non-destructive `loam build --boot-identity` production cleanliness.
    cases.push(verify_production_build_cleanliness(
        manifest_path,
        &install_out.join("boot-identity.json"),
        lock_path,
        &suite_dir.join("cand-build-out"),
        &scratch_dir,
    )?);

    let ok = cases.iter().all(|c| c.passed);
    Ok(M3SmokeReport {
        ok,
        host: install_rep.host,
        pool_name: install_rep.pool_name,
        pool_guid: install_rep.pool_guid,
        active_boot_id: install_rep.active_boot_id,
        cases,
        elapsed_ms: total_start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn run_installed_boot_checks(
    disks: &[M3DiskAttachment],
    suite_dir: &Path,
    tmpdir: &Path,
    expected_arc_max: u64,
    expected_pool_guid: &str,
) -> Result<Vec<M3SmokeCase>> {
    let mut out = Vec::with_capacity(3);

    // 3: SeaBIOS cold boot of installed disks (zero -kernel/-initrd).
    let bios_run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks: disks.to_vec(),
        run_dir: suite_dir.join("boot-seabios"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: 2048,
        smp: 2,
        enable_i6300esb: true,
        allow_reboot: false,
        select_rescue_menu: false,
        share_test_dir: None,
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(120),
    })?;
    out.push(evaluate_cold_boot_case(
        "seabios_cold_boot",
        &bios_run,
        "bios",
        expected_arc_max,
        false,
        false,
    ));

    // 4: OVMF UEFI cold boot of same installed disks + @blank wipe-on-boot verification.
    let uefi_run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::OvmfUefi,
        disks: disks.to_vec(),
        run_dir: suite_dir.join("boot-ovmf-uefi"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: 2048,
        smp: 2,
        enable_i6300esb: true,
        allow_reboot: false,
        select_rescue_menu: false,
        share_test_dir: None,
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(120),
    })?;
    out.push(evaluate_cold_boot_case(
        "ovmf_uefi_cold_boot_and_blank_wipe",
        &uefi_run,
        "uefi",
        expected_arc_max,
        false,
        true,
    ));

    // 5: Independent out-of-band rescue boot via real GRUB serial menu selection.
    let rescue_run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks: disks.to_vec(),
        run_dir: suite_dir.join("boot-rescue"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: 2048,
        smp: 2,
        enable_i6300esb: false,
        allow_reboot: false,
        select_rescue_menu: true,
        share_test_dir: None,
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(90),
    })?;
    out.push(evaluate_rescue_case(&rescue_run, expected_pool_guid));
    Ok(out)
}

fn verify_production_build_cleanliness(
    manifest_path: &Path,
    boot_identity_path: &Path,
    lock_path: &Path,
    cand_out: &Path,
    scratch_dir: &Path,
) -> Result<M3SmokeCase> {
    let build_start = Instant::now();
    let build_rep = run_build_with_boot_identity(&BootIdentityBuildOptions {
        manifest_path: manifest_path.to_path_buf(),
        boot_identity_path: boot_identity_path.to_path_buf(),
        lock_path: lock_path.to_path_buf(),
        out_dir: cand_out.to_path_buf(),
        scratch_dir: scratch_dir.to_path_buf(),
    })?;
    let raw_prod_initrd = zstd::stream::decode_all(
        fs::read(cand_out.join("initrd"))
            .context("reading candidate production initrd")?
            .as_slice(),
    )
    .context("decompressing candidate production initrd")?;
    let cpio_paths = list_cpio_paths(&raw_prod_initrd)?;
    let leaked_markers: Vec<&String> = cpio_paths
        .iter()
        .filter(|p| p.starts_with("etc/loam/m2/") || p.starts_with("etc/loam/m3/"))
        .collect();
    let prod_clean = leaked_markers.is_empty();
    Ok(M3SmokeCase {
        name: "build_with_boot_identity_clean".into(),
        passed: build_rep.ok && prod_clean,
        detail: format!(
            "boot_id={} seed={} prod_initrd_clean={prod_clean} leaked={leaked_markers:?}",
            build_rep.boot_id, build_rep.seed_sha256
        ),
        elapsed_ms: build_start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn status_snapshot_is_clean(
    rep: &serde_json::Value,
    key: &str,
) -> (bool, Option<bool>, Option<bool>) {
    let ok = rep.pointer(&format!("/{key}/ok")).and_then(|v| v.as_bool()) == Some(true);
    let errors_empty = rep
        .pointer(&format!("/{key}/errors"))
        .and_then(|v| v.as_array())
        .is_some_and(Vec::is_empty);
    let wdt = rep
        .pointer(&format!("/{key}/watchdog_active"))
        .and_then(|v| v.as_bool());
    let esp_div = rep
        .pointer(&format!("/{key}/esp_audit/esp_divergent"))
        .and_then(|v| v.as_bool());
    let clean = ok && errors_empty && wdt == Some(true) && esp_div == Some(false);
    (clean, wdt, esp_div)
}

fn evaluate_cold_boot_case(
    name: &str,
    run: &crate::m3_qemu::M3VmRunResult,
    expected_firmware: &str,
    expected_arc_max: u64,
    expected_should_vanish: bool,
    expected_persist_probe: bool,
) -> M3SmokeCase {
    let Some(rep) = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("m3-smoke-probe"))
    else {
        let tail: String = run
            .serial_stdout
            .chars()
            .rev()
            .take(800)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return M3SmokeCase {
            name: name.into(),
            passed: false,
            detail: format!(
                "missing m3-smoke-probe report (timed_out={}, exit={:?}, reports={:?}, tail={tail:?}, stderr={:?})",
                run.timed_out, run.exit_code, run.reports, run.qemu_stderr
            ),
            elapsed_ms: run.elapsed_ms,
        };
    };

    let ok = rep.get("ok").and_then(|v| v.as_bool()) == Some(true);
    let fw = rep.get("firmware").and_then(|v| v.as_str()).unwrap_or("");
    let health = rep
        .get("pool_health")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let arc_max = rep.get("zfs_arc_max").and_then(|v| v.as_u64()).unwrap_or(0);
    let store_rw_stat = rep
        .get("store_rw_stat")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let vanish = rep.get("should_vanish_present").and_then(|v| v.as_bool());
    let persist = rep.get("persist_probe_present").and_then(|v| v.as_bool());
    let (pre_clean, _, pre_esp_div) = status_snapshot_is_clean(rep, "pre_repair_status");
    let (post_clean, wdt_active, post_esp_div) = status_snapshot_is_clean(rep, "boot_status");
    let repair_ok = rep.pointer("/repair_esp/ok").and_then(|v| v.as_bool()) == Some(true);
    let repair_esp_count = rep
        .pointer("/repair_esp/synced_esps")
        .and_then(|v| v.as_array())
        .map(Vec::len)
        .unwrap_or(0);
    let probe_msg = rep
        .get("probe_message")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let clean_vm_exit = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_poweroff
        && !run.qmp_guest_reset;

    let passed = clean_vm_exit
        && ok
        && fw == expected_firmware
        && health == "ONLINE"
        && arc_max == expected_arc_max
        && store_rw_stat == "0:0:700"
        && vanish == Some(expected_should_vanish)
        && persist == Some(expected_persist_probe)
        && pre_clean
        && repair_ok
        && repair_esp_count == 2
        && post_clean
        && !probe_msg.is_empty();

    M3SmokeCase {
        name: name.into(),
        passed,
        detail: format!(
            "ok={ok} clean_exit={clean_vm_exit}(to={} rc={:?} qmp={} pwr={} rst={}) fw={fw} pool={health} arc_max={arc_max} store_rw={store_rw_stat} pre_status={pre_clean}(div={pre_esp_div:?}) repair={repair_ok}({repair_esp_count}) post_status={post_clean}(div={post_esp_div:?}) vanish={vanish:?} persist={persist:?} wdt={wdt_active:?} probe_msg={probe_msg:?} err={:?}",
            run.timed_out,
            run.exit_code,
            run.qmp_connected,
            run.qmp_guest_poweroff,
            run.qmp_guest_reset,
            rep.get("error")
        ),
        elapsed_ms: run.elapsed_ms,
    }
}

fn evaluate_rescue_case(
    run: &crate::m3_qemu::M3VmRunResult,
    expected_pool_guid: &str,
) -> M3SmokeCase {
    let Some(rep) = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("rescue-smoke"))
    else {
        let tail: String = run
            .serial_stdout
            .chars()
            .rev()
            .take(800)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return M3SmokeCase {
            name: "independent_rescue_boot".into(),
            passed: false,
            detail: format!(
                "missing rescue-smoke report (timed_out={}, exit={:?}, reports={:?}, tail={tail:?}, stderr={:?})",
                run.timed_out, run.exit_code, run.reports, run.qemu_stderr
            ),
            elapsed_ms: run.elapsed_ms,
        };
    };

    let ok = rep.get("ok").and_then(|v| v.as_bool()) == Some(true);
    let guid = rep.get("pool_guid").and_then(|v| v.as_str()).unwrap_or("");
    let i9 = rep.get("i9_verified").and_then(|v| v.as_bool()) == Some(true);
    let store = rep.get("seed_store_mounted").and_then(|v| v.as_bool()) == Some(false);
    let erofs = rep.get("erofs_mounted").and_then(|v| v.as_bool()) == Some(false);
    let clean_vm_exit = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_poweroff
        && !run.qmp_guest_reset;
    let passed = clean_vm_exit && ok && guid == expected_pool_guid && i9 && store && erofs;

    M3SmokeCase {
        name: "independent_rescue_boot".into(),
        passed,
        detail: format!(
            "ok={ok} clean_exit={clean_vm_exit}(to={} rc={:?} qmp={} pwr={} rst={}) guid={guid} i9={i9} store_mounted={} erofs_mounted={} err={:?}",
            run.timed_out,
            run.exit_code,
            run.qmp_connected,
            run.qmp_guest_poweroff,
            run.qmp_guest_reset,
            !store,
            !erofs,
            rep.get("error")
        ),
        elapsed_ms: run.elapsed_ms,
    }
}
