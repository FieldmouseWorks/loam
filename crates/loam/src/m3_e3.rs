//! Empirical ZVOL vs. `mdraid1` Memory-Pressure Stress Gate (`M3-E3a`,
//! `M3-E3b` 8 GiB ARC cap, and `M3-E3c` cross-backend concurrency &
//! degraded-write + replacement qualification, `M3_SPEC.md` §7.1).

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use loam_core::disk::{DiskConfig, StoreBackend};
use serde::Serialize;

use crate::builder::create_unique_subdir;
use crate::install::{
    DEFAULT_M3_DISK_SIZE_MIB, InstallOptions, load_disk_config_file, run_loam_install,
};
use crate::m3_qemu::{FirmwareMode, M3DiskAttachment, M3VmOptions, run_m3_installed_vm};
use crate::scratch::{ensure_confined_dir, write_new_scratch_file};
use crate::tier3::create_sparse_raw_disk;

const E3B_ARC_MAX_BYTES: u64 = 8_589_934_592; // 8 GiB (CANON.md §5)
const E3B_DISK_SIZE_MIB: u64 = 24_576; // 24 GiB sparse disks for >= 10 GiB TXG + 10 GiB ARC working set

#[derive(Debug, Clone, Serialize)]
pub struct M3E3ProfileResult {
    pub profile: String,
    pub backend: String,
    pub passed: bool,
    pub clean_vm_exit: bool,
    pub qmp_watchdog_fired: bool,
    pub qmp_guest_reset: bool,
    pub elapsed_ms: f64,
    pub detail: String,
    pub guest_report: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct M3E3SuiteReport {
    pub ok: bool,
    pub winning_backend: Option<String>,
    pub zvol_e3a: M3E3ProfileResult,
    pub zvol_e3b: Option<M3E3ProfileResult>,
    pub mdraid1_e3a: Option<M3E3ProfileResult>,
    pub mdraid1_e3b: Option<M3E3ProfileResult>,
    pub cross_backend_e3c_online: Option<M3E3ProfileResult>,
    pub cross_backend_e3c_degraded: Option<M3E3ProfileResult>,
    pub cross_backend_e3c_disk_replace: Option<M3E3ProfileResult>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Copy)]
struct StressSpec {
    profile: &'static str,
    memory_mib: u32,
    smp: u32,
    arc_max_bytes: u64,
    disk_size_mib: u64,
    duration_secs: u64,
    host_timeout_secs: u64,
    wka_target_synced_mib: u64,
    wka_working_set_mib: u64,
    wkb_min_cycles: u64,
    wkb_min_cold_reads: u64,
    run_oomd_workload: bool,
    oom_slice_memory_high: &'static str,
    oom_hog_target_mib: usize,
    wkd_min_probes: u64,
}

const E3A_SPEC: StressSpec = StressSpec {
    profile: "e3a",
    memory_mib: 2048,
    smp: 2,
    arc_max_bytes: 268_435_456, // 256 MiB
    disk_size_mib: DEFAULT_M3_DISK_SIZE_MIB,
    duration_secs: 180,
    host_timeout_secs: 300,
    wka_target_synced_mib: 1024,
    wka_working_set_mib: 512,
    wkb_min_cycles: 40,
    wkb_min_cold_reads: 40,
    run_oomd_workload: true,
    oom_slice_memory_high: "64M",
    oom_hog_target_mib: 256,
    wkd_min_probes: 150,
};

const E3B_SPEC: StressSpec = StressSpec {
    profile: "e3b",
    memory_mib: 12288,
    smp: 4,
    arc_max_bytes: E3B_ARC_MAX_BYTES, // 8 GiB
    disk_size_mib: E3B_DISK_SIZE_MIB,
    duration_secs: 180,
    host_timeout_secs: 480,
    wka_target_synced_mib: 10240,
    wka_working_set_mib: 10240,
    wkb_min_cycles: 40,
    wkb_min_cold_reads: 40,
    run_oomd_workload: true,
    oom_slice_memory_high: "256M",
    oom_hog_target_mib: 1024,
    wkd_min_probes: 150,
};

const E3C_SPEC: StressSpec = StressSpec {
    profile: "e3c",
    memory_mib: 2048,
    smp: 2,
    arc_max_bytes: 268_435_456,
    disk_size_mib: DEFAULT_M3_DISK_SIZE_MIB,
    duration_secs: 30,
    host_timeout_secs: 180,
    wka_target_synced_mib: 0,
    wka_working_set_mib: 0,
    wkb_min_cycles: 10,
    wkb_min_cold_reads: 10,
    run_oomd_workload: false,
    oom_slice_memory_high: "64M",
    oom_hog_target_mib: 128,
    wkd_min_probes: 25,
};

/// Executes `M3_SPEC.md` §7.1 empirical backend qualification (`E3a`, `E3b`,
/// and `E3c` on the non-winning backend), returning measured telemetry and the
/// qualified `winning_backend` (failing hard if both `zvol` and `mdraid1` fail).
pub fn run_m3_e3_suite(
    manifest_path: &Path,
    disk_config_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M3E3SuiteReport> {
    let total_start = Instant::now();
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let suite_dir = create_unique_subdir(&scratch_dir, "m3-e3")?;
    let base_disk_cfg = load_disk_config_file(disk_config_path)?;

    let (zvol_e3a, zvol_e3b) = run_backend_qualification(
        manifest_path,
        &base_disk_cfg,
        lock_path,
        &scratch_dir,
        &tmpdir,
        &suite_dir,
        StoreBackend::Zvol,
    )?;
    let zvol_won = zvol_e3a.passed && zvol_e3b.as_ref().is_some_and(|r| r.passed);

    let (mdraid1_e3a, mdraid1_e3b, winning) = if zvol_won {
        (None, None, Some(StoreBackend::Zvol))
    } else {
        let (m_a, m_b) = run_backend_qualification(
            manifest_path,
            &base_disk_cfg,
            lock_path,
            &scratch_dir,
            &tmpdir,
            &suite_dir,
            StoreBackend::Mdraid1,
        )?;
        let m_won = m_a.passed && m_b.as_ref().is_some_and(|r| r.passed);
        (
            Some(m_a),
            m_b,
            if m_won {
                Some(StoreBackend::Mdraid1)
            } else {
                None
            },
        )
    };

    let (e3c_online, e3c_degraded, e3c_replace) = if let Some(win) = winning {
        let other = match win {
            StoreBackend::Zvol => StoreBackend::Mdraid1,
            StoreBackend::Mdraid1 => StoreBackend::Zvol,
        };
        let (onl, deg, rep) = run_e3c_cross_backend_qualification(
            manifest_path,
            &base_disk_cfg,
            lock_path,
            &scratch_dir,
            &tmpdir,
            &suite_dir,
            other,
        )?;
        (Some(onl), Some(deg), Some(rep))
    } else {
        (None, None, None)
    };

    let ok = winning.is_some()
        && e3c_online.as_ref().is_some_and(|r| r.passed)
        && e3c_degraded.as_ref().is_some_and(|r| r.passed)
        && e3c_replace.as_ref().is_some_and(|r| r.passed);

    Ok(M3E3SuiteReport {
        ok,
        winning_backend: winning.map(|b| b.as_str().to_string()),
        zvol_e3a,
        zvol_e3b,
        mdraid1_e3a,
        mdraid1_e3b,
        cross_backend_e3c_online: e3c_online,
        cross_backend_e3c_degraded: e3c_degraded,
        cross_backend_e3c_disk_replace: e3c_replace,
        elapsed_ms: total_start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn run_backend_qualification(
    manifest_path: &Path,
    base_disk_cfg: &DiskConfig,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
    suite_dir: &Path,
    backend: StoreBackend,
) -> Result<(M3E3ProfileResult, Option<M3E3ProfileResult>)> {
    let e3a = run_single_stress_profile(
        manifest_path,
        base_disk_cfg,
        lock_path,
        scratch_dir,
        tmpdir,
        suite_dir,
        backend,
        E3A_SPEC,
    )?;
    let e3b = if e3a.passed {
        Some(run_single_stress_profile(
            manifest_path,
            base_disk_cfg,
            lock_path,
            scratch_dir,
            tmpdir,
            suite_dir,
            backend,
            E3B_SPEC,
        )?)
    } else {
        None
    };
    Ok((e3a, e3b))
}

fn write_variant_disk_config(
    dir: &Path,
    base: &DiskConfig,
    backend: StoreBackend,
    arc_max_bytes: u64,
) -> Result<std::path::PathBuf> {
    let mut cfg = base.clone();
    cfg.store.backend = backend;
    cfg.store.volblocksize = match backend {
        StoreBackend::Zvol => Some(
            base.store
                .volblocksize
                .clone()
                .unwrap_or_else(|| "16K".into()),
        ),
        StoreBackend::Mdraid1 => None,
    };
    cfg.pool.arc_max_bytes = arc_max_bytes;
    cfg.validate()?;
    let toml_text = toml::to_string_pretty(&cfg).context("serializing variant disk.toml")?;
    write_new_scratch_file(&dir.join("disk.toml"), toml_text.as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn run_single_stress_profile(
    manifest_path: &Path,
    base_disk_cfg: &DiskConfig,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
    suite_dir: &Path,
    backend: StoreBackend,
    spec: StressSpec,
) -> Result<M3E3ProfileResult> {
    let case_dir =
        ensure_confined_dir(&suite_dir.join(format!("{}-{}", backend.as_str(), spec.profile)))?;
    let disk_cfg_path =
        write_variant_disk_config(&case_dir, base_disk_cfg, backend, spec.arc_max_bytes)?;
    let disk_a = case_dir.join("disk-a.raw");
    let disk_b = case_dir.join("disk-b.raw");
    let install_out = case_dir.join("install-out");

    let _inst = run_loam_install(&InstallOptions {
        manifest_path: manifest_path.to_path_buf(),
        disk_config_path: disk_cfg_path,
        lock_path: lock_path.to_path_buf(),
        disk_a_path: disk_a.clone(),
        disk_b_path: disk_b.clone(),
        out_dir: install_out,
        scratch_dir: scratch_dir.to_path_buf(),
        wipe: true,
        disk_size_mib: spec.disk_size_mib,
        enable_test_smoke_auto: true,
        run_closure_negatives: false,
    })?;

    let share_dir = prepare_e3_share_dir(&case_dir.join("share"), backend, spec, "ONLINE")?;
    let run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks: vec![
            M3DiskAttachment {
                path: disk_a.clone(),
                serial: base_disk_cfg.disks[0].serial.clone(),
                readonly: false,
                bootindex: Some(1),
            },
            M3DiskAttachment {
                path: disk_b.clone(),
                serial: base_disk_cfg.disks[1].serial.clone(),
                readonly: false,
                bootindex: Some(2),
            },
        ],
        run_dir: case_dir.join("vm"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: spec.memory_mib,
        smp: spec.smp,
        enable_i6300esb: true,
        allow_reboot: false,
        select_rescue_menu: false,
        share_test_dir: Some(share_dir),
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(spec.host_timeout_secs),
    })?;

    // Reclaim large sparse disks immediately after each profile completes.
    let _ = fs::remove_file(&disk_a);
    let _ = fs::remove_file(&disk_b);

    Ok(evaluate_e3_run(spec.profile, backend, &run))
}

#[allow(clippy::too_many_arguments)]
fn run_e3c_cross_backend_qualification(
    manifest_path: &Path,
    base_disk_cfg: &DiskConfig,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
    suite_dir: &Path,
    backend: StoreBackend,
) -> Result<(M3E3ProfileResult, M3E3ProfileResult, M3E3ProfileResult)> {
    let case_dir = ensure_confined_dir(&suite_dir.join(format!("{}-e3c", backend.as_str())))?;
    let disk_cfg_path =
        write_variant_disk_config(&case_dir, base_disk_cfg, backend, E3C_SPEC.arc_max_bytes)?;
    let disk_a = case_dir.join("disk-a.raw");
    let disk_b = case_dir.join("disk-b.raw");
    let disk_a2 = case_dir.join("disk-a-replacement.raw");

    let _inst = run_loam_install(&InstallOptions {
        manifest_path: manifest_path.to_path_buf(),
        disk_config_path: disk_cfg_path,
        lock_path: lock_path.to_path_buf(),
        disk_a_path: disk_a.clone(),
        disk_b_path: disk_b.clone(),
        out_dir: case_dir.join("install-out"),
        scratch_dir: scratch_dir.to_path_buf(),
        wipe: true,
        disk_size_mib: E3C_SPEC.disk_size_mib,
        enable_test_smoke_auto: true,
        run_closure_negatives: false,
    })?;

    let ser_a = &base_disk_cfg.disks[0].serial;
    let ser_b = &base_disk_cfg.disks[1].serial;
    let res_online = run_e3c_vm_phase(
        "e3c_online",
        backend,
        "ONLINE",
        &case_dir,
        tmpdir,
        vec![
            disk_attach(&disk_a, ser_a, 1),
            disk_attach(&disk_b, ser_b, 2),
        ],
    )?;
    let res_degraded = run_e3c_vm_phase(
        "e3c_degraded",
        backend,
        "DEGRADED",
        &case_dir,
        tmpdir,
        vec![disk_attach(&disk_b, ser_b, 1)],
    )?;

    create_sparse_raw_disk(&disk_a2, E3C_SPEC.disk_size_mib * 1024 * 1024)?;
    let share3 = prepare_disk_replace_share_dir(&case_dir.join("share-replace"), "loam-disk-a2")?;
    let run3 = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks: vec![
            disk_attach(&disk_b, ser_b, 1),
            disk_attach(&disk_a2, "loam-disk-a2", 2),
        ],
        run_dir: case_dir.join("vm-replace"),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: E3C_SPEC.memory_mib,
        smp: E3C_SPEC.smp,
        enable_i6300esb: true,
        allow_reboot: false,
        select_rescue_menu: false,
        share_test_dir: Some(share3),
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(240),
    })?;
    let res_replace = evaluate_disk_replace_run(backend, &run3);

    let _ = fs::remove_file(&disk_a);
    let _ = fs::remove_file(&disk_b);
    let _ = fs::remove_file(&disk_a2);
    Ok((res_online, res_degraded, res_replace))
}

fn disk_attach(path: &Path, serial: &str, bootindex: u32) -> M3DiskAttachment {
    M3DiskAttachment {
        path: path.to_path_buf(),
        serial: serial.to_string(),
        readonly: false,
        bootindex: Some(bootindex),
    }
}

fn run_e3c_vm_phase(
    tag: &str,
    backend: StoreBackend,
    expected_health: &str,
    case_dir: &Path,
    tmpdir: &Path,
    disks: Vec<M3DiskAttachment>,
) -> Result<M3E3ProfileResult> {
    let share = prepare_e3_share_dir(
        &case_dir.join(format!("share-{tag}")),
        backend,
        E3C_SPEC,
        expected_health,
    )?;
    let run = run_m3_installed_vm(&M3VmOptions {
        firmware: FirmwareMode::SeaBios,
        disks,
        run_dir: case_dir.join(format!("vm-{tag}")),
        tmpdir: tmpdir.to_path_buf(),
        memory_mib: E3C_SPEC.memory_mib,
        smp: E3C_SPEC.smp,
        enable_i6300esb: true,
        allow_reboot: false,
        select_rescue_menu: false,
        share_test_dir: Some(share),
        enable_user_net: false,
        user_net_guestfwd: None,
        timeout: Duration::from_secs(E3C_SPEC.host_timeout_secs),
    })?;
    Ok(evaluate_e3_run(tag, backend, &run))
}

fn prepare_e3_share_dir(
    dir: &Path,
    backend: StoreBackend,
    spec: StressSpec,
    expected_pool_health: &str,
) -> Result<std::path::PathBuf> {
    let dir = ensure_confined_dir(dir)?;
    let cfg = serde_json::json!({
        "profile": spec.profile,
        "backend": backend.as_str(),
        "duration_secs": spec.duration_secs,
        "expected_arc_max": spec.arc_max_bytes,
        "expected_pool_health": expected_pool_health,
        "wka_target_synced_mib": spec.wka_target_synced_mib,
        "wka_working_set_mib": spec.wka_working_set_mib,
        "wkb_min_cycles": spec.wkb_min_cycles,
        "wkb_min_cold_reads": spec.wkb_min_cold_reads,
        "run_oomd_workload": spec.run_oomd_workload,
        "oom_slice_memory_high": spec.oom_slice_memory_high,
        "oom_hog_target_mib": spec.oom_hog_target_mib,
        "wkd_min_probes": spec.wkd_min_probes,
    });
    write_new_scratch_file(&dir.join("e3-cfg.json"), &serde_json::to_vec_pretty(&cfg)?)?;
    let script = r#"#!/usr/bin/bash
set -euo pipefail
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "E3_SCRIPT_ERROR rc=$rc" >&2; sync; systemctl --no-block poweroff || poweroff -f; fi' EXIT
/run/loam/m3-test-helper --m3-e3-run /mnt/loam-test/e3-cfg.json
sync
systemctl --no-block poweroff || poweroff -f
"#;
    write_new_scratch_file(&dir.join("run.sh"), script.as_bytes())?;
    Ok(dir)
}

fn prepare_disk_replace_share_dir(dir: &Path, new_serial: &str) -> Result<std::path::PathBuf> {
    let dir = ensure_confined_dir(dir)?;
    let script = format!(
        r#"#!/usr/bin/bash
set -euo pipefail
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "E3C_REPLACE_ERROR rc=$rc" >&2; [ -s /tmp/replace.out ] && cat /tmp/replace.out >&2; [ -s /tmp/status.out ] && cat /tmp/status.out >&2; sync; systemctl --no-block poweroff || poweroff -f; fi' EXIT
/usr/bin/loam-boot disk-replace --role primary --serial {new_serial} --json >/tmp/replace.out 2>&1
REPL_JSON="$(cat /tmp/replace.out)"
/usr/bin/loam-boot status --json >/tmp/status.out 2>&1
STATUS_JSON="$(cat /tmp/status.out)"
POOL_HEALTH="$(zpool get -Hp -o value health rpool)"
printf '\nLOAM_REPORT_BEGIN\n{{"ok":true,"mode":"m3-e3c-replace","pool_health":"%s","replace":%s,"status":%s}}\nLOAM_REPORT_END\n' \
  "$POOL_HEALTH" "$REPL_JSON" "$STATUS_JSON"
sync
systemctl --no-block poweroff || poweroff -f
"#
    );
    write_new_scratch_file(&dir.join("run.sh"), script.as_bytes())?;
    Ok(dir)
}

fn evaluate_e3_run(
    profile: &str,
    backend: StoreBackend,
    run: &crate::m3_qemu::M3VmRunResult,
) -> M3E3ProfileResult {
    let clean_vm_exit = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_poweroff
        && !run.qmp_guest_reset
        && !run.qmp_watchdog_fired;
    let rep = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("m3-e3-stress"))
        .cloned();
    let guest_ok = rep
        .as_ref()
        .and_then(|r| r.get("ok"))
        .and_then(|v| v.as_bool())
        == Some(true);
    let passed = clean_vm_exit && guest_ok;
    let detail = match &rep {
        Some(r) => format!(
            "clean_exit={clean_vm_exit}(to={} rc={:?} wdt={} rst={}) ok={guest_ok} arc_ratio={:.2} wka_mib={} wkb_cycles={} wkb_gc={} cold={} p95={:.1}ms max={:.1}ms oom={} wkd_ok={}/{} errs={:?}",
            run.timed_out,
            run.exit_code,
            run.qmp_watchdog_fired,
            run.qmp_guest_reset,
            r.get("arc_peak_ratio")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0),
            r.get("wka_synced_mib")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            r.get("wkb_cycles").and_then(|v| v.as_u64()).unwrap_or(0),
            r.get("wkb_gc_runs").and_then(|v| v.as_u64()).unwrap_or(0),
            r.get("wkb_cold_read_passes")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            r.get("wkb_p95_ms").and_then(|v| v.as_f64()).unwrap_or(0.0),
            r.get("wkb_max_ms").and_then(|v| v.as_f64()).unwrap_or(0.0),
            r.get("wkc_hog_result")
                .and_then(|v| v.as_str())
                .unwrap_or("-"),
            r.get("wkd_probe_ok").and_then(|v| v.as_u64()).unwrap_or(0),
            r.get("wkd_probe_failed")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            r.get("errors"),
        ),
        None => {
            let tail: String = run
                .serial_stdout
                .chars()
                .rev()
                .take(800)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            format!(
                "missing m3-e3-stress report (to={} rc={:?} wdt={} rst={} tail={tail:?})",
                run.timed_out, run.exit_code, run.qmp_watchdog_fired, run.qmp_guest_reset
            )
        }
    };
    M3E3ProfileResult {
        profile: profile.to_string(),
        backend: backend.as_str().to_string(),
        passed,
        clean_vm_exit,
        qmp_watchdog_fired: run.qmp_watchdog_fired,
        qmp_guest_reset: run.qmp_guest_reset,
        elapsed_ms: run.elapsed_ms,
        detail,
        guest_report: rep,
    }
}

fn evaluate_disk_replace_run(
    backend: StoreBackend,
    run: &crate::m3_qemu::M3VmRunResult,
) -> M3E3ProfileResult {
    let clean_vm_exit = !run.timed_out
        && run.exit_code == Some(0)
        && run.qmp_connected
        && run.qmp_guest_poweroff
        && !run.qmp_guest_reset
        && !run.qmp_watchdog_fired;
    let rep = run
        .reports
        .iter()
        .find(|r| r.get("mode").and_then(|v| v.as_str()) == Some("m3-e3c-replace"))
        .cloned();
    let ok = rep.as_ref().is_some_and(|r| {
        r.get("pool_health").and_then(|v| v.as_str()) == Some("ONLINE")
            && r.pointer("/replace/ok").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/ok").and_then(|v| v.as_bool()) == Some(true)
            && r.pointer("/status/esp_audit/esp_degraded")
                .and_then(|v| v.as_bool())
                == Some(false)
            && r.pointer("/status/esp_audit/esp_divergent")
                .and_then(|v| v.as_bool())
                == Some(false)
    });
    M3E3ProfileResult {
        profile: "e3c_disk_replace".to_string(),
        backend: backend.as_str().to_string(),
        passed: clean_vm_exit && ok,
        clean_vm_exit,
        qmp_watchdog_fired: run.qmp_watchdog_fired,
        qmp_guest_reset: run.qmp_guest_reset,
        elapsed_ms: run.elapsed_ms,
        detail: format!("clean_exit={clean_vm_exit} ok={ok} rep={rep:?}"),
        guest_report: rep,
    }
}
