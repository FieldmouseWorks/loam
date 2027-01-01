//! Suite-gated pure-Rust guest driver for `M3-E3` ZVOL vs. `mdraid1`
//! memory-pressure stress gate (`E3a`, `E3b`, `E3c`, `M3_SPEC.md` §7.1) and
//! test-only orphan object injection for live GC verification.
//!
//! Strictly gated: refuses to execute unless `/run/loam/trust/boot-context.json`
//! carries `trusted_initrd_probe: Some(...)` (which is impossible on production
//! initrds built without `/etc/loam/m2/fault-suite-enabled`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_trial::acquire_store_lock;
use loam_core::durable::read_confined_root_owned_file_under;
use loam_core::manifests::{BOOT_CONTEXT_SCHEMA, BootContext};
use rustix::fs::CWD;
use serde::{Deserialize, Serialize};

use crate::m3_e3_workloads::{
    STORE_RW_REPO, WorkloadBStats, WorkloadCStats, cmd_stdout, run_workload_a, run_workload_b,
    run_workload_c, run_workload_d,
};
use crate::spike0::emit_report;

const TRUST_DIR: &str = "/run/loam/trust";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct M3E3GuestConfig {
    pub profile: String,
    pub backend: String,
    pub duration_secs: u64,
    pub expected_arc_max: u64,
    pub expected_pool_health: String,
    pub wka_target_synced_mib: u64,
    pub wka_working_set_mib: u64,
    pub wkb_min_cycles: u64,
    pub wkb_min_cold_reads: u64,
    pub run_oomd_workload: bool,
    pub oom_slice_memory_high: String,
    pub oom_hog_target_mib: usize,
    pub wkd_min_probes: u64,
}

#[derive(Debug, Serialize)]
struct M3E3GuestReport {
    ok: bool,
    mode: &'static str,
    profile: String,
    backend: String,
    pool_health: String,
    zfs_arc_max: u64,
    arc_peak_bytes: u64,
    arc_peak_ratio: f64,
    wka_synced_mib: u64,
    wkb_cycles: u64,
    wkb_gc_runs: u64,
    wkb_cold_read_passes: u64,
    wkb_p95_ms: f64,
    wkb_max_ms: f64,
    wkb_enospc_errors: u64,
    wkb_io_errors: u64,
    wkc_ran: bool,
    wkc_psi_some_avg10: f64,
    wkc_oomd_journal_attributed: bool,
    wkc_hog_result: String,
    wkc_m1_probe_active: bool,
    wkc_journald_active: bool,
    wkd_probe_ok: u64,
    wkd_probe_failed: u64,
    hung_tasks: u64,
    lockups: u64,
    dmesg_io_errors: u64,
    unfinished_ops: u64,
    dmesg_hits: Vec<String>,
    errors: Vec<String>,
    elapsed_secs: f64,
}

fn require_suite_gated_boot_context() -> Result<BootContext> {
    let raw =
        read_confined_root_owned_file_under(Path::new(TRUST_DIR), Path::new("boot-context.json"))
            .context("reading /run/loam/trust/boot-context.json")?;
    let ctx: BootContext = serde_json::from_slice(&raw)?;
    ensure!(
        ctx.schema == BOOT_CONTEXT_SCHEMA && ctx.trusted_initrd_probe.is_some(),
        "refusing test helper invocation outside suite-gated boot"
    );
    Ok(ctx)
}

/// Entrypoint for suite-gated non-PID-1 helper subcommands (`--m3-e3-run`,
/// `--m3-e3-oom-hog`, `--m3-inject-orphan`).
pub(crate) fn maybe_run_suite_helper(args: &[String]) -> Option<i32> {
    let cmd = args.first().map(String::as_str)?;
    if !matches!(
        cmd,
        "--m3-e3-run" | "--m3-e3-oom-hog" | "--m3-inject-orphan"
    ) {
        return None;
    }
    if let Err(e) = require_suite_gated_boot_context() {
        eprintln!("loam-init helper rejected: {e:#}");
        return Some(1);
    }
    let res = match cmd {
        "--m3-e3-run" => {
            let Some(cfg_path) = args.get(1) else {
                eprintln!("--m3-e3-run requires <config.json>");
                return Some(2);
            };
            run_e3_stress_suite(Path::new(cfg_path))
        }
        "--m3-e3-oom-hog" => {
            let target_mib = args
                .get(1)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(256);
            let high_mib = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(64);
            run_oom_hog(target_mib, high_mib)
        }
        "--m3-inject-orphan" => {
            let size = args
                .get(1)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(64 * 1024);
            run_inject_orphan(size)
        }
        _ => unreachable!(),
    };
    match res {
        Ok(()) => Some(0),
        Err(e) => {
            eprintln!("loam-init helper error: {e:#}");
            Some(1)
        }
    }
}

fn run_inject_orphan(size_bytes: usize) -> Result<()> {
    let _lock = acquire_store_lock(Duration::from_secs(15))?;
    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, STORE_RW_REPO)?;
    repo.require_verity()?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))?;
    let mut data = vec![0u8; size_bytes];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i * 31 + 17) & 0xFF) as u8;
    }
    let id = repo.ensure_object(&data)?;
    repo.sync()?;
    println!("{}", id.to_hex());
    Ok(())
}

fn collect_usr_lib_thrash_files(max_files: usize) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![std::path::PathBuf::from("/usr/lib")];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let p = entry.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() && entry.metadata().is_ok_and(|m| m.len() >= 128 * 1024) {
                files.push(p);
                if files.len() >= max_files {
                    return files;
                }
            }
        }
    }
    files
}

fn run_oom_hog(target_mib: usize, high_mib: usize) -> Result<()> {
    // 1. Pin ~90% of MemoryHigh in dirty anonymous RAM so the cgroup has
    // minimal page-cache headroom while staying strictly bounded below VM RAM.
    let chunk_bytes = 2 * 1024 * 1024;
    let base_mib = high_mib.saturating_sub(4).max(16);
    let max_chunks = target_mib.div_ceil(2).max(base_mib.div_ceil(2) + 8);
    let base_chunks = base_mib.div_ceil(2).min(max_chunks);

    let mut slabs: Vec<Vec<u8>> = Vec::with_capacity(max_chunks);
    for idx in 0..base_chunks {
        let mut buf = vec![0u8; chunk_bytes];
        for off in (0..chunk_bytes).step_by(4096) {
            buf[off] = (idx as u8).wrapping_add((off >> 12) as u8);
        }
        slabs.push(buf);
    }

    // 2. Spawn page-cache thrash threads reading real EROFS /usr/lib files
    // continuously (without fadvise DontNeed) so Linux page cache continually
    // exceeds MemoryHigh, driving real kernel pgscan reclaim and sustained
    // cgroup memory.pressure > 50% until systemd-oomd kills this service.
    let thrash_files = Arc::new(collect_usr_lib_thrash_files(256));
    for tid in 0..2usize {
        let files = Arc::clone(&thrash_files);
        thread::spawn(move || {
            let mut buf = vec![0u8; 256 * 1024];
            let mut idx = tid;
            loop {
                if files.is_empty() {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let p = &files[idx % files.len()];
                if let Ok(mut f) = fs::File::open(p) {
                    while std::io::Read::read(&mut f, &mut buf).unwrap_or(0) > 0 {}
                }
                idx = idx.wrapping_add(1);
            }
        });
    }

    // 3. Continue allocating anonymous chunks above MemoryHigh to sustain
    // direct reclaim & mem_cgroup_handle_over_high throttling until killed.
    for idx in base_chunks..max_chunks {
        let mut buf = vec![0u8; chunk_bytes];
        for off in (0..chunk_bytes).step_by(4096) {
            buf[off] = (idx as u8).wrapping_add((off >> 12) as u8);
        }
        slabs.push(buf);
        thread::sleep(Duration::from_millis(250));
    }

    let mut iter: u8 = 1;
    loop {
        for slab in &mut slabs {
            for off in (0..slab.len()).step_by(4096) {
                slab[off] = slab[off].wrapping_add(iter);
            }
        }
        iter = iter.wrapping_add(1);
        thread::sleep(Duration::from_millis(50));
    }
}

fn run_e3_stress_suite(cfg_path: &Path) -> Result<()> {
    let start = Instant::now();
    let raw = fs::read(cfg_path).with_context(|| format!("reading {}", cfg_path.display()))?;
    let cfg: M3E3GuestConfig = serde_json::from_slice(&raw)?;

    let mut errors = Vec::new();
    let (pool_health, zfs_arc_max) = prepare_e3_guest_environment(&cfg, &mut errors)?;

    let end_time = Instant::now() + Duration::from_secs(cfg.duration_secs);
    let hard_cap = end_time + Duration::from_secs(60);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let unfinished_ops = Arc::new(AtomicU64::new(0));
    let arc_peak = Arc::new(AtomicU64::new(read_zfs_arc_size_bytes().unwrap_or(0)));
    let wka_synced_bytes = Arc::new(AtomicU64::new(0));

    let (wkb, wkc, wkd_ok, wkd_failed) = execute_concurrent_e3_workloads(
        &cfg,
        end_time,
        hard_cap,
        &stop_flag,
        &arc_peak,
        &wka_synced_bytes,
        &unfinished_ops,
        &mut errors,
    );

    let _ = fs::remove_dir_all("/data/scratch/e3-wka");
    let _ = Command::new("/usr/bin/loam-boot")
        .args(["gc", "--json"])
        .status();

    let report = assemble_e3_report(
        cfg,
        &pool_health,
        zfs_arc_max,
        arc_peak.load(Ordering::Relaxed),
        wka_synced_bytes.load(Ordering::Relaxed) / (1024 * 1024),
        wkb,
        wkc,
        wkd_ok,
        wkd_failed,
        unfinished_ops.load(Ordering::Relaxed),
        errors,
        start.elapsed().as_secs_f64(),
    )?;
    emit_report(&report);
    Ok(())
}

fn prepare_e3_guest_environment(
    cfg: &M3E3GuestConfig,
    errors: &mut Vec<String>,
) -> Result<(String, u64)> {
    fs::write("/proc/sys/kernel/hung_task_timeout_secs", b"30\n")
        .context("setting kernel.hung_task_timeout_secs=30")?;
    let hung_val = fs::read_to_string("/proc/sys/kernel/hung_task_timeout_secs")?;
    ensure!(
        hung_val.trim() == "30",
        "hung_task_timeout_secs readback '{}' != '30'",
        hung_val.trim()
    );

    if cfg.run_oomd_workload {
        let st = Command::new("/usr/bin/systemctl")
            .args(["start", "systemd-oomd.service"])
            .status()
            .context("starting systemd-oomd.service")?;
        if !st.success() {
            errors.push("failed to start systemd-oomd.service".to_string());
        }
    }

    let pool_health = cmd_stdout(
        "/usr/bin/zpool",
        &["get", "-Hp", "-o", "value", "health", "rpool"],
    )
    .unwrap_or_else(|e| format!("err:{e}"));
    let zfs_arc_max: u64 = fs::read_to_string("/sys/module/zfs/parameters/zfs_arc_max")
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or(0);
    if pool_health.trim() != cfg.expected_pool_health {
        errors.push(format!(
            "pool_health '{}' != expected '{}'",
            pool_health.trim(),
            cfg.expected_pool_health
        ));
    }
    if zfs_arc_max != cfg.expected_arc_max {
        errors.push(format!(
            "zfs_arc_max {} != expected {}",
            zfs_arc_max, cfg.expected_arc_max
        ));
    }
    Ok((pool_health, zfs_arc_max))
}

#[allow(clippy::too_many_arguments)]
fn execute_concurrent_e3_workloads(
    cfg: &M3E3GuestConfig,
    end_time: Instant,
    hard_cap: Instant,
    stop_flag: &Arc<AtomicBool>,
    arc_peak: &Arc<AtomicU64>,
    wka_synced_bytes: &Arc<AtomicU64>,
    unfinished_ops: &Arc<AtomicU64>,
    errors: &mut Vec<String>,
) -> (WorkloadBStats, WorkloadCStats, u64, u64) {
    let arc_peak_t = Arc::clone(arc_peak);
    let stop_arc = Arc::clone(stop_flag);
    let arc_thread = thread::spawn(move || {
        while !stop_arc.load(Ordering::Relaxed) {
            if let Some(sz) = read_zfs_arc_size_bytes() {
                arc_peak_t.fetch_max(sz, Ordering::Relaxed);
            }
            thread::sleep(Duration::from_millis(250));
        }
    });

    let wka_handle = if cfg.wka_target_synced_mib > 0 {
        let synced = Arc::clone(wka_synced_bytes);
        let target_bytes = cfg.wka_target_synced_mib * 1024 * 1024;
        let ws_mib = cfg.wka_working_set_mib;
        let unfin = Arc::clone(unfinished_ops);
        Some(thread::spawn(move || {
            run_workload_a(end_time, hard_cap, target_bytes, ws_mib, synced, unfin)
        }))
    } else {
        None
    };

    let wkb_min_cycles = cfg.wkb_min_cycles;
    let wkb_min_cold = cfg.wkb_min_cold_reads;
    let wkb_handle =
        thread::spawn(move || run_workload_b(end_time, hard_cap, wkb_min_cycles, wkb_min_cold));

    let wkc_handle = if cfg.run_oomd_workload {
        let mem_high = cfg.oom_slice_memory_high.clone();
        let target_mib = cfg.oom_hog_target_mib;
        Some(thread::spawn(move || run_workload_c(&mem_high, target_mib)))
    } else {
        None
    };

    let wkd_min = cfg.wkd_min_probes;
    let wkd_handle = thread::spawn(move || run_workload_d(end_time, wkd_min));

    if let Some(h) = wka_handle {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                unfinished_ops.fetch_add(1, Ordering::Relaxed);
                errors.push(format!("workload_a error: {e:#}"));
            }
            Err(_) => {
                unfinished_ops.fetch_add(1, Ordering::Relaxed);
                errors.push("workload_a panicked".to_string());
            }
        }
    }
    let wkb = match wkb_handle.join() {
        Ok(res) => res,
        Err(_) => {
            unfinished_ops.fetch_add(1, Ordering::Relaxed);
            errors.push("workload_b panicked".to_string());
            WorkloadBStats::default()
        }
    };
    let wkc = if let Some(h) = wkc_handle {
        match h.join() {
            Ok(res) => res,
            Err(_) => {
                unfinished_ops.fetch_add(1, Ordering::Relaxed);
                errors.push("workload_c panicked".to_string());
                WorkloadCStats::default()
            }
        }
    } else {
        WorkloadCStats::default()
    };
    let (wkd_ok, wkd_failed) = match wkd_handle.join() {
        Ok(pair) => pair,
        Err(_) => {
            unfinished_ops.fetch_add(1, Ordering::Relaxed);
            errors.push("workload_d panicked".to_string());
            (0, 1)
        }
    };

    stop_flag.store(true, Ordering::Relaxed);
    let _ = arc_thread.join();
    (wkb, wkc, wkd_ok, wkd_failed)
}

#[allow(clippy::too_many_arguments)]
fn assemble_e3_report(
    cfg: M3E3GuestConfig,
    pool_health: &str,
    zfs_arc_max: u64,
    peak_bytes: u64,
    synced_mib: u64,
    wkb: WorkloadBStats,
    wkc: WorkloadCStats,
    wkd_ok: u64,
    wkd_failed: u64,
    base_unfinished: u64,
    mut errors: Vec<String>,
    elapsed_secs: f64,
) -> Result<M3E3GuestReport> {
    let (hung_tasks, lockups, dmesg_io_errors, dmesg_hits) = scan_dmesg_for_errors()?;
    let peak_ratio = if zfs_arc_max > 0 {
        (peak_bytes as f64) / (zfs_arc_max as f64)
    } else {
        0.0
    };
    let unfin_total = base_unfinished + wkb.unfinished_ops;

    check_e3_thresholds(
        &cfg,
        peak_bytes,
        zfs_arc_max,
        peak_ratio,
        synced_mib,
        &wkb,
        &wkc,
        wkd_ok,
        wkd_failed,
        hung_tasks,
        lockups,
        dmesg_io_errors,
        unfin_total,
        &mut errors,
    );
    errors.extend(wkb.errors);
    errors.extend(wkc.errors);

    Ok(M3E3GuestReport {
        ok: errors.is_empty(),
        mode: "m3-e3-stress",
        profile: cfg.profile,
        backend: cfg.backend,
        pool_health: pool_health.trim().to_string(),
        zfs_arc_max,
        arc_peak_bytes: peak_bytes,
        arc_peak_ratio: peak_ratio,
        wka_synced_mib: synced_mib,
        wkb_cycles: wkb.cycles,
        wkb_gc_runs: wkb.gc_runs,
        wkb_cold_read_passes: wkb.cold_read_passes,
        wkb_p95_ms: wkb.p95_ms,
        wkb_max_ms: wkb.max_ms,
        wkb_enospc_errors: wkb.enospc_errors,
        wkb_io_errors: wkb.io_errors,
        wkc_ran: cfg.run_oomd_workload,
        wkc_psi_some_avg10: wkc.psi_some_avg10,
        wkc_oomd_journal_attributed: wkc.oomd_journal_attributed,
        wkc_hog_result: wkc.hog_result,
        wkc_m1_probe_active: wkc.m1_probe_active,
        wkc_journald_active: wkc.journald_active,
        wkd_probe_ok: wkd_ok,
        wkd_probe_failed: wkd_failed,
        hung_tasks,
        lockups,
        dmesg_io_errors,
        unfinished_ops: unfin_total,
        dmesg_hits,
        errors,
        elapsed_secs,
    })
}

#[allow(clippy::too_many_arguments)]
fn check_e3_thresholds(
    cfg: &M3E3GuestConfig,
    peak_bytes: u64,
    zfs_arc_max: u64,
    peak_ratio: f64,
    synced_mib: u64,
    wkb: &WorkloadBStats,
    wkc: &WorkloadCStats,
    wkd_ok: u64,
    wkd_failed: u64,
    hung_tasks: u64,
    lockups: u64,
    dmesg_io_errors: u64,
    unfin_total: u64,
    errors: &mut Vec<String>,
) {
    if cfg.wka_target_synced_mib > 0 {
        if synced_mib < cfg.wka_target_synced_mib {
            errors.push(format!(
                "wka synced {synced_mib} MiB < target {} MiB",
                cfg.wka_target_synced_mib
            ));
        }
        if peak_ratio < 0.80 {
            errors.push(format!(
                "ARC peak ratio {peak_ratio:.3} ({peak_bytes}/{zfs_arc_max}) < 0.80"
            ));
        }
    }
    if wkb.cycles < cfg.wkb_min_cycles {
        errors.push(format!(
            "wkb cycles {} < min {}",
            wkb.cycles, cfg.wkb_min_cycles
        ));
    }
    if wkb.cold_read_passes < cfg.wkb_min_cold_reads {
        errors.push(format!(
            "wkb cold_read_passes {} < min {}",
            wkb.cold_read_passes, cfg.wkb_min_cold_reads
        ));
    }
    if wkb.io_errors > 0 || wkb.enospc_errors > 0 {
        errors.push(format!(
            "wkb errors: io={} enospc={}",
            wkb.io_errors, wkb.enospc_errors
        ));
    }
    if wkb.p95_ms >= 5000.0 || wkb.max_ms >= 15000.0 {
        errors.push(format!(
            "wkb latency threshold exceeded: p95={:.1}ms max={:.1}ms",
            wkb.p95_ms, wkb.max_ms
        ));
    }
    if cfg.run_oomd_workload {
        if wkc.psi_some_avg10 <= 0.0 {
            errors.push(format!(
                "wkc memory.pressure some avg10 {} <= 0",
                wkc.psi_some_avg10
            ));
        }
        if !wkc.oomd_journal_attributed {
            errors.push("wkc systemd-oomd journal event missing hog attribution".to_string());
        }
        if wkc.hog_result != "oom-kill" {
            errors.push(format!("wkc hog Result='{}' != 'oom-kill'", wkc.hog_result));
        }
        if !wkc.m1_probe_active || !wkc.journald_active {
            errors.push(format!(
                "wkc unrelated service died (m1-probe={}, journald={})",
                wkc.m1_probe_active, wkc.journald_active
            ));
        }
    }
    if wkd_ok < cfg.wkd_min_probes || wkd_failed > 0 {
        errors.push(format!(
            "wkd liveness failed: ok={wkd_ok} (min {}) failed={wkd_failed}",
            cfg.wkd_min_probes
        ));
    }
    if hung_tasks > 0 || lockups > 0 || dmesg_io_errors > 0 || unfin_total > 0 {
        errors.push(format!(
            "kernel/unfinished errors: hung={hung_tasks} lockups={lockups} io={dmesg_io_errors} unfin={unfin_total}"
        ));
    }
}

fn read_zfs_arc_size_bytes() -> Option<u64> {
    let txt = fs::read_to_string("/proc/spl/kstat/zfs/arcstats").ok()?;
    for line in txt.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("size") {
            let _type = parts.next();
            return parts.next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

fn scan_dmesg_for_errors() -> Result<(u64, u64, u64, Vec<String>)> {
    let out = cmd_stdout("/usr/bin/dmesg", &["--color=never"])?;
    let mut hung = 0u64;
    let mut lockups = 0u64;
    let mut io_errs = 0u64;
    let mut hits = Vec::new();
    for line in out.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("blocked for more than") || lower.contains("hung_task") {
            hung += 1;
            hits.push(line.to_string());
        } else if lower.contains("soft lockup")
            || lower.contains("hard lockup")
            || lower.contains("self-detected stall")
        {
            lockups += 1;
            hits.push(line.to_string());
        } else if line.contains("EXT4-fs error")
            || line.contains("JBD2:")
            || (lower.contains("fs-verity: ") && lower.contains("corrupt"))
            || line.contains("I/O error")
            || lower.contains("kernel panic")
        {
            io_errs += 1;
            hits.push(line.to_string());
        }
    }
    hits.truncate(20);
    Ok((hung, lockups, io_errs, hits))
}
