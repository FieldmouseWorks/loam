//! Concurrent workloads A–D for `M3-E3` ZVOL vs. `mdraid1` stress gate
//! (`M3_SPEC.md` §7.1). Invoked exclusively by `m3_e3_guest`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::Sha256HashValue;
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_trial::acquire_store_lock;
use rustix::fs::{Advice, CWD, fadvise, statvfs};

pub(crate) const STORE_RW_REPO: &str = "/run/loam/store-rw/repo";
const STORE_RW_ROOT: &str = "/run/loam/store-rw";

#[derive(Default)]
pub(crate) struct WorkloadBStats {
    pub cycles: u64,
    pub gc_runs: u64,
    pub cold_read_passes: u64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub enospc_errors: u64,
    pub io_errors: u64,
    pub unfinished_ops: u64,
    pub errors: Vec<String>,
}

#[derive(Default)]
pub(crate) struct WorkloadCStats {
    pub psi_some_avg10: f64,
    pub oomd_journal_attributed: bool,
    pub hog_result: String,
    pub m1_probe_active: bool,
    pub journald_active: bool,
    pub errors: Vec<String>,
}

pub(crate) fn run_workload_a(
    end_time: Instant,
    hard_cap: Instant,
    target_bytes: u64,
    working_set_mib: u64,
    synced_bytes: Arc<AtomicU64>,
    unfinished_ops: Arc<AtomicU64>,
) -> Result<()> {
    let dir = Path::new("/data/scratch/e3-wka");
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir)?;

    let workers = if working_set_mib >= 4096 {
        4usize
    } else {
        2usize
    };
    let file_mib = 32u64;
    let total_slots = (working_set_mib / file_mib).max(workers as u64) as usize;
    let slots_per_worker = total_slots.div_ceil(workers).max(1);

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let synced = Arc::clone(&synced_bytes);
        handles.push(thread::spawn(move || -> Result<()> {
            let block_len = 1024 * 1024usize;
            let mut comp_buf = vec![0u8; block_len];
            let mut incomp_buf = vec![0u8; block_len];
            let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ (wid as u64 + 1);
            let mut comp_state: u64 = 0xBF58_476D_1CE4_E5B9 ^ (wid as u64 + 1);
            let mut read_buf = vec![0u8; block_len];
            let mut slot = 0usize;
            let mut written_slots = 0usize;

            loop {
                let now = Instant::now();
                if now >= hard_cap
                    || (now >= end_time && synced.load(Ordering::Relaxed) >= target_bytes)
                {
                    break;
                }
                let path = PathBuf::from(format!("/data/scratch/e3-wka/w{wid}-s{slot}.bin"));
                let compressible = (slot + wid).is_multiple_of(2);
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&path)?;
                for _mb in 0..file_mib {
                    if compressible {
                        // ~2:1 compressible structured + unique payload so ZFS zstd
                        // genuinely exercises compression while still populating compressed ARC.
                        fill_xorshift64(&mut comp_buf[..block_len / 2], &mut comp_state);
                        comp_buf[block_len / 2..].fill(b'L');
                        f.write_all(&comp_buf)?;
                    } else {
                        fill_xorshift64(&mut incomp_buf, &mut state);
                        f.write_all(&incomp_buf)?;
                    }
                }
                f.sync_all()?;
                synced.fetch_add(file_mib * 1024 * 1024, Ordering::Relaxed);
                written_slots = written_slots.max(slot + 1);

                // Read back an existing working-set file to pull blocks into ZFS ARC.
                let read_slot = (slot + written_slots / 2) % written_slots;
                let read_path =
                    PathBuf::from(format!("/data/scratch/e3-wka/w{wid}-s{read_slot}.bin"));
                if let Ok(mut rf) = File::open(&read_path) {
                    while rf.read(&mut read_buf).unwrap_or(0) > 0 {}
                }
                slot = (slot + 1) % slots_per_worker;
            }
            Ok(())
        }));
    }

    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                unfinished_ops.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            Err(_) => {
                unfinished_ops.fetch_add(1, Ordering::Relaxed);
                bail!("workload_a worker thread panicked");
            }
        }
    }
    Ok(())
}

pub(crate) fn run_workload_b(
    end_time: Instant,
    hard_cap: Instant,
    min_cycles: u64,
    min_cold_reads: u64,
) -> WorkloadBStats {
    let mut stats = WorkloadBStats::default();
    let cold_paths = match collect_cold_read_targets() {
        Ok(paths) => paths,
        Err(e) => {
            stats.io_errors += 1;
            stats.errors.push(format!(
                "collecting cold-read targets across products: {e:#}"
            ));
            return stats;
        }
    };
    let stop_cold = Arc::new(AtomicBool::new(false));
    let cold_passes = Arc::new(AtomicU64::new(0));
    let cold_io_errs = Arc::new(AtomicU64::new(0));

    let cold_thread = spawn_cold_read_thread(
        cold_paths,
        hard_cap,
        min_cold_reads,
        Arc::clone(&stop_cold),
        Arc::clone(&cold_passes),
        Arc::clone(&cold_io_errs),
    );

    let mut latencies_ms: Vec<f64> = Vec::new();
    let mut blob = vec![0u8; 8 * 1024 * 1024];
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;

    loop {
        let now = Instant::now();
        if now >= hard_cap || (now >= end_time && stats.cycles >= min_cycles) {
            break;
        }
        if let Ok(vfs) = statvfs(STORE_RW_ROOT) {
            let avail = vfs.f_bavail.saturating_mul(vfs.f_frsize);
            if avail < 64 * 1024 * 1024 {
                if run_gc_sweep(&mut stats.errors) {
                    stats.gc_runs += 1;
                } else {
                    stats.io_errors += 1;
                }
            }
        }

        fill_xorshift64(&mut blob, &mut state);
        let cycle_start = Instant::now();
        let cycle_res = run_single_verity_ingest_cycle(&blob);
        let elapsed_ms = cycle_start.elapsed().as_secs_f64() * 1000.0;

        match cycle_res {
            Ok(()) => {
                latencies_ms.push(elapsed_ms);
                stats.cycles += 1;
            }
            Err(e) => {
                let msg = format!("{e:#}");
                if msg.contains("No space left on device") || msg.contains("ENOSPC") {
                    stats.enospc_errors += 1;
                } else {
                    stats.io_errors += 1;
                }
                stats.errors.push(format!("wkb cycle failed: {msg}"));
            }
        }

        if stats.cycles > 0 && stats.cycles.is_multiple_of(16) {
            if run_gc_sweep(&mut stats.errors) {
                stats.gc_runs += 1;
            } else {
                stats.io_errors += 1;
            }
        }
    }

    stop_cold.store(true, Ordering::Relaxed);
    if cold_thread.join().is_err() {
        stats.unfinished_ops += 1;
    }
    stats.cold_read_passes = cold_passes.load(Ordering::Relaxed);
    stats.io_errors += cold_io_errs.load(Ordering::Relaxed);

    if !latencies_ms.is_empty() {
        latencies_ms.sort_by(|a, b| a.total_cmp(b));
        let p95_idx = ((latencies_ms.len() * 95).div_ceil(100))
            .saturating_sub(1)
            .min(latencies_ms.len() - 1);
        stats.p95_ms = latencies_ms[p95_idx];
        stats.max_ms = *latencies_ms.last().unwrap_or(&0.0);
    }
    stats
}

fn run_single_verity_ingest_cycle(blob: &[u8]) -> Result<()> {
    let _lock = acquire_store_lock(Duration::from_secs(30))?;
    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, STORE_RW_REPO)?;
    repo.require_verity()?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))?;
    let id = repo.ensure_object(blob)?;
    let _ = repo.open_object(&id)?;
    repo.sync()?;
    Ok(())
}

fn spawn_cold_read_thread(
    cold_paths: Vec<PathBuf>,
    hard_cap: Instant,
    min_cold_reads: u64,
    stop_cold: Arc<AtomicBool>,
    cold_passes: Arc<AtomicU64>,
    cold_io_errs: Arc<AtomicU64>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let now = Instant::now();
            if now >= hard_cap
                || (stop_cold.load(Ordering::Relaxed)
                    && cold_passes.load(Ordering::Relaxed) >= min_cold_reads)
            {
                break;
            }
            if cold_paths.is_empty() {
                cold_io_errs.fetch_add(1, Ordering::Relaxed);
                break;
            }
            let mut pass_ok = true;
            for p in &cold_paths {
                match File::open(p) {
                    Ok(mut f) => {
                        // Drop ONLY this file's page-cache pages (never ZFS ARC!)
                        // and fail the pass if cache eviction itself fails (`S11`).
                        if fadvise(f.as_fd(), 0, None, Advice::DontNeed).is_err() {
                            pass_ok = false;
                            break;
                        }
                        loop {
                            match f.read(&mut buf) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(_) => {
                                    pass_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    Err(_) => pass_ok = false,
                }
            }
            if pass_ok {
                cold_passes.fetch_add(1, Ordering::Relaxed);
            } else {
                cold_io_errs.fetch_add(1, Ordering::Relaxed);
            }
        }
    })
}

pub(crate) fn run_workload_c(memory_high: &str, target_mib: usize) -> WorkloadCStats {
    let mut stats = WorkloadCStats::default();
    let slice_unit = "/run/systemd/system/loam-e3-oom.slice";
    let slice_body = format!(
        "[Unit]\n\
         Description=Loam M3-E3 Confined OOMD Test Slice\n\
         \n\
         [Slice]\n\
         MemoryAccounting=yes\n\
         MemoryHigh={memory_high}\n\
         MemorySwapMax=0\n\
         ManagedOOMMemoryPressure=kill\n\
         ManagedOOMMemoryPressureLimit=50%\n"
    );
    if let Err(e) = fs::write(slice_unit, slice_body) {
        stats.errors.push(format!("writing {slice_unit}: {e}"));
        return stats;
    }
    let _ = Command::new("/usr/bin/systemctl")
        .arg("daemon-reload")
        .status();
    let _ = Command::new("/usr/bin/systemctl")
        .args(["reset-failed", "loam-e3-oom-hog.service"])
        .status();

    let high_mib: usize = memory_high
        .trim_end_matches('M')
        .parse::<usize>()
        .unwrap_or(64);
    match Command::new("/usr/bin/systemd-run")
        .args([
            "--unit=loam-e3-oom-hog.service",
            "--slice=loam-e3-oom.slice",
            "--property=MemoryAccounting=yes",
            "--property=ManagedOOMMemoryPressure=kill",
            "--property=ManagedOOMMemoryPressureLimit=50%",
            "--",
            "/run/loam/m3-test-helper",
            "--m3-e3-oom-hog",
            &target_mib.to_string(),
            &high_mib.to_string(),
        ])
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            stats.errors.push(format!(
                "systemd-run hog failed: {}",
                String::from_utf8_lossy(&o.stderr)
            ));
            return stats;
        }
        Err(e) => {
            stats.errors.push(format!("spawning systemd-run hog: {e}"));
            return stats;
        }
    }

    wait_and_collect_oomd_results(&mut stats);
    let _ = Command::new("/usr/bin/systemctl")
        .args(["stop", "loam-e3-oom-hog.service"])
        .status();
    let _ = fs::remove_file(slice_unit);
    stats
}

fn wait_and_collect_oomd_results(stats: &mut WorkloadCStats) {
    let slice_cg = cmd_stdout(
        "/usr/bin/systemctl",
        &["show", "-p", "ControlGroup", "--value", "loam-e3-oom.slice"],
    )
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "/loam.slice/loam-e3.slice/loam-e3-oom.slice".to_string());
    let pressure_path = format!("/sys/fs/cgroup{slice_cg}/memory.pressure");

    let hog_deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < hog_deadline {
        if let Some(avg10) = read_cgroup_psi_some_avg10(&pressure_path)
            && avg10 > stats.psi_some_avg10
        {
            stats.psi_some_avg10 = avg10;
        }
        let state = cmd_stdout(
            "/usr/bin/systemctl",
            &[
                "show",
                "-p",
                "ActiveState",
                "--value",
                "loam-e3-oom-hog.service",
            ],
        )
        .unwrap_or_default();
        let st = state.trim();
        if st == "failed" || st == "inactive" {
            // Allow systemd-oomd / journald a brief flush window to commit the
            // final kill record before querying journalctl.
            thread::sleep(Duration::from_millis(500));
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    stats.hog_result = cmd_stdout(
        "/usr/bin/systemctl",
        &["show", "-p", "Result", "--value", "loam-e3-oom-hog.service"],
    )
    .unwrap_or_default()
    .trim()
    .to_string();

    check_oomd_journal_attribution(stats, &slice_cg, &pressure_path);

    stats.m1_probe_active = Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", "m1-probe.service"])
        .status()
        .is_ok_and(|s| s.success());
    stats.journald_active = Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", "systemd-journald.service"])
        .status()
        .is_ok_and(|s| s.success());
}

fn check_oomd_journal_attribution(stats: &mut WorkloadCStats, slice_cg: &str, pressure_path: &str) {
    let hog_cg = format!("{slice_cg}/loam-e3-oom-hog.service");
    let mut oomd_selected_hog = false;
    let mut oomd_msgs = Vec::new();
    if let Ok(journal) = cmd_stdout(
        "/usr/bin/journalctl",
        &[
            "-b",
            "-u",
            "systemd-oomd.service",
            "-o",
            "json",
            "--no-pager",
        ],
    ) {
        let marked_prefix = format!("Marked {hog_cg} for killing due to memory pressure");
        let killed_prefix = format!("Killed {hog_cg} ");
        for line in journal.lines() {
            if let Some(msg) = parse_journal_message(line) {
                if msg.contains(&marked_prefix) || msg.contains(&killed_prefix) {
                    oomd_selected_hog = true;
                }
                oomd_msgs.push(msg);
            }
        }
    }

    let mut unit_oomd_kill_completed = false;
    let mut unit_msgs = Vec::new();
    if let Ok(journal) = cmd_stdout(
        "/usr/bin/journalctl",
        &[
            "-b",
            "-u",
            "loam-e3-oom-hog.service",
            "-o",
            "json",
            "--no-pager",
        ],
    ) {
        for line in journal.lines() {
            if let Some(msg) = parse_journal_message(line) {
                if msg.contains("loam-e3-oom-hog.service: systemd-oomd killed ") {
                    unit_oomd_kill_completed = true;
                }
                unit_msgs.push(msg);
            }
        }
    }

    stats.oomd_journal_attributed = oomd_selected_hog && unit_oomd_kill_completed;
    if !stats.oomd_journal_attributed {
        let oomd_tail: Vec<String> = oomd_msgs.into_iter().rev().take(6).collect();
        let unit_tail: Vec<String> = unit_msgs.into_iter().rev().take(6).collect();
        let raw_psi = fs::read_to_string(pressure_path).unwrap_or_default();
        stats.errors.push(format!(
            "systemd-oomd attribution incomplete (selected_hog={oomd_selected_hog}, unit_kill_completed={unit_oomd_kill_completed}, hog_cg={hog_cg}): oomd={oomd_tail:?} unit={unit_tail:?} psi={}",
            raw_psi.replace('\n', " | ")
        ));
    }
}

pub(crate) fn run_workload_d(end_time: Instant, min_probes: u64) -> (u64, u64) {
    let probe_exec = fs::read_to_string("/run/loam/probe-exec.txt")
        .unwrap_or_default()
        .trim()
        .to_string();
    let hard_cap = end_time + Duration::from_secs(30);
    let mut ok_count = 0u64;
    let mut fail_count = 0u64;
    loop {
        let now = Instant::now();
        if now >= hard_cap || (now >= end_time && ok_count >= min_probes) {
            break;
        }
        let ok = !probe_exec.is_empty()
            && Command::new(&probe_exec)
                .args([
                    "--query",
                    "/run/m1-probe/probe.sock",
                    "--expect-message-file",
                    "/run/loam/expected-message.txt",
                ])
                .output()
                .is_ok_and(|o| o.status.success());
        if ok {
            ok_count += 1;
        } else {
            fail_count += 1;
        }
        thread::sleep(Duration::from_millis(500));
    }
    (ok_count, fail_count)
}

fn fill_xorshift64(buf: &mut [u8], state: &mut u64) {
    let mut x = *state;
    for chunk in buf.as_chunks_mut::<8>().0 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    *state = x;
}

fn run_gc_sweep(errors: &mut Vec<String>) -> bool {
    match Command::new("/usr/bin/loam-boot")
        .args(["gc", "--json"])
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            errors.push(format!(
                "loam-boot gc failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
            false
        }
        Err(e) => {
            errors.push(format!("spawning loam-boot gc: {e}"));
            false
        }
    }
}

fn parse_journal_message(line: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| {
            v.get("MESSAGE")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
}

/// Collects non-empty cold-read targets from ALL THREE verified product roots
/// (`base` `/usr/bin`, current `apps` mount, and current `config` mount) with
/// separate per-root limits (`S11`).
fn collect_cold_read_targets() -> Result<Vec<PathBuf>> {
    let apps_root = fs::read_link("/run/loam/current/apps")
        .context("resolving /run/loam/current/apps for cold reads")?;
    let config_root = fs::read_link("/run/loam/current/config")
        .context("resolving /run/loam/current/config for cold reads")?;

    let mut targets = Vec::new();
    for (label, root, min_size, limit) in [
        ("base", PathBuf::from("/usr/bin"), 16 * 1024u64, 24usize),
        ("apps", apps_root, 1u64, 16usize),
        ("config", config_root, 1u64, 16usize),
    ] {
        let mut root_files = Vec::new();
        collect_regular_files_bounded(&root, &mut root_files, min_size, limit);
        ensure!(
            !root_files.is_empty(),
            "cold-read target collection found 0 regular files under {label} root '{}'",
            root.display()
        );
        targets.extend(root_files);
    }
    Ok(targets)
}

fn collect_regular_files_bounded(dir: &Path, out: &mut Vec<PathBuf>, min_size: u64, limit: usize) {
    if out.len() >= limit {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_file() && meta.len() >= min_size {
                out.push(p);
            } else if meta.file_type().is_dir() {
                collect_regular_files_bounded(&p, out, min_size, limit);
            }
        }
    }
}

fn read_cgroup_psi_some_avg10(path: &str) -> Option<f64> {
    let txt = fs::read_to_string(path).ok()?;
    for line in txt.lines() {
        if line.starts_with("some ") {
            for tok in line.split_whitespace() {
                if let Some(val) = tok.strip_prefix("avg10=") {
                    return val.parse::<f64>().ok();
                }
            }
        }
    }
    None
}

pub(crate) fn cmd_stdout(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawning {bin}"))?;
    ensure!(
        out.status.success(),
        "{bin} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
