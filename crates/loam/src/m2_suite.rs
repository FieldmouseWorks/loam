//! Full Milestone 2 KVM fault-injection harness (`loam test --tier m2`)
//! executing exit criteria `M2-E1` through `M2-E8` (`docs/M2_SPEC.md` §7.2).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::builder::run_qemu_and_parse_json;
use crate::initrd::PackedSingleInitrd;
use crate::m1_suite::CriterionSignoff;
use crate::m2_boot::open_verified_inheritable_fd;
use crate::m2_cases_a::{
    run_m2_e1, run_m2_e2, run_m2_e3, run_m2_e4, verify_m2_e1c_host_plan_and_build,
};
use crate::m2_cases_b::{run_m2_e5, run_m2_e6, run_m2_e7, run_m2_e8};
use crate::m2_seeds::prepare_m2_suite;
use crate::pinned_fd::{
    PinnedTempScratchFile, dup_inheritable, open_readonly_inode_fd, open_readwrite_inode_fd,
};
use crate::scratch::{ensure_confined_dir, open_readonly_scratch_file};

#[derive(Debug, Clone, Serialize)]
pub struct M2CaseOutcome {
    pub criterion: String,
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct M2SuiteReport {
    pub ok: bool,
    pub work_dir: String,
    pub criteria: BTreeMap<String, CriterionSignoff>,
    pub cases: Vec<M2CaseOutcome>,
}

pub(crate) struct RebootTriggerOutcome {
    pub armed_seen: bool,
    pub exited_without_reboot: bool,
    pub qmp_connected: bool,
    pub qmp_guest_reset: bool,
    pub qmp_guest_poweroff: bool,
    pub qmp_events: Vec<String>,
    pub elapsed_ms: u64,
}

/// Runs the full offline Milestone 2 exit-criteria verification suite
/// (`M2-E1`..`M2-E8`) against real signed Seeds, real `ext4 -O verity` storage,
/// and real writable `/persist` ext4 disks across genuine KVM reboots.
pub fn run_m2_fault_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M2SuiteReport> {
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let prep = prepare_m2_suite(manifest_path, lock_path, &scratch_dir, &tmpdir)?;
    // Run host-side M2-E1c plan+build verification BEFORE opening seed-store.ext4
    // read-only for Tier 3 KVM guests so the warm appliance and guests never overlap.
    let host_e1c =
        verify_m2_e1c_host_plan_and_build(&prep, manifest_path, lock_path, &scratch_dir)?;
    let store_ro = open_readonly_scratch_file(&prep.store_disk)?;

    let mut cases = Vec::new();
    cases.extend(run_m2_e1(&prep, &store_ro, host_e1c, &tmpdir)?);
    cases.extend(run_m2_e2(&prep, &store_ro, &tmpdir)?);
    cases.extend(run_m2_e3(&prep, &store_ro, &tmpdir)?);
    cases.extend(run_m2_e4(&prep, &store_ro, &tmpdir)?);
    cases.extend(run_m2_e5(&prep, &store_ro, &tmpdir)?);
    cases.extend(run_m2_e6(&prep, &store_ro, &tmpdir)?);
    cases.extend(run_m2_e7(&prep, &store_ro, manifest_path, &tmpdir)?);
    cases.extend(run_m2_e8(&prep, &store_ro, &tmpdir)?);

    let mut criteria = BTreeMap::new();
    for cid in [
        "M2-E1", "M2-E2", "M2-E3", "M2-E4", "M2-E5", "M2-E6", "M2-E7", "M2-E8",
    ] {
        let group: Vec<&M2CaseOutcome> = cases.iter().filter(|c| c.criterion == cid).collect();
        let pass = group.iter().filter(|c| c.passed).count();
        let total = group.len();
        let failed_ids: Vec<&str> = group
            .iter()
            .filter(|c| !c.passed)
            .map(|c| c.id.as_str())
            .collect();
        let summary = if failed_ids.is_empty() {
            format!("{pass}/{total} sub-cases passed")
        } else {
            format!("{pass}/{total} passed; failed={failed_ids:?}")
        };
        criteria.insert(
            cid.to_string(),
            CriterionSignoff {
                passed: total > 0 && pass == total,
                summary,
            },
        );
    }

    let ok = criteria.values().all(|c| c.passed);
    Ok(M2SuiteReport {
        ok,
        work_dir: prep.run_dir.display().to_string(),
        criteria,
        cases,
    })
}

/// Launches a Tier 3 M2 KVM guest using verified pinned file descriptors (zero
/// pathname reopens) with an explicit timeout and parses its JSON report.
pub(crate) fn run_m2_guest_with_timeout<T: for<'de> Deserialize<'de>>(
    assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_rw: &PinnedTempScratchFile,
    append_extra: &str,
    tmpdir: &Path,
    timeout: Duration,
) -> Result<T> {
    let (cmd, _guards) =
        build_pinned_m2_qemu_cmd(assets, store_ro, persist_rw, append_extra, tmpdir)?;
    run_qemu_and_parse_json(cmd, timeout)
}

pub(crate) fn create_short_exclusive_qmp_dir(tmpdir: &Path) -> Result<PathBuf> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..64 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = tmpdir.join(format!("q-{pid}-{n}"));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("creating QMP dir {}", dir.display()));
            }
        }
    }
    bail!("exhausted attempts creating short QMP socket directory")
}

/// Launches a Tier 3 M2 KVM guest expected to trigger a genuine Linux kernel
/// reboot (`-no-reboot` exits QEMU cleanly after emitting a hypervisor QMP
/// `guest-reset` event, `S6`). Rejects unrelated clean poweroffs (`guest-shutdown`).
pub(crate) fn run_m2_reboot_trigger_guest(
    assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_rw: &PinnedTempScratchFile,
    append_extra: &str,
    tmpdir: &Path,
    timeout: Duration,
) -> Result<RebootTriggerOutcome> {
    struct QmpDirGuard(PathBuf);
    impl Drop for QmpDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    // Keep Unix socket path strictly under Linux UNIX_PATH_MAX (108 bytes).
    let qmp_dir = create_short_exclusive_qmp_dir(tmpdir)?;
    let _qmp_guard = QmpDirGuard(qmp_dir.clone());
    let qmp_sock = qmp_dir.join("s");

    let (mut cmd, _guards) =
        build_pinned_m2_qemu_cmd(assets, store_ro, persist_rw, append_extra, tmpdir)?;
    cmd.args([
        "-qmp",
        &format!("unix:{},server=on,wait=off", qmp_sock.display()),
    ]);
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .context("spawning qemu-system-x86_64 for M2-E4 reboot trigger")?;
    let mut stdout_pipe = child.stdout.take().context("missing qemu stdout")?;
    let mut stderr_pipe = child.stderr.take().context("missing qemu stderr")?;
    let out_thread = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout_pipe.read_to_string(&mut buf);
        buf
    });
    let err_thread = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut buf);
        buf
    });
    let qmp_sock_for_thread = qmp_sock.clone();
    let qmp_read_timeout = timeout + Duration::from_secs(10);
    let qmp_thread =
        thread::spawn(move || collect_qmp_lines(&qmp_sock_for_thread, qmp_read_timeout));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait().context("waiting on reboot-trigger qemu")? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let out = out_thread.join().unwrap_or_default();
            let err = err_thread.join().unwrap_or_default();
            bail!(
                "M2-E4 reboot-trigger KVM guest timed out after {timeout:?}\nstdout:\n{out}\nstderr:\n{err}"
            );
        }
        thread::sleep(Duration::from_millis(25));
    };

    let elapsed_ms = start.elapsed().as_millis() as u64;
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let (qmp_connected, qmp_lines) = qmp_thread.join().unwrap_or((false, Vec::new()));
    let parsed_qmp = parse_qmp_reboot_events(&qmp_lines);
    ensure!(
        status.success(),
        "M2-E4 reboot-trigger KVM guest exited non-zero ({status})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    Ok(RebootTriggerOutcome {
        armed_seen: stdout.contains("LOAM_E4_ARMED"),
        exited_without_reboot: stdout.contains("LOAM_E4_PROBE_EXITED_WITHOUT_REBOOT"),
        qmp_connected,
        qmp_guest_reset: parsed_qmp.saw_guest_reset,
        qmp_guest_poweroff: parsed_qmp.saw_guest_poweroff,
        qmp_events: parsed_qmp.events,
        elapsed_ms,
    })
}

pub(crate) fn collect_qmp_lines(sock_path: &Path, read_timeout: Duration) -> (bool, Vec<String>) {
    let connect_deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match UnixStream::connect(sock_path) {
            Ok(s) => break s,
            Err(_) if Instant::now() < connect_deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return (false, Vec::new()),
        }
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let Ok(mut writer) = stream.try_clone() else {
        return (false, Vec::new());
    };
    let reader = BufReader::new(stream);
    let mut lines = Vec::new();
    let mut caps_sent = false;
    for line in reader.lines() {
        let Ok(l) = line else {
            break;
        };
        if !caps_sent {
            let _ = writer.write_all(b"{\"execute\":\"qmp_capabilities\"}\n");
            let _ = writer.flush();
            caps_sent = true;
        }
        lines.push(l);
    }
    (true, lines)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedQmpReboot {
    pub saw_guest_reset: bool,
    pub saw_guest_poweroff: bool,
    pub saw_watchdog: bool,
    pub events: Vec<String>,
}

/// Parses QEMU QMP JSON event lines to distinguish a genuine guest-initiated
/// reboot (`RESET` or `-no-reboot` `SHUTDOWN` with `reason == "guest-reset"`)
/// from a guest poweroff (`SHUTDOWN` with `reason == "guest-shutdown"`) (`S6`).
pub(crate) fn parse_qmp_reboot_events(lines: &[String]) -> ParsedQmpReboot {
    let mut out = ParsedQmpReboot::default();
    for line in lines {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(ev) = v.get("event").and_then(|x| x.as_str()) else {
            continue;
        };
        let data = v.get("data");
        let guest = data
            .and_then(|d| d.get("guest"))
            .and_then(|g| g.as_bool())
            .unwrap_or(false);
        let reason = data
            .and_then(|d| d.get("reason"))
            .and_then(|r| r.as_str())
            .unwrap_or("");
        out.events.push(format!("{ev}({reason},guest={guest})"));
        if ev == "WATCHDOG" {
            out.saw_watchdog = true;
        }
        if guest && reason == "guest-reset" && (ev == "RESET" || ev == "SHUTDOWN") {
            out.saw_guest_reset = true;
        }
        if ev == "SHUTDOWN" && reason == "guest-shutdown" {
            out.saw_guest_poweroff = true;
        }
    }
    out
}

struct PinnedQemuGuards {
    _vmlinuz: std::os::fd::OwnedFd,
    _initrd: std::os::fd::OwnedFd,
    _store: std::os::fd::OwnedFd,
    _persist_rw_fd: std::os::fd::OwnedFd,
    _persist_rw_file: File,
    _persist_ro_fd: std::os::fd::OwnedFd,
    _persist_ro_file: File,
}

fn build_pinned_m2_qemu_cmd(
    assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_rw: &PinnedTempScratchFile,
    append_extra: &str,
    tmpdir: &Path,
) -> Result<(Command, PinnedQemuGuards)> {
    let vmlinuz_fd =
        open_verified_inheritable_fd(&assets.vmlinuz_path, &assets.vmlinuz_sha256, "vmlinuz")?;
    let initrd_fd =
        open_verified_inheritable_fd(&assets.initrd_path, &assets.initrd_sha256, "initrd")?;
    let store_fd = dup_inheritable(store_ro)?;
    let persist_rw_file = open_readwrite_inode_fd(persist_rw.file()?)?;
    let persist_rw_fd = dup_inheritable(&persist_rw_file)?;
    let persist_ro_file = open_readonly_inode_fd(persist_rw.file()?)?;
    let persist_ro_fd = dup_inheritable(&persist_ro_file)?;

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-smp",
            "2",
            "-m",
            "1024",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
            &format!("/proc/self/fd/{}", vmlinuz_fd.as_raw_fd()),
            "-initrd",
            &format!("/proc/self/fd/{}", initrd_fd.as_raw_fd()),
            "-append",
            &format!("console=ttyS0 panic=-1 quiet {append_extra}"),
            "-add-fd",
            &format!("fd={},set=1", store_fd.as_raw_fd()),
            "-drive",
            "file=/dev/fdset/1,format=raw,if=virtio,readonly=on",
            "-add-fd",
            &format!("fd={},set=2", persist_rw_fd.as_raw_fd()),
            "-add-fd",
            &format!("fd={},set=2", persist_ro_fd.as_raw_fd()),
            "-drive",
            "file=/dev/fdset/2,format=raw,if=virtio,cache=writethrough",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    Ok((
        cmd,
        PinnedQemuGuards {
            _vmlinuz: vmlinuz_fd,
            _initrd: initrd_fd,
            _store: store_fd,
            _persist_rw_fd: persist_rw_fd,
            _persist_rw_file: persist_rw_file,
            _persist_ro_fd: persist_ro_fd,
            _persist_ro_file: persist_ro_file,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qmp_event_parser_accepts_guest_reset_and_rejects_guest_poweroff() {
        let reset_lines = vec![
            r#"{"QMP":{"version":{"qemu":{"major":9}}}}"#.to_string(),
            r#"{"return":{}}"#.to_string(),
            r#"{"timestamp":{"seconds":10},"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}"#.to_string(),
        ];
        let parsed = parse_qmp_reboot_events(&reset_lines);
        assert!(parsed.saw_guest_reset);
        assert!(!parsed.saw_guest_poweroff);

        let reset_event_lines =
            vec![r#"{"event":"RESET","data":{"guest":true,"reason":"guest-reset"}}"#.to_string()];
        let parsed2 = parse_qmp_reboot_events(&reset_event_lines);
        assert!(parsed2.saw_guest_reset);
        assert!(!parsed2.saw_guest_poweroff);

        let poweroff_lines = vec![
            r#"{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}"#.to_string(),
        ];
        let parsed3 = parse_qmp_reboot_events(&poweroff_lines);
        assert!(!parsed3.saw_guest_reset);
        assert!(parsed3.saw_guest_poweroff);

        let empty = parse_qmp_reboot_events(&[]);
        assert!(!empty.saw_guest_reset);
    }
}
