//! SeaBIOS and OVMF UEFI QEMU/KVM launcher for installed two-disk M3 guests
//! (zero `-kernel`/`-initrd`, real GRUB MBR/UEFI boot, `-device i6300esb`,
//! optional interactive GRUB `Loam Rescue` selection, `M3_SPEC.md` §8).

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::{REPORT_BEGIN, REPORT_END};

use crate::m2_suite::{collect_qmp_lines, create_short_exclusive_qmp_dir, parse_qmp_reboot_events};
use crate::scratch::{confine_scratch_file, ensure_confined_dir, write_new_scratch_file};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareMode {
    SeaBios,
    OvmfUefi,
}

impl FirmwareMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SeaBios => "seabios",
            Self::OvmfUefi => "ovmf-uefi",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OvmfFirmware {
    pub code_fd: PathBuf,
    pub vars_template_fd: PathBuf,
}

#[derive(Debug, Clone)]
pub struct M3DiskAttachment {
    pub path: PathBuf,
    pub serial: String,
    pub readonly: bool,
    pub bootindex: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct M3VmOptions {
    pub firmware: FirmwareMode,
    pub disks: Vec<M3DiskAttachment>,
    pub run_dir: PathBuf,
    pub tmpdir: PathBuf,
    pub memory_mib: u32,
    pub smp: u32,
    pub enable_i6300esb: bool,
    pub allow_reboot: bool,
    pub select_rescue_menu: bool,
    pub share_test_dir: Option<PathBuf>,
    pub enable_user_net: bool,
    /// Optional per-connection QEMU SLIRP `guestfwd=tcp:<guest_addr>-cmd:<script>`
    /// forwarder (spawned strictly on real guest-originated TCP connections, never
    /// at QEMU startup, `S13`).
    pub user_net_guestfwd: Option<(String, PathBuf)>,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct M3VmRunResult {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: f64,
    pub serial_stdout: String,
    pub qemu_stderr: String,
    pub reports: Vec<serde_json::Value>,
    pub qmp_connected: bool,
    pub qmp_guest_reset: bool,
    pub qmp_guest_poweroff: bool,
    pub qmp_watchdog_fired: bool,
    pub qmp_events: Vec<String>,
}

/// Discovers OVMF x86_64 code + vars firmware images relative to
/// `qemu-system-x86_64` (`../share/qemu/`) with standard Linux fallbacks.
pub fn discover_ovmf_firmware() -> Result<OvmfFirmware> {
    let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Ok(qemu_path) = resolve_executable_in_path("qemu-system-x86_64")
        && let Ok(canon) = fs::canonicalize(&qemu_path)
        && let Some(prefix) = canon.parent().and_then(Path::parent)
    {
        let share = prefix.join("share/qemu");
        candidates.push((
            share.join("edk2-x86_64-code.fd"),
            share.join("edk2-i386-vars.fd"),
        ));
    }
    candidates.extend([
        (
            PathBuf::from("/usr/share/edk2/x64/OVMF_CODE.4m.fd"),
            PathBuf::from("/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
        ),
        (
            PathBuf::from("/usr/share/edk2/x64/OVMF_CODE.fd"),
            PathBuf::from("/usr/share/edk2/x64/OVMF_VARS.fd"),
        ),
        (
            PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ),
        (
            PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
            PathBuf::from("/usr/share/OVMF/OVMF_VARS.fd"),
        ),
    ]);
    for (code, vars) in candidates {
        if code.is_file() && vars.is_file() {
            return Ok(OvmfFirmware {
                code_fd: code,
                vars_template_fd: vars,
            });
        }
    }
    bail!(
        "unable to locate OVMF firmware (edk2-x86_64-code.fd + edk2-i386-vars.fd or OVMF_CODE/OVMF_VARS)"
    )
}

fn resolve_executable_in_path(bin: &str) -> Result<PathBuf> {
    let path_env = env::var_os("PATH").context("PATH not set")?;
    for dir in env::split_paths(&path_env) {
        let p = dir.join(bin);
        if p.is_file() {
            return Ok(p);
        }
    }
    bail!("executable '{bin}' not found in PATH")
}

fn build_m3_qemu_command(opts: &M3VmOptions, run_dir: &Path, qmp_sock: &Path) -> Result<Command> {
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", &opts.tmpdir).args([
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "host",
        "-m",
        &format!("{}M", opts.memory_mib),
        "-smp",
        &opts.smp.to_string(),
        "-nographic",
        "-nodefaults",
        "-serial",
        "stdio",
        "-qmp",
        &format!("unix:{},server=on,wait=off", qmp_sock.display()),
    ]);
    if opts.enable_user_net || opts.user_net_guestfwd.is_some() {
        let netdev = match &opts.user_net_guestfwd {
            Some((guest_addr, cmd_path)) => {
                let confined_cmd = confine_scratch_file(cmd_path)?;
                let escaped_cmd = format_qemu_guestfwd_cmd(&confined_cmd)?;
                format!("user,id=net0,restrict=on,guestfwd=tcp:{guest_addr}-cmd:{escaped_cmd}")
            }
            None => "user,id=net0,restrict=on".to_string(),
        };
        cmd.args(["-netdev", &netdev, "-device", "virtio-net-pci,netdev=net0"]);
    } else {
        cmd.args(["-nic", "none"]);
    }
    if let Some(share_dir) = &opts.share_test_dir {
        let confined_share = ensure_confined_dir(share_dir)?;
        cmd.arg("-fsdev")
            .arg(format!(
                "local,id=loam_test_fs,path={},security_model=none,readonly=on",
                confined_share.display()
            ))
            .arg("-device")
            .arg("virtio-9p-pci,fsdev=loam_test_fs,mount_tag=loam_test");
    }
    if !opts.allow_reboot {
        cmd.arg("-no-reboot");
    }
    if opts.enable_i6300esb {
        cmd.args(["-device", "i6300esb", "-action", "watchdog=reset"]);
    }

    if opts.firmware == FirmwareMode::OvmfUefi {
        let ovmf = discover_ovmf_firmware()?;
        let vars_bytes = fs::read(&ovmf.vars_template_fd).with_context(|| {
            format!(
                "reading OVMF VARS template {}",
                ovmf.vars_template_fd.display()
            )
        })?;
        let vars_copy = write_new_scratch_file(&run_dir.join("ovmf-vars.fd"), &vars_bytes)?;
        cmd.arg("-drive")
            .arg(format!(
                "if=pflash,format=raw,readonly=on,file={}",
                ovmf.code_fd.display()
            ))
            .arg("-drive")
            .arg(format!("if=pflash,format=raw,file={}", vars_copy.display()));
    }

    for (idx, disk) in opts.disks.iter().enumerate() {
        let confined = confine_scratch_file(&disk.path)?;
        let id = format!("disk{idx}");
        let ro = if disk.readonly { "on" } else { "off" };
        let mut dev_arg = format!("virtio-blk-pci,drive={id},serial={}", disk.serial);
        if let Some(bi) = disk.bootindex {
            dev_arg.push_str(&format!(",bootindex={bi}"));
        }
        cmd.arg("-drive")
            .arg(format!(
                "id={id},file={},format=raw,if=none,readonly={ro}",
                confined.display()
            ))
            .arg("-device")
            .arg(dev_arg);
    }

    cmd.stdin(if opts.select_rescue_menu {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    Ok(cmd)
}

/// Boots installed raw disks directly through real SeaBIOS or OVMF UEFI + GRUB
/// (strictly zero `-kernel` / `-initrd`), optionally selecting `Loam Rescue`
/// over the live GRUB serial console, and extracts all `LOAM_REPORT_BEGIN`
/// JSON reports.
pub fn run_m3_installed_vm(opts: &M3VmOptions) -> Result<M3VmRunResult> {
    ensure!(
        !opts.disks.is_empty(),
        "installed M3 VM requires at least one attached disk"
    );
    let run_dir = ensure_confined_dir(&opts.run_dir)?;
    let start = Instant::now();

    struct QmpDirGuard(PathBuf);
    impl Drop for QmpDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let qmp_dir = create_short_exclusive_qmp_dir(&opts.tmpdir)?;
    let _qmp_guard = QmpDirGuard(qmp_dir.clone());
    let qmp_sock = qmp_dir.join("s");

    let mut cmd = build_m3_qemu_command(opts, &run_dir, &qmp_sock)?;

    let mut child = cmd
        .spawn()
        .context("spawning installed M3 QEMU/KVM guest (requires /dev/kvm)")?;
    let mut stdout_pipe = child.stdout.take().context("missing qemu stdout")?;
    let mut stderr_pipe = child.stderr.take().context("missing qemu stderr")?;
    let stdin_opt = child.stdin.take();
    let qmp_sock_for_thread = qmp_sock.clone();
    let qmp_read_timeout = opts.timeout + Duration::from_secs(10);
    let qmp_thread =
        thread::spawn(move || collect_qmp_lines(&qmp_sock_for_thread, qmp_read_timeout));

    let serial_buf = Arc::new(Mutex::new(String::new()));
    let serial_buf_reader = Arc::clone(&serial_buf);
    let select_rescue = opts.select_rescue_menu;

    let stdout_thread = thread::spawn(move || {
        let mut stdin = stdin_opt;
        let mut rescue_sent = false;
        let mut chunk = [0u8; 4096];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&chunk[..n]);
                    let mut guard = serial_buf_reader.lock().expect("serial mutex");
                    guard.push_str(&text);
                    if select_rescue
                        && !rescue_sent
                        && guard.contains("Loam Rescue")
                        && let Some(ref mut w) = stdin
                    {
                        // Wait briefly for GRUB's menu draw to settle, send single-byte
                        // Ctrl-N (`0x0e`) to highlight entry 1 (Loam Rescue), then Enter.
                        thread::sleep(Duration::from_millis(150));
                        let _ = w.write_all(b"\x0e");
                        let _ = w.flush();
                        thread::sleep(Duration::from_millis(150));
                        let _ = w.write_all(b"\r");
                        let _ = w.flush();
                        rescue_sent = true;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let stderr_thread = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut buf);
        buf
    });

    let deadline = Instant::now() + opts.timeout;
    let mut timed_out = false;
    let exit_code = loop {
        if let Some(status) = child.try_wait()? {
            break status.code();
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(25));
    };

    let _ = stdout_thread.join();
    let qemu_stderr = stderr_thread.join().unwrap_or_default();
    let (qmp_connected, qmp_lines) = qmp_thread.join().unwrap_or((false, Vec::new()));
    let parsed_qmp = parse_qmp_reboot_events(&qmp_lines);
    let serial_stdout = serial_buf.lock().expect("serial mutex").clone();
    let _ = fs::write(run_dir.join("serial.log"), serial_stdout.as_bytes());
    let _ = fs::write(run_dir.join("qemu.stderr"), qemu_stderr.as_bytes());
    let reports = extract_all_reports(&serial_stdout);

    Ok(M3VmRunResult {
        exit_code,
        timed_out,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        serial_stdout,
        qemu_stderr,
        reports,
        qmp_connected,
        qmp_guest_reset: parsed_qmp.saw_guest_reset,
        qmp_guest_poweroff: parsed_qmp.saw_guest_poweroff,
        qmp_watchdog_fired: parsed_qmp.saw_watchdog,
        qmp_events: parsed_qmp.events,
    })
}

pub fn extract_all_reports(stdout: &str) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut cursor = stdout;
    while let Some(begin) = cursor.find(REPORT_BEGIN) {
        let after = &cursor[begin + REPORT_BEGIN.len()..];
        let Some(end) = after.find(REPORT_END) else {
            break;
        };
        let body = after[..end].trim();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
            out.push(val);
        }
        cursor = &after[end + REPORT_END.len()..];
    }
    out
}

/// Formats a confined helper script path as a single POSIX/GLib-quoted argument
/// for QEMU `-netdev user,...,guestfwd=tcp:<addr>-cmd:<cmd>` (escaping commas as
/// `,,` for QEMU's `-netdev` option parser and apostrophes via POSIX single
/// quotes so spaces/apostrophes never split or break execution, `R3-3`).
fn format_qemu_guestfwd_cmd(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("non-UTF8 guestfwd helper path {}", path.display()))?;
    ensure!(
        !s.is_empty() && !s.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r')),
        "unsafe control characters in guestfwd helper path {:?}",
        path
    );
    let posix_quoted = format!("'{}'", s.replace('\'', "'\\''"));
    Ok(posix_quoted.replace(',', ",,"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guestfwd_cmd_formatter_quotes_spaces_apostrophes_and_commas() {
        let p = Path::new("/data/scratch/loam-m1/dir's, space/guestfwd-peer.sh");
        let formatted = format_qemu_guestfwd_cmd(p).unwrap();
        assert_eq!(
            formatted,
            "'/data/scratch/loam-m1/dir'\\''s,, space/guestfwd-peer.sh'"
        );
        assert!(format_qemu_guestfwd_cmd(Path::new("/tmp/bad\npath")).is_err());
    }
}
