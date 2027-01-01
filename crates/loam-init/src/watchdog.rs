//! Driver+identity-pinned hardware watchdog arming and clean `nowayout=1`
//! `O_CLOEXEC` handoff to PID 1 (`M3_SPEC.md` §5.1).

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::disk::WatchdogSpec;
use loam_core::manifests::{
    ActiveWatchdogContext, render_watchdog_system_conf, resolve_watchdog_sysfs_dir,
};
use loam_core::seed::sha256_hex;
use loam_core::systemd::resolve_modules_dep_order;
use rustix::fs::{FileType, Mode, OFlags, fstat, major, minor, open};
use rustix::io::write;

use crate::sys;

const WATCHDOG_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct ArmedWatchdog {
    fd: OwnedFd,
    pub context: ActiveWatchdogContext,
    pub conf_text: String,
}

impl ArmedWatchdog {
    /// Sends one final non-magic keepalive byte (`b"1"`, never `'V'`) and closes
    /// the watchdog descriptor right before `execve("/sbin/init")` so `nowayout=1`
    /// keeps the hardware watchdog armed while PID 1 acquires exclusive open cleanly.
    pub(crate) fn handoff_to_pid1(self) -> Result<()> {
        let _ =
            write(self.fd.as_fd(), b"1").context("final watchdog keepalive before switch_root")?;
        drop(self.fd);
        Ok(())
    }
}

/// Loads `spec.driver` with `nowayout=1` and pinned initrd timeout, scans
/// `/sys/class/watchdog/watchdog*` requiring **exactly one** device matching
/// `spec.identity` (never hardcoding `/dev/watchdog0`), verifies character-device
/// `(major, minor)`, arms it with a keepalive ping, and builds the matching
/// `10-loam-watchdog.conf` payload.
pub(crate) fn arm_pinned_watchdog(spec: &WatchdogSpec) -> Result<ArmedWatchdog> {
    load_watchdog_driver_with_deps(spec)?;

    let sys_root = Path::new("/sys/class/watchdog");
    let deadline = Instant::now() + WATCHDOG_WAIT_TIMEOUT;
    let resolved = loop {
        match resolve_watchdog_sysfs_dir(sys_root, &spec.identity) {
            Ok(dev) if Path::new(&dev.dev_path).exists() => break dev,
            Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            res => break res?,
        }
    };

    let fd = open(
        Path::new(&resolved.dev_path),
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| {
        format!(
            "opening watchdog {} with O_RDWR|O_CLOEXEC",
            resolved.dev_path
        )
    })?;

    let st = fstat(fd.as_fd()).with_context(|| format!("fstat watchdog {}", resolved.dev_path))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice,
        "watchdog {} is not a character device",
        resolved.dev_path
    );
    ensure!(
        major(st.st_rdev) == resolved.major && minor(st.st_rdev) == resolved.minor,
        "watchdog {} rdev {}:{} != sysfs {}:{}",
        resolved.dev_path,
        major(st.st_rdev),
        minor(st.st_rdev),
        resolved.major,
        resolved.minor
    );

    // Non-magic keepalive byte (`'1'`, never `'V'`) arms the watchdog safely under
    // `#![forbid(unsafe_code)]`.
    write(fd.as_fd(), b"1")
        .with_context(|| format!("writing initial keepalive to {}", resolved.dev_path))?;

    let dev_sys = sys_root.join(&resolved.sysfs_name);
    let nowayout = fs::read_to_string(dev_sys.join("nowayout"))
        .with_context(|| format!("reading {}/nowayout", dev_sys.display()))?;
    ensure!(
        nowayout.trim() == "1",
        "watchdog {} nowayout='{}', expected '1'",
        resolved.dev_path,
        nowayout.trim()
    );
    let state = fs::read_to_string(dev_sys.join("state"))
        .with_context(|| format!("reading {}/state", dev_sys.display()))?;
    ensure!(
        state.trim() == "active",
        "watchdog {} state='{}', expected 'active'",
        resolved.dev_path,
        state.trim()
    );
    let timeout_raw = fs::read_to_string(dev_sys.join("timeout"))
        .with_context(|| format!("reading {}/timeout", dev_sys.display()))?;
    let observed_timeout: u32 = timeout_raw
        .trim()
        .parse()
        .with_context(|| format!("parsing watchdog timeout '{}'", timeout_raw.trim()))?;
    ensure!(
        observed_timeout == spec.initrd_timeout_secs,
        "watchdog {} initrd timeout {observed_timeout}s != configured {}s",
        resolved.dev_path,
        spec.initrd_timeout_secs
    );

    let conf_text = render_watchdog_system_conf(&resolved.dev_path, spec.runtime_timeout_secs);
    let system_conf_sha256 = sha256_hex(conf_text.as_bytes());

    let context = ActiveWatchdogContext {
        driver: spec.driver.clone(),
        identity: resolved.identity,
        dev_path: resolved.dev_path,
        major: resolved.major,
        minor: resolved.minor,
        runtime_timeout_secs: spec.runtime_timeout_secs,
        system_conf_sha256,
    };

    Ok(ArmedWatchdog {
        fd,
        context,
        conf_text,
    })
}

fn load_watchdog_driver_with_deps(spec: &WatchdogSpec) -> Result<()> {
    let params = match spec.driver.as_str() {
        "i6300esb" | "iTCO_wdt" => format!("heartbeat={} nowayout=1", spec.initrd_timeout_secs),
        "softdog" => format!(
            "soft_margin={} soft_noboot=0 nowayout=1",
            spec.initrd_timeout_secs
        ),
        other => bail!("unsupported watchdog driver '{other}'"),
    };

    let dep_text = fs::read_to_string("/usr/lib/modules/modules.dep")
        .context("reading /usr/lib/modules/modules.dep for watchdog driver")?;
    let builtin_text = fs::read_to_string("/usr/lib/modules/modules.builtin")
        .context("reading /usr/lib/modules/modules.builtin for watchdog driver")?;
    let order = resolve_modules_dep_order(&dep_text, &builtin_text, &[spec.driver.as_str()])?;
    let target_canon = spec.driver.replace('-', "_");
    for rel in order {
        let fname = rel.rsplit('/').next().unwrap_or(&rel);
        let canon = sys::canonical_module_stem(fname);
        if canon == target_canon {
            sys::load_single_module_file(fname, &params)?;
        } else {
            sys::load_single_module_file(fname, "")?;
        }
    }
    Ok(())
}
