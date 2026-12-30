//! `O_PATH`-pinned, crash-safe `user@<uid>.service` configuration
//! fingerprinting and `daemon-reexec` reconciliation (`M2_SPEC.md` §6.4,
//! `M2-E6`, `R3-13`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::durable::{
    open_confined_dir_under, read_confined_file_checked, write_atomic_durable_under,
};
use loam_core::etc_reconcile::ManagedEtcInventory;
use loam_core::jcs::to_jcs_bytes;
use loam_core::seed::sha256_hex;
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, fsync, openat, readlinkat, statat,
    unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::dbus_systemd::SystemdClient;
use crate::held::non_zero_invocation_id_hex;
use crate::state::{RUN_LOAM_DIR, USER_REEXEC_DIR};

pub const USER_REEXEC_BASELINE_SCHEMA: u32 = 1;
const MAX_ENTRIES_PER_DIR: usize = 4096;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ENVIRON_BYTES: u64 = 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 8;

const SYSTEM_USER_CONF_DIRS: &[&str] = &[
    "/etc/systemd",
    "/run/systemd",
    "/usr/local/lib/systemd",
    "/usr/lib/systemd",
];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserReexecBaseline {
    pub schema: u32,
    pub uid: u32,
    pub main_pid: u32,
    pub invocation_id_hex: String,
    pub exe: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUserManager {
    pub uid: u32,
    pub gid: u32,
    pub main_pid: u32,
    pub invocation_id_hex: String,
    pub exe: String,
    pub user_systemd_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserReexecSummary {
    pub checked_uids: Vec<u32>,
    pub reexeced_uids: Vec<u32>,
    pub skipped_uids: Vec<u32>,
}

pub trait UserManagerReexecDriver {
    fn reexec_and_wait(&mut self, mgr: &ActiveUserManager) -> Result<()>;
}

/// Production driver invoking `systemctl --user daemon-reexec` as `(uid, gid)`
/// and waiting for `/run/user/<uid>/systemd/private` inode rebind + readiness.
pub struct LiveUserReexecDriver {
    pub timeout: Duration,
}

impl UserManagerReexecDriver for LiveUserReexecDriver {
    fn reexec_and_wait(&mut self, mgr: &ActiveUserManager) -> Result<()> {
        let runtime_dir = format!("/run/user/{}", mgr.uid);
        let private_sock = PathBuf::from(&runtime_dir).join("systemd/private");
        let before_ino = lstat_dev_ino(&private_sock);

        let status = Command::new("/usr/bin/systemctl")
            .args(["--user", "daemon-reexec"])
            .uid(mgr.uid)
            .gid(mgr.gid)
            .env_clear()
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={runtime_dir}/bus"),
            )
            .status()
            .with_context(|| {
                format!(
                    "spawning systemctl --user daemon-reexec for uid {}",
                    mgr.uid
                )
            })?;
        ensure!(
            status.success(),
            "systemctl --user daemon-reexec failed for uid {} with status {status}",
            mgr.uid
        );

        let start = Instant::now();
        let mut rebound = false;
        while start.elapsed() < self.timeout {
            if let Some(now_ino) = lstat_dev_ino(&private_sock)
                && Some(now_ino) != before_ino
            {
                rebound = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        ensure!(
            rebound,
            "user@{} /run/user/{}/systemd/private did not rebind inode within {:?}",
            mgr.uid,
            mgr.uid,
            self.timeout
        );

        // Confirm manager readiness via a non-mutating user property query.
        let mut ready = false;
        while start.elapsed() < self.timeout {
            let probe = Command::new("/usr/bin/systemctl")
                .args(["--user", "show", "--property=Version", "--value"])
                .uid(mgr.uid)
                .gid(mgr.gid)
                .env_clear()
                .env("XDG_RUNTIME_DIR", &runtime_dir)
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    format!("unix:path={runtime_dir}/bus"),
                )
                .output();
            if let Ok(out) = probe
                && out.status.success()
                && !out.stdout.is_empty()
            {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        ensure!(
            ready,
            "user@{} manager did not become ready after daemon-reexec within {:?}",
            mgr.uid,
            self.timeout
        );
        eprintln!("loam-switch: user_reexec uid={} reexeced", mgr.uid);
        Ok(())
    }
}

/// Runs crash-safe `user_reexec` across all active `user@<uid>.service`
/// instances on the live host (`M2_SPEC.md` §6.4, `S7`, `S17`).
/// `current_config_mount` MUST be the verified concrete `/opt/loam/configs/<hex>`
/// mount directory (never the `/run/loam/current/config` symlink).
pub fn reconcile_live_user_managers(
    client: &mut SystemdClient,
    current_config_mount: &Path,
    managed_etc: &ManagedEtcInventory,
    fault_abort_before_baseline_write: bool,
    sync_user_conf_scan_dir: Option<&Path>,
    timeout: Duration,
) -> Result<UserReexecSummary> {
    let managers = discover_active_user_managers(client)?;
    let _ = open_confined_dir_under(
        Path::new(RUN_LOAM_DIR),
        Path::new("user-reexec"),
        true,
        0o700,
    )?;
    let mut driver = LiveUserReexecDriver { timeout };
    reconcile_user_managers_with_driver(
        Path::new("/"),
        Path::new(USER_REEXEC_DIR),
        current_config_mount,
        managed_etc,
        &managers,
        true,
        fault_abort_before_baseline_write,
        sync_user_conf_scan_dir,
        &mut driver,
    )
}

/// Core testable `user_reexec` reconciliation engine (`M2_SPEC.md` §6.4,
/// `R3-13`). Missing or invalidated baselines ALWAYS trigger `daemon-reexec`,
/// durably delete the baseline BEFORE re-exec, and persist the new verified
/// baseline ONLY AFTER re-exec succeeds.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_user_managers_with_driver<D: UserManagerReexecDriver>(
    fs_root: &Path,
    baseline_dir: &Path,
    current_config_root: &Path,
    managed_etc: &ManagedEtcInventory,
    managers: &[ActiveUserManager],
    require_root_owned: bool,
    fault_abort_before_baseline_write: bool,
    sync_user_conf_scan_dir: Option<&Path>,
    driver: &mut D,
) -> Result<UserReexecSummary> {
    let baseline_dir_fd = open_confined_dir_under(baseline_dir, Path::new(""), true, 0o700)?;
    let mut summary = UserReexecSummary::default();

    for mgr in managers {
        summary.checked_uids.push(mgr.uid);
        let fingerprint = fingerprint_user_conf_with_sync(
            fs_root,
            current_config_root,
            managed_etc,
            mgr.user_systemd_dir.as_deref(),
            &mgr.exe,
            require_root_owned,
            sync_user_conf_scan_dir,
        )?;
        let baseline_name = format!("{}.json", mgr.uid);
        let existing = load_baseline(baseline_dir, &baseline_name, require_root_owned);

        let unchanged = existing.as_ref().is_some_and(|b| {
            b.schema == USER_REEXEC_BASELINE_SCHEMA
                && b.uid == mgr.uid
                && b.main_pid == mgr.main_pid
                && b.invocation_id_hex == mgr.invocation_id_hex
                && b.exe == mgr.exe
                && b.fingerprint == fingerprint
        });
        if unchanged {
            summary.skipped_uids.push(mgr.uid);
            continue;
        }

        // R3-13: Durably delete baseline BEFORE issuing daemon-reexec so any
        // crash mid-reexec forces rollback/next run to re-exec unconditionally.
        match unlinkat(
            baseline_dir_fd.as_fd(),
            baseline_name.as_str(),
            AtFlags::empty(),
        ) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("unlinking user-reexec baseline '{baseline_name}'")));
            }
        }
        fsync(baseline_dir_fd.as_fd()).context("fsync user-reexec baseline dir after unlink")?;

        driver.reexec_and_wait(mgr)?;

        if fault_abort_before_baseline_write {
            bail!(
                "fault-injected crash after user@{} daemon-reexec before baseline write",
                mgr.uid
            );
        }

        // Recompute fingerprint after re-exec so the stored baseline reflects
        // the settled state post-reexec.
        let settled_fp = fingerprint_user_conf(
            fs_root,
            current_config_root,
            managed_etc,
            mgr.user_systemd_dir.as_deref(),
            &mgr.exe,
            require_root_owned,
        )?;
        let new_baseline = UserReexecBaseline {
            schema: USER_REEXEC_BASELINE_SCHEMA,
            uid: mgr.uid,
            main_pid: mgr.main_pid,
            invocation_id_hex: mgr.invocation_id_hex.clone(),
            exe: mgr.exe.clone(),
            fingerprint: settled_fp,
        };
        write_atomic_durable_under(
            baseline_dir,
            Path::new(&baseline_name),
            &to_jcs_bytes(&new_baseline)?,
            0o600,
        )?;
        summary.reexeced_uids.push(mgr.uid);
    }

    Ok(summary)
}

fn load_baseline(
    baseline_dir: &Path,
    filename: &str,
    require_root_owned: bool,
) -> Option<UserReexecBaseline> {
    let raw =
        read_confined_file_checked(baseline_dir, Path::new(filename), require_root_owned, true)
            .ok()??;
    serde_json::from_slice(&raw).ok()
}

fn discover_active_user_managers(client: &mut SystemdClient) -> Result<Vec<ActiveUserManager>> {
    let units = client.list_units_by_patterns(&["active"], &["user@*.service"])?;
    let mut out = Vec::new();
    for u in units {
        let Some(uid_str) = u
            .name
            .strip_prefix("user@")
            .and_then(|s| s.strip_suffix(".service"))
        else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        let Some(mgr) = inspect_active_user_manager(client, &u.name, &u.unit_path.as_ref(), uid)?
        else {
            continue;
        };
        out.push(mgr);
    }
    out.sort_by_key(|m| m.uid);
    Ok(out)
}

/// Inspects one listed active `user@<uid>.service` (`R2-5`): if a property or
/// `/proc/<pid>/exe` lookup fails, rechecks whether the manager genuinely
/// exited; propagates an error if it remains active so rollback never silently
/// skips a mandatory re-exec!
fn inspect_active_user_manager(
    client: &mut SystemdClient,
    unit_name: &str,
    unit_path: &zbus::zvariant::ObjectPath<'_>,
    uid: u32,
) -> Result<Option<ActiveUserManager>> {
    let is_still_active = |c: &mut SystemdClient| -> Result<bool> {
        let Some(path) = c.get_unit_if_loaded(unit_name)? else {
            return Ok(false);
        };
        let up = c.get_unit_properties_resilient(&path.as_ref())?;
        Ok(up.active_state == "active")
    };

    let u_props = match client.get_unit_properties_resilient(unit_path) {
        Ok(p) => p,
        Err(err) => {
            if !is_still_active(client)? {
                return Ok(None);
            }
            return Err(err.context(format!("reading Unit properties for active '{unit_name}'")));
        }
    };
    let s_props = match client.get_service_properties_resilient(unit_path) {
        Ok(p) => p,
        Err(err) => {
            if !is_still_active(client)? {
                return Ok(None);
            }
            return Err(err.context(format!(
                "reading Service properties for active '{unit_name}'"
            )));
        }
    };
    if s_props.main_pid == 0 {
        if !is_still_active(client)? {
            return Ok(None);
        }
        bail!("active '{unit_name}' reported MainPID=0");
    }
    let Some(invocation_id_hex) = non_zero_invocation_id_hex(&u_props.invocation_id) else {
        if !is_still_active(client)? {
            return Ok(None);
        }
        bail!("active '{unit_name}' reported empty/zero InvocationID");
    };
    let exe_path = match std::fs::read_link(format!("/proc/{}/exe", s_props.main_pid)) {
        Ok(p) => p,
        Err(err) => {
            if !is_still_active(client)? {
                return Ok(None);
            }
            return Err(anyhow::Error::new(err).context(format!(
                "reading /proc/{}/exe for active '{unit_name}'",
                s_props.main_pid
            )));
        }
    };
    let exe = exe_path.to_string_lossy().into_owned();
    let user_systemd_dir = read_user_systemd_dir_from_proc_environ(s_props.main_pid);
    let gid = read_runtime_dir_gid(uid).unwrap_or(uid);
    Ok(Some(ActiveUserManager {
        uid,
        gid,
        main_pid: s_props.main_pid,
        invocation_id_hex,
        exe,
        user_systemd_dir,
    }))
}

fn read_runtime_dir_gid(uid: u32) -> Option<u32> {
    let st = statat(CWD, format!("/run/user/{uid}"), AtFlags::SYMLINK_NOFOLLOW).ok()?;
    Some(st.st_gid)
}

fn read_user_systemd_dir_from_proc_environ(pid: u32) -> Option<PathBuf> {
    let file = File::open(format!("/proc/{pid}/environ")).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_ENVIRON_BYTES).read_to_end(&mut buf).ok()?;
    let mut xdg: Option<String> = None;
    let mut home: Option<String> = None;
    for entry in buf.split(|&b| b == 0) {
        let Ok(s) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(v) = s.strip_prefix("XDG_CONFIG_HOME=")
            && v.starts_with('/')
        {
            xdg = Some(v.to_string());
        } else if let Some(v) = s.strip_prefix("HOME=")
            && v.starts_with('/')
        {
            home = Some(v.to_string());
        }
    }
    if let Some(x) = xdg {
        Some(PathBuf::from(x).join("systemd"))
    } else {
        home.map(|h| PathBuf::from(h).join(".config/systemd"))
    }
}

/// Computes the bounded, `O_PATH`-pinned SHA-256 fingerprint over `user.conf`
/// and `user.conf.d/*` across the user's config dir and all 4 system systemd
/// dirs (`M2_SPEC.md` §6.4). Enforces ONE single 8 MiB aggregate byte cap
/// (`R3-4`): Pass 1 inspects verified managed `/etc/systemd` symlinks first
/// (checking file size via `fstat` BEFORE reading), and Pass 2 gives all
/// untrusted inputs only the remaining aggregate budget while representing
/// excess untrusted entries structurally.
pub fn fingerprint_user_conf(
    fs_root: &Path,
    current_config_root: &Path,
    managed_etc: &ManagedEtcInventory,
    user_systemd_dir: Option<&Path>,
    exe: &str,
    require_root_owned: bool,
) -> Result<String> {
    fingerprint_user_conf_with_sync(
        fs_root,
        current_config_root,
        managed_etc,
        user_systemd_dir,
        exe,
        require_root_owned,
        None,
    )
}

fn fingerprint_user_conf_with_sync(
    fs_root: &Path,
    current_config_root: &Path,
    managed_etc: &ManagedEtcInventory,
    user_systemd_dir: Option<&Path>,
    exe: &str,
    require_root_owned: bool,
    sync_user_conf_scan_dir: Option<&Path>,
) -> Result<String> {
    let mut dirs: Vec<PathBuf> = Vec::with_capacity(5);
    for sys_dir in SYSTEM_USER_CONF_DIRS {
        dirs.push(PathBuf::from(sys_dir));
    }
    if let Some(ud) = user_systemd_dir {
        dirs.push(ud.to_path_buf());
    }

    let mut total_bytes: u64 = 0;
    let mut records: BTreeMap<String, String> = BTreeMap::new();

    // Pass 1 (R3-4): Inspect managed `/etc/systemd` symlinks FIRST so untrusted
    // files can never starve managed inputs while sharing the single 8 MiB cap.
    scan_user_conf_dir(
        fs_root,
        current_config_root,
        managed_etc,
        Path::new("/etc/systemd"),
        require_root_owned,
        true,
        None,
        &mut total_bytes,
        &mut records,
    )?;

    // Pass 2: Inspect all remaining (untrusted) entries using the remaining aggregate budget.
    for dir_abs in dirs {
        let sync_here = sync_user_conf_scan_dir.filter(|target| *target == dir_abs.as_path());
        scan_user_conf_dir(
            fs_root,
            current_config_root,
            managed_etc,
            &dir_abs,
            require_root_owned,
            false,
            sync_here,
            &mut total_bytes,
            &mut records,
        )?;
    }

    let payload = to_jcs_bytes(&serde_json::json!({
        "schema": USER_REEXEC_BASELINE_SCHEMA,
        "exe": exe,
        "entries": records,
    }))?;
    Ok(format!("sha256:{}", sha256_hex(&payload)))
}

#[allow(clippy::too_many_arguments)]
fn scan_user_conf_dir(
    fs_root: &Path,
    current_config_root: &Path,
    managed_etc: &ManagedEtcInventory,
    dir_abs: &Path,
    require_root_owned: bool,
    managed_only: bool,
    sync_barrier_dir: Option<&Path>,
    total_bytes: &mut u64,
    records: &mut BTreeMap<String, String>,
) -> Result<()> {
    let dir_label = dir_abs.to_string_lossy().into_owned();
    let Some(dir_fd) = open_abs_dir_nofollow(fs_root, dir_abs) else {
        return Ok(());
    };
    let top_key = format!("{dir_label}/user.conf");
    if !records.contains_key(&top_key)
        && let Some(desc) = describe_entry_opath(
            fs_root,
            current_config_root,
            managed_etc,
            dir_fd.as_fd(),
            dir_abs,
            "user.conf",
            require_root_owned,
            managed_only,
            total_bytes,
        )?
    {
        records.insert(top_key, desc);
    }

    let Ok(dropin_fd) = openat(
        dir_fd.as_fd(),
        "user.conf.d",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Ok(());
    };
    let dropin_abs = dir_abs.join("user.conf.d");
    let mut names = list_dir_entry_names_capped(dropin_fd.as_fd(), MAX_ENTRIES_PER_DIR)?;
    names.sort();
    // Suite-only E6d mid-scan barrier (`R2-7`): only active when explicitly armed
    // via `TestFaultConfig` inside a trusted probe initrd; pauses AFTER listing
    // `user.conf.d` entries and BEFORE inspecting them so the guest test replaces
    // `30-race.conf` strictly inside the live scan boundary.
    if sync_barrier_dir.is_some() {
        let _ = write_atomic_durable_under(
            Path::new(RUN_LOAM_DIR),
            Path::new("e6d-scan-entered"),
            dropin_abs.to_string_lossy().as_bytes(),
            0o644,
        );
        let wait_end = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < wait_end {
            if Path::new("/run/loam/e6d-race-done").is_file() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    for name in names {
        let key = format!("{dir_label}/user.conf.d/{name}");
        if records.contains_key(&key) {
            continue;
        }
        if let Some(desc) = describe_entry_opath(
            fs_root,
            current_config_root,
            managed_etc,
            dropin_fd.as_fd(),
            &dropin_abs,
            &name,
            require_root_owned,
            managed_only,
            total_bytes,
        )? {
            records.insert(key, desc);
        }
    }
    Ok(())
}

fn open_abs_dir_nofollow(fs_root: &Path, abs_path: &Path) -> Option<OwnedFd> {
    let mut cur = openat(
        CWD,
        fs_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    for comp in abs_path.components() {
        match comp {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(seg) => {
                cur = openat(
                    cur.as_fd(),
                    seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .ok()?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn list_dir_entry_names_capped(dir_fd: BorrowedFd<'_>, max_entries: usize) -> Result<Vec<String>> {
    // Reopen directory via "." so we do not consume the caller's BorrowedFd.
    let dup_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("reopening directory fd for listing")?;
    let dir = Dir::new(dup_fd).context("opening directory iterator")?;
    let mut names = Vec::new();
    for entry in dir {
        let Ok(entry) = entry else {
            break;
        };
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(String::from_utf8_lossy(bytes).into_owned());
        if names.len() >= max_entries {
            break;
        }
    }
    Ok(names)
}

#[allow(clippy::too_many_arguments)]
fn describe_entry_opath(
    fs_root: &Path,
    current_config_root: &Path,
    managed_etc: &ManagedEtcInventory,
    parent_fd: BorrowedFd<'_>,
    parent_abs: &Path,
    name: &str,
    require_root_owned: bool,
    managed_only: bool,
    total_bytes: &mut u64,
) -> Result<Option<String>> {
    let Ok(opath_fd) = openat(
        parent_fd,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Ok(None);
    };
    let Ok(st) = fstat(opath_fd.as_fd()) else {
        return Ok(None);
    };
    let ftype = FileType::from_raw_mode(st.st_mode);
    match ftype {
        FileType::RegularFile if !managed_only => {
            Ok(Some(hash_verified_regular_opath(opath_fd, st, total_bytes)))
        }
        FileType::Symlink => {
            let link_target = readlinkat(parent_fd, name, Vec::new())
                .ok()
                .map(|c| c.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Managed `/etc` symlink recorded in `managed-etc.json`: inspect in
            // Pass 1 under the shared 8 MiB cap (`R3-4`), enforcing size BEFORE
            // reading and failing closed on error (`S7`).
            let full_abs = parent_abs.join(name);
            if let Ok(etc_rel) = full_abs.strip_prefix("/etc") {
                let etc_rel_str = etc_rel.to_string_lossy();
                if let Some(rec) = managed_etc.entries.get(etc_rel_str.as_ref())
                    && rec.st_dev == st.st_dev
                    && rec.st_ino == st.st_ino
                    && rec.target_symlink == link_target
                    && let Some(cfg_rel) = link_target.strip_prefix("/run/loam/current/config/")
                {
                    let desc = hash_managed_config_file(
                        current_config_root,
                        cfg_rel,
                        require_root_owned,
                        total_bytes,
                    )?;
                    return Ok(Some(format!("managed_symlink:{link_target}:{desc}")));
                }
            }
            if managed_only {
                return Ok(None);
            }
            let resolved =
                resolve_untrusted_symlink_opath(fs_root, parent_abs, &link_target, total_bytes);
            Ok(Some(format!("symlink:{link_target}:{resolved}")))
        }
        other if !managed_only => Ok(Some(describe_non_regular(other, st))),
        _ => Ok(None),
    }
}

/// Reads and hashes a verified managed config backing file strictly under
/// `current_config_root` (no symlinks, root-owned if `require_root_owned`),
/// enforcing BOTH `MAX_FILE_BYTES` (1 MiB) and the remaining aggregate
/// `MAX_TOTAL_BYTES` (8 MiB) via `fstat` BEFORE reading bytes (`S7`, `R3-4`).
fn hash_managed_config_file(
    current_config_root: &Path,
    cfg_rel: &str,
    require_root_owned: bool,
    total_bytes: &mut u64,
) -> Result<String> {
    let rel_path = Path::new(cfg_rel);
    let leaf = rel_path
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("invalid managed config rel path '{cfg_rel}'"))?;
    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = open_confined_dir_under(current_config_root, parent_rel, false, 0o755)
        .with_context(|| {
            format!(
                "opening managed config dir for '{cfg_rel}' under '{}'",
                current_config_root.display()
            )
        })?;
    let opath_fd = openat(
        parent_fd.as_fd(),
        leaf,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| {
        format!(
            "opening managed user.conf backing file '{cfg_rel}' under '{}'",
            current_config_root.display()
        )
    })?;
    let st = fstat(opath_fd.as_fd()).context("fstat managed backing file")?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "managed user.conf backing file '{cfg_rel}' is not a regular file"
    );
    if require_root_owned {
        ensure!(
            st.st_uid == 0 && (st.st_mode & 0o022) == 0,
            "managed user.conf backing file '{cfg_rel}' failed root-ownership/mode check"
        );
    }
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    let budget = MAX_FILE_BYTES.min(MAX_TOTAL_BYTES.saturating_sub(*total_bytes));
    if size > budget {
        bail!(
            "managed user.conf backing file '{cfg_rel}' exceeds byte cap ({size} > {budget} bytes)"
        );
    }
    let proc_path = format!("/proc/self/fd/{}", opath_fd.as_raw_fd());
    let read_fd = openat(
        CWD,
        &proc_path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("reopening verified managed backing file")?;
    let re_st = fstat(read_fd.as_fd()).context("re-stating managed backing file")?;
    ensure!(
        FileType::from_raw_mode(re_st.st_mode) == FileType::RegularFile
            && re_st.st_dev == st.st_dev
            && re_st.st_ino == st.st_ino,
        "managed user.conf backing file '{cfg_rel}' changed inode during open"
    );
    drop(opath_fd);
    let mut buf = Vec::new();
    File::from(read_fd)
        .take(budget + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading managed user.conf backing file '{cfg_rel}'"))?;
    let len = buf.len() as u64;
    if len > budget {
        bail!(
            "managed user.conf backing file '{cfg_rel}' exceeded byte cap during read ({len} > {budget})"
        );
    }
    *total_bytes += len;
    Ok(format!("sha256:{}", sha256_hex(&buf)))
}

fn resolve_untrusted_symlink_opath(
    fs_root: &Path,
    start_parent_abs: &Path,
    initial_target: &str,
    total_bytes: &mut u64,
) -> String {
    let mut cur_parent = start_parent_abs.to_path_buf();
    let mut target = initial_target.to_string();

    for _hop in 0..MAX_SYMLINK_HOPS {
        let candidate = if target.starts_with('/') {
            PathBuf::from(&target)
        } else {
            cur_parent.join(&target)
        };
        let normalized = lexical_normalize_abs(&candidate);
        let Some(leaf) = normalized.file_name().and_then(|s| s.to_str()) else {
            return "root".to_string();
        };
        let parent_abs = normalized.parent().unwrap_or_else(|| Path::new("/"));
        let Some(pfd) = open_abs_dir_nofollow(fs_root, parent_abs) else {
            return "dangling".to_string();
        };
        let Ok(opath_fd) = openat(
            pfd.as_fd(),
            leaf,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return "dangling".to_string();
        };
        let Ok(st) = fstat(opath_fd.as_fd()) else {
            return "stat_err".to_string();
        };
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Symlink => {
                let Ok(next) = readlinkat(pfd.as_fd(), leaf, Vec::new()) else {
                    return "readlink_err".to_string();
                };
                cur_parent = parent_abs.to_path_buf();
                target = next.to_string_lossy().into_owned();
            }
            FileType::RegularFile => return hash_verified_regular_opath(opath_fd, st, total_bytes),
            other => return describe_non_regular(other, st),
        }
    }
    "symlink_loop".to_string()
}

fn hash_verified_regular_opath(opath_fd: OwnedFd, opath_st: Stat, total_bytes: &mut u64) -> String {
    let size = u64::try_from(opath_st.st_size).unwrap_or(u64::MAX);
    if size > MAX_FILE_BYTES || total_bytes.saturating_add(size) > MAX_TOTAL_BYTES {
        return format!("oversized:{size}:{}:{}", opath_st.st_dev, opath_st.st_ino);
    }
    let proc_path = format!("/proc/self/fd/{}", opath_fd.as_raw_fd());
    let Ok(read_fd) = openat(
        CWD,
        &proc_path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return "reopen_err".to_string();
    };
    let Ok(re_st) = fstat(read_fd.as_fd()) else {
        return "fstat_err".to_string();
    };
    if FileType::from_raw_mode(re_st.st_mode) != FileType::RegularFile
        || re_st.st_dev != opath_st.st_dev
        || re_st.st_ino != opath_st.st_ino
    {
        return "raced_inode".to_string();
    }
    drop(opath_fd);

    let budget = MAX_FILE_BYTES.min(MAX_TOTAL_BYTES.saturating_sub(*total_bytes));
    let file = File::from(read_fd);
    let mut buf = Vec::new();
    if file.take(budget + 1).read_to_end(&mut buf).is_err() {
        return "read_err".to_string();
    }
    if (buf.len() as u64) > budget {
        return format!("oversized:{}", buf.len());
    }
    *total_bytes += buf.len() as u64;
    format!("reg:sha256:{}", sha256_hex(&buf))
}

fn describe_non_regular(ft: FileType, st: Stat) -> String {
    let tag = match ft {
        FileType::CharacterDevice => "char",
        FileType::BlockDevice => "block",
        FileType::Fifo => "fifo",
        FileType::Socket => "sock",
        FileType::Directory => "dir",
        _ => "other",
    };
    format!("nonreg:{tag}:{}:{}:{}", st.st_dev, st.st_ino, st.st_rdev)
}

fn lexical_normalize_abs(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
            Component::Prefix(_) => {}
        }
    }
    out
}

fn lstat_dev_ino(path: &Path) -> Option<(u64, u64)> {
    let st = statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    Some((st.st_dev, st.st_ino))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::mpsc;

    struct MockDriver {
        reexec_count: usize,
    }

    impl UserManagerReexecDriver for MockDriver {
        fn reexec_and_wait(&mut self, _mgr: &ActiveUserManager) -> Result<()> {
            self.reexec_count += 1;
            Ok(())
        }
    }

    fn scratch_test_dir(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("ureexec-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_mock_reconcile(
        fs_root: &Path,
        baseline_dir: &Path,
        cfg_root: &Path,
        inv: &ManagedEtcInventory,
        fault_abort: bool,
        driver: &mut MockDriver,
    ) -> Result<UserReexecSummary> {
        let mgrs = vec![ActiveUserManager {
            uid: 1001,
            gid: 1001,
            main_pid: 4242,
            invocation_id_hex: "11".repeat(16),
            exe: "/usr/lib/systemd/systemd".into(),
            user_systemd_dir: Some(PathBuf::from("/home/dev/.config/systemd")),
        }];
        reconcile_user_managers_with_driver(
            fs_root,
            baseline_dir,
            cfg_root,
            inv,
            &mgrs,
            false,
            fault_abort,
            None,
            driver,
        )
    }

    #[test]
    fn user_reexec_handles_missing_baseline_add_edit_and_crash_recovery() {
        use loam_core::etc_reconcile::ManagedEtcRecord;
        use std::os::unix::fs::MetadataExt;

        let root = scratch_test_dir("main");
        let fs_root = root.join("fs");
        let baseline_dir = root.join("baselines");
        let cfg_root = root.join("cfg");
        fs::create_dir_all(fs_root.join("etc/systemd/user.conf.d")).unwrap();
        fs::create_dir_all(fs_root.join("home/dev/.config/systemd/user.conf.d")).unwrap();
        fs::create_dir_all(&baseline_dir).unwrap();
        fs::create_dir_all(cfg_root.join("etc/systemd/user.conf.d")).unwrap();

        let mut inv = ManagedEtcInventory::default();
        let mut driver = MockDriver { reexec_count: 0 };

        // 1. Missing baseline ALWAYS triggers re-exec (R3-13) and writes baseline.
        let s1 = run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
            .unwrap();
        assert_eq!(s1.reexeced_uids, vec![1001]);
        assert_eq!(driver.reexec_count, 1);

        // 2. Unchanged run -> 0 re-execs.
        let s2 = run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
            .unwrap();
        assert_eq!(s2.skipped_uids, vec![1001]);
        assert_eq!(driver.reexec_count, 1);

        // 3. S7: Real managed symlink in /etc/systemd/user.conf.d backed by concrete cfg_root.
        let link_path = fs_root.join("etc/systemd/user.conf.d/50-loam.conf");
        let target_symlink = "/run/loam/current/config/etc/systemd/user.conf.d/50-loam.conf";
        symlink(target_symlink, &link_path).unwrap();
        let meta = fs::symlink_metadata(&link_path).unwrap();
        inv.entries.insert(
            "systemd/user.conf.d/50-loam.conf".into(),
            ManagedEtcRecord {
                target_symlink: target_symlink.into(),
                st_dev: meta.dev(),
                st_ino: meta.ino(),
                config_sha256: "a".repeat(64),
                generation_seed: "b".repeat(64),
            },
        );
        let backing = cfg_root.join("etc/systemd/user.conf.d/50-loam.conf");
        // Missing backing file or symlinked cfg root MUST fail closed (never "managed_missing").
        assert!(
            run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
                .is_err()
        );
        let cfg_symlink = root.join("cfg-link");
        symlink(&cfg_root, &cfg_symlink).unwrap();
        fs::write(&backing, b"[Manager]\nDefaultLimitNOFILE=65536\n").unwrap();
        assert!(
            run_mock_reconcile(
                &fs_root,
                &baseline_dir,
                &cfg_symlink,
                &inv,
                false,
                &mut driver
            )
            .is_err()
        );

        // Adding then editing ONLY the managed backing file -> 1 re-exec each; repeat -> 0.
        for body in [
            b"[Manager]\nDefaultLimitNOFILE=65536\n".as_slice(),
            b"[Manager]\nDefaultLimitNOFILE=131072\n".as_slice(),
        ] {
            fs::write(&backing, body).unwrap();
            let s =
                run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
                    .unwrap();
            assert_eq!(s.reexeced_uids, vec![1001]);
        }
        assert_eq!(driver.reexec_count, 3);
        let s_same =
            run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
                .unwrap();
        assert_eq!(s_same.skipped_uids, vec![1001]);

        // 4. Crash after unlink + re-exec before baseline write -> rollback MUST re-exec (R3-13)!
        fs::write(&backing, b"[Manager]\nDefaultLimitNOFILE=65536\n").unwrap();
        assert!(
            run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, true, &mut driver)
                .is_err()
        );
        assert!(!baseline_dir.join("1001.json").exists());
        assert_eq!(driver.reexec_count, 4);
        let s_rb = run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
            .unwrap();
        assert_eq!(s_rb.reexeced_uids, vec![1001]);
        assert_eq!(driver.reexec_count, 5);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn user_reexec_handles_fifo_and_devzero_symlinks_without_blocking() {
        let root = scratch_test_dir("fifo");
        let fs_root = root.join("fs");
        let cfg_root = root.join("cfg");
        fs::create_dir_all(fs_root.join("home/dev/.config/systemd/user.conf.d")).unwrap();
        fs::create_dir_all(&cfg_root).unwrap();

        let fifo_path = fs_root.join("home/dev/.config/systemd/user.conf.d/00-trap.conf");
        rustix::fs::mknodat(
            CWD,
            &fifo_path,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        symlink(
            "/dev/zero",
            fs_root.join("home/dev/.config/systemd/user.conf.d/01-zero.conf"),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        let fs_root_clone = fs_root.clone();
        let cfg_root_clone = cfg_root.clone();
        std::thread::spawn(move || {
            let res = fingerprint_user_conf(
                &fs_root_clone,
                &cfg_root_clone,
                &ManagedEtcInventory::default(),
                Some(Path::new("/home/dev/.config/systemd")),
                "/usr/lib/systemd/systemd",
                false,
            );
            let _ = tx.send(res);
        });
        let fp = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("O_PATH user_reexec scan must not hang on FIFO or /dev/zero")
            .expect("fingerprint succeeded");
        assert!(fp.starts_with("sha256:"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn user_files_exceeding_8mib_cannot_exhaust_managed_dropin_budget() {
        use loam_core::etc_reconcile::ManagedEtcRecord;
        use std::os::unix::fs::MetadataExt;

        let root = scratch_test_dir("budget");
        let fs_root = root.join("fs");
        let baseline_dir = root.join("baselines");
        let cfg_root = root.join("cfg");
        fs::create_dir_all(fs_root.join("etc/systemd/user.conf.d")).unwrap();
        fs::create_dir_all(fs_root.join("home/dev/.config/systemd/user.conf.d")).unwrap();
        fs::create_dir_all(&baseline_dir).unwrap();
        fs::create_dir_all(cfg_root.join("etc/systemd/user.conf.d")).unwrap();

        // R2-4: 9 x 1 MiB user-controlled files exhaust the untrusted 8 MiB budget.
        let one_mib = vec![b'x'; 1024 * 1024];
        for i in 0..9 {
            fs::write(
                fs_root.join(format!(
                    "home/dev/.config/systemd/user.conf.d/{i:02}-big.conf"
                )),
                &one_mib,
            )
            .unwrap();
        }
        let link_path = fs_root.join("etc/systemd/user.conf.d/50-loam.conf");
        let target = "/run/loam/current/config/etc/systemd/user.conf.d/50-loam.conf";
        symlink(target, &link_path).unwrap();
        let meta = fs::symlink_metadata(&link_path).unwrap();
        let mut inv = ManagedEtcInventory::default();
        inv.entries.insert(
            "systemd/user.conf.d/50-loam.conf".into(),
            ManagedEtcRecord {
                target_symlink: target.into(),
                st_dev: meta.dev(),
                st_ino: meta.ino(),
                config_sha256: "a".repeat(64),
                generation_seed: "b".repeat(64),
            },
        );
        let backing = cfg_root.join("etc/systemd/user.conf.d/50-loam.conf");
        fs::write(&backing, b"[Manager]\nDefaultLimitNOFILE=65536\n").unwrap();

        let mut driver = MockDriver { reexec_count: 0 };
        let s1 = run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
            .unwrap();
        assert_eq!(s1.reexeced_uids, vec![1001]);

        // Editing managed drop-in MUST still succeed and trigger re-exec despite 9 MiB of user files!
        fs::write(&backing, b"[Manager]\nDefaultLimitNOFILE=131072\n").unwrap();
        let s2 = run_mock_reconcile(&fs_root, &baseline_dir, &cfg_root, &inv, false, &mut driver)
            .unwrap();
        assert_eq!(s2.reexeced_uids, vec![1001]);
        assert_eq!(driver.reexec_count, 2);
        let _ = fs::remove_dir_all(&root);
    }
}
