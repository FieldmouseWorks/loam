//! Production two-disk ZFS mirror boot (`loam.zfs_pool=`) and disposable KVM
//! installer RPC boot (`loam.mode=installer-rpc`, `M3_SPEC.md` §5.1).

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::Sha256HashValue;
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_trial::DISK_LAYOUT_REL_PATH;
use loam_core::disk::{BootIdentity, DiskLayout, StoreBackend, host_id_to_le_bytes};
use loam_core::durable::{monotonic_now_ns, read_confined_root_owned_file_under};
use loam_core::manifests::{BootSelection, render_trial_deadline_dropin};
use loam_core::seed::sha256_hex;
use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};

use crate::boot_mode::{
    M3BootExtras, PERSIST_MNT, enforce_boot_state_contracts, verify_boot_from_mounted_persist,
};
use crate::spike0::emit_report;
use crate::sys;
use crate::tier3::{
    InitFailure, SYSROOT, Tier3InitReport, finish_switch_root, load_embedded_trust_anchor,
    mount_three_products_from_repo,
};
use crate::tier3_sysroot::{InitrdProbeMode, populate_sysroot_dirs_and_symlinks, prepare_sysroot};
use crate::watchdog::arm_pinned_watchdog;
use crate::zfs_disk::{
    GPT_GUID_EF00_ESP, assemble_mdraid_store, discover_and_stage_bf00_members,
    discover_zvol_device, import_and_verify_pool_by_guid, read_ext4_superblock_uuid,
    read_fat32_volume_uuid, run_cmd_stdout, scan_gpt_partitions_by_guid,
};

const TRUST_BOOT_IDENTITY_PATH: &str = "/etc/loam/trust/boot-identity.json";
const M2_FAULT_CAPABILITY_PATH: &str = "/etc/loam/m2/fault-suite-enabled";
const M3_SMOKE_AUTO_MARKER_PATH: &str = "/etc/loam/m3/smoke-auto-enable";
const STORE_RW_MNT: &str = "/run/loam/store-rw";
const STORE_RO_MNT: &str = "/run/loam/store";
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// Runs the disposable two-disk KVM installer RPC appliance (`loam.mode=installer-rpc`).
pub(crate) fn run_installer_rpc() -> Result<()> {
    sys::load_modules_from_order_file(Path::new("/usr/lib/modules/load-order.txt"))?;
    sys::mount_9p_ro_uncached("loam_in", "/mnt/in")?;
    let store_dev = wait_for_block_dev_by_serial("loam-src-store", Duration::from_secs(15))?;
    let store_dev_str = store_dev.to_string_lossy().into_owned();
    sys::mount_ext4(&store_dev_str, "/mnt/store", true)?;

    let status = Command::new("/usr/bin/loam-agent")
        .args([
            "rpc-daemon",
            "--in-dir",
            "/mnt/in",
            "--store-dev",
            &store_dev_str,
        ])
        .env("LOAM_BUILDER_GUEST", "1")
        .env("PATH", "/usr/bin:/usr/sbin")
        .status()
        .context("spawning /usr/bin/loam-agent rpc-daemon in installer initrd")?;
    rustix::fs::sync();
    let _ = unmount("/mnt/store", UnmountFlags::DETACH);
    let _ = unmount("/mnt/in", UnmountFlags::DETACH);
    ensure!(
        status.success(),
        "installer loam-agent exited with {status}"
    );
    Ok(())
}

fn wait_for_block_dev_by_serial(serial: &str, timeout: Duration) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut found = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/block") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !(name.starts_with("vd") || name.starts_with("nvme") || name.starts_with("sd")) {
                    continue;
                }
                let p = entry.path();
                let observed = fs::read_to_string(p.join("serial"))
                    .or_else(|_| fs::read_to_string(p.join("device/serial")))
                    .ok()
                    .map(|s| s.trim().to_string());
                if observed.as_deref() == Some(serial) {
                    found.push(PathBuf::from("/dev").join(name));
                }
            }
        }
        if found.len() == 1 && found[0].exists() {
            return Ok(found.pop().expect("len 1"));
        }
        ensure!(
            found.len() <= 1,
            "ambiguous block devices matching serial '{serial}': {found:?}"
        );
        if Instant::now() >= deadline {
            bail!("timed out waiting for block device with serial '{serial}'");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Loads and validates `/etc/loam/trust/boot-identity.json` embedded inside
/// production and rescue initrds.
pub(crate) fn load_embedded_boot_identity() -> Result<BootIdentity> {
    let raw = fs::read(TRUST_BOOT_IDENTITY_PATH)
        .with_context(|| format!("reading {TRUST_BOOT_IDENTITY_PATH}"))?;
    let id: BootIdentity =
        serde_json::from_slice(&raw).context("parsing /etc/loam/trust/boot-identity.json")?;
    id.validate()?;
    Ok(id)
}

/// Loads packed kernel modules from `/usr/lib/modules/load-order.txt`, applying
/// `zfs_arc_max=<arc_max_bytes>` directly to `zfs.ko.zst` and optionally
/// skipping watchdog drivers (which are loaded explicitly with `nowayout=1`
/// by `arm_pinned_watchdog`).
pub(crate) fn load_zfs_boot_modules(
    boot_identity: &BootIdentity,
    skip_watchdog: bool,
) -> Result<()> {
    let raw = fs::read_to_string("/usr/lib/modules/load-order.txt")
        .context("reading /usr/lib/modules/load-order.txt")?;
    let names: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|rel| rel.rsplit('/').next().unwrap_or(rel).to_string())
        .collect();
    ensure!(!names.is_empty(), "empty /usr/lib/modules/load-order.txt");
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();

    let mut overrides = BTreeMap::new();
    overrides.insert(
        "zfs".to_string(),
        format!("zfs_arc_max={}", boot_identity.arc_max_bytes),
    );
    let skip: Vec<&str> = if skip_watchdog {
        vec!["i6300esb", "iTCO_wdt", "softdog"]
    } else {
        Vec::new()
    };
    sys::load_modules_with_params(&refs, &overrides, &skip)
}

/// Production two-disk ZFS mirror boot (`M3_SPEC.md` §5.1).
/// Returns `Ok(())` only if unreachable (`switch_root` execs `/sbin/init`);
/// on fatal error, emits a structured `Tier3InitReport` and returns `Err` so
/// `main.rs` triggers `reboot_now()` (or `power_off()` when suite-gated
/// `loam.on_failure=poweroff` is explicitly requested).
pub(crate) fn run_zfs_production_boot(cmdline: &BTreeMap<String, String>) -> Result<()> {
    match execute_zfs_production_boot(cmdline) {
        Ok(()) => Ok(()),
        Err(failure) => {
            let _ = unmount(PERSIST_MNT, UnmountFlags::DETACH);
            emit_report(&Tier3InitReport {
                ok: false,
                mode: "zfs-boot",
                kernel_release: sys::kernel_release(),
                detected_insecure: failure.detected_insecure,
                failed_phase: Some(failure.phase.to_string()),
                error_kind: Some(failure.kind.to_string()),
                errno: failure.errno,
                error: Some(failure.msg.clone()),
            });
            bail!("zfs-boot failed in {}: {}", failure.phase, failure.msg);
        }
    }
}

struct ParsedZfsBootInputs {
    loam_boot: String,
    fallback: Option<String>,
    pubkey: [u8; 32],
    expectation: loam_core::seed::TrustExpectation,
    boot_identity_bytes: Vec<u8>,
    boot_identity: BootIdentity,
}

fn parse_and_validate_zfs_boot_inputs(
    cmdline: &BTreeMap<String, String>,
) -> std::result::Result<ParsedZfsBootInputs, InitFailure> {
    let loam_boot = cmdline
        .get("loam.boot")
        .ok_or_else(|| {
            InitFailure::simple(
                "parse_cmdline",
                "missing_loam_boot",
                None,
                "missing loam.boot".into(),
            )
        })?
        .clone();
    let loam_pool = cmdline.get("loam.zfs_pool").ok_or_else(|| {
        InitFailure::simple(
            "parse_cmdline",
            "missing_zfs_pool",
            None,
            "missing loam.zfs_pool".into(),
        )
    })?;
    let loam_store = cmdline.get("loam.store").ok_or_else(|| {
        InitFailure::simple(
            "parse_cmdline",
            "missing_store",
            None,
            "missing loam.store".into(),
        )
    })?;
    let fallback = cmdline.get("loam.fallback").cloned();

    let (pubkey, expectation) = load_embedded_trust_anchor()?;
    let boot_identity_bytes = fs::read(TRUST_BOOT_IDENTITY_PATH).map_err(|e| {
        InitFailure::simple(
            "read_boot_identity",
            "missing_boot_identity",
            None,
            format!("reading {TRUST_BOOT_IDENTITY_PATH}: {e}"),
        )
    })?;
    let boot_identity: BootIdentity =
        serde_json::from_slice(&boot_identity_bytes).map_err(|e| {
            InitFailure::simple(
                "parse_boot_identity",
                "invalid_boot_identity",
                None,
                format!("{e}"),
            )
        })?;
    boot_identity.validate().map_err(|e| {
        InitFailure::simple(
            "validate_boot_identity",
            "invalid_boot_identity",
            None,
            format!("{e:#}"),
        )
    })?;
    if boot_identity.host != expectation.host
        || boot_identity.target != expectation.target
        || boot_identity.pool_name != *loam_pool
    {
        return Err(InitFailure::simple(
            "verify_boot_identity",
            "boot_identity_mismatch",
            None,
            format!(
                "boot-identity ({}/{}/{}) mismatches expect/cmdline",
                boot_identity.host, boot_identity.target, boot_identity.pool_name
            ),
        ));
    }
    let expected_store_str = boot_identity.store_backend.as_str();
    if loam_store != expected_store_str {
        return Err(InitFailure::simple(
            "verify_boot_identity",
            "store_backend_mismatch",
            None,
            format!("loam.store='{loam_store}' != boot-identity '{expected_store_str}'"),
        ));
    }
    Ok(ParsedZfsBootInputs {
        loam_boot,
        fallback,
        pubkey,
        expectation,
        boot_identity_bytes,
        boot_identity,
    })
}

fn import_rpool_and_mount_root(
    boot_identity: &BootIdentity,
) -> std::result::Result<(), InitFailure> {
    fs::create_dir_all("/etc")
        .map_err(|e| InitFailure::simple("write_hostid", "io_error", None, format!("{e}")))?;
    let hostid_le = host_id_to_le_bytes(&boot_identity.host_id).map_err(|e| {
        InitFailure::simple("write_hostid", "invalid_host_id", None, format!("{e:#}"))
    })?;
    fs::write("/etc/hostid", hostid_le)
        .map_err(|e| InitFailure::simple("write_hostid", "io_error", None, format!("{e}")))?;

    let import_dir = Path::new("/run/loam/import-devs");
    let expected_members = boot_identity.initial_member_serials.len().max(1);
    let bf00_devs = discover_and_stage_bf00_members(
        boot_identity.zfs_part_num,
        expected_members,
        import_dir,
        DISCOVERY_TIMEOUT,
    )
    .map_err(|e| {
        InitFailure::simple(
            "discover_zfs",
            "zfs_discovery_error",
            None,
            format!("{e:#}"),
        )
    })?;
    if bf00_devs.is_empty() {
        return Err(InitFailure::simple(
            "discover_zfs",
            "no_zfs_members",
            None,
            "no validated BF00 ZFS mirror members found".into(),
        ));
    }

    import_and_verify_pool_by_guid(
        &boot_identity.pool_name,
        &boot_identity.pool_guid,
        boot_identity.zfs_part_num,
        import_dir,
        DISCOVERY_TIMEOUT,
    )
    .map_err(|e| InitFailure::simple("import_pool", "pool_import_error", None, format!("{e:#}")))?;

    verify_and_rollback_blank_root(boot_identity).map_err(|e| {
        InitFailure::simple(
            "rollback_root",
            "root_rollback_error",
            None,
            format!("{e:#}"),
        )
    })?;

    let root_ds = format!("{}/local/root", boot_identity.pool_name);
    mount(root_ds.as_str(), SYSROOT, "zfs", MountFlags::empty(), None)
        .map_err(|e| InitFailure::simple("mount_sysroot", "mount_error", None, format!("{e:#}")))?;
    populate_sysroot_dirs_and_symlinks().map_err(|e| {
        InitFailure::simple("init_sysroot", "sysroot_error", None, format!("{e:#}"))
    })?;

    let persist_ds = format!("{}/safe/persist", boot_identity.pool_name);
    mount(
        persist_ds.as_str(),
        PERSIST_MNT,
        "zfs",
        MountFlags::empty(),
        None,
    )
    .map_err(|e| InitFailure::simple("mount_persist", "mount_error", None, format!("{e:#}")))
}

fn compute_trial_deadline(now_ns: u64, settle_secs: u32) -> (u64, u64) {
    let deadline_ns = now_ns.saturating_add(u64::from(settle_secs).saturating_mul(1_000_000_000));
    let deadline_secs = deadline_ns.div_ceil(1_000_000_000);
    (deadline_ns, deadline_secs)
}

fn build_m3_boot_extras(
    selection: BootSelection,
    boot_identity: &BootIdentity,
    boot_identity_bytes: Vec<u8>,
    armed_wdt: &crate::watchdog::ArmedWatchdog,
) -> std::result::Result<M3BootExtras, InitFailure> {
    let (trial_consumed_mono_ns, trial_deadline_mono_ns, dropin_text, dropin_sha) =
        if selection == BootSelection::PendingTrial {
            let now_ns = monotonic_now_ns().map_err(|e| {
                InitFailure::simple("trial_clock", "clock_error", None, format!("{e:#}"))
            })?;
            let (deadline_ns, deadline_secs) =
                compute_trial_deadline(now_ns, boot_identity.watchdog.trial_settle_secs);
            let text = render_trial_deadline_dropin(deadline_secs);
            let sha = sha256_hex(text.as_bytes());
            (Some(now_ns), Some(deadline_ns), Some(text), Some(sha))
        } else {
            (None, None, None, None)
        };

    Ok(M3BootExtras {
        store_rw_repo_path: format!("{STORE_RW_MNT}/repo"),
        boot_identity_bytes,
        trial_consumed_mono_ns,
        trial_deadline_mono_ns,
        watchdog: armed_wdt.context.clone(),
        watchdog_conf_text: armed_wdt.conf_text.clone(),
        trial_deadline_dropin_text: dropin_text,
        trial_deadline_dropin_sha256: dropin_sha,
    })
}

fn resolve_m3_probe_mode(
    cmdline: &BTreeMap<String, String>,
    detected_insecure: bool,
) -> std::result::Result<InitrdProbeMode, InitFailure> {
    let has_suite_cap =
        fs::symlink_metadata(M2_FAULT_CAPABILITY_PATH).is_ok_and(|m| m.file_type().is_file());
    let cmdline_smoke = cmdline.get("loam.m3_smoke").map(String::as_str) == Some("1");
    if cmdline_smoke && !has_suite_cap {
        return Err(InitFailure::simple(
            "cmdline_gate",
            "unauthorized_probe_param",
            Some(detected_insecure),
            "loam.m3_smoke=1 rejected without suite capability".into(),
        ));
    }
    let auto_smoke = has_suite_cap
        && fs::symlink_metadata(M3_SMOKE_AUTO_MARKER_PATH).is_ok_and(|m| m.file_type().is_file());
    Ok(if cmdline_smoke || auto_smoke {
        InitrdProbeMode::M3Smoke
    } else {
        InitrdProbeMode::None
    })
}

fn execute_zfs_production_boot(
    cmdline: &BTreeMap<String, String>,
) -> std::result::Result<(), InitFailure> {
    let inputs = parse_and_validate_zfs_boot_inputs(cmdline)?;

    load_zfs_boot_modules(&inputs.boot_identity, true).map_err(|e| {
        InitFailure::simple("load_modules", "module_load_error", None, format!("{e:#}"))
    })?;
    let armed_wdt = arm_pinned_watchdog(&inputs.boot_identity.watchdog).map_err(|e| {
        InitFailure::simple("arm_watchdog", "watchdog_error", None, format!("{e:#}"))
    })?;

    import_rpool_and_mount_root(&inputs.boot_identity)?;

    let mut auth = verify_boot_from_mounted_persist(
        Path::new(PERSIST_MNT),
        &inputs.loam_boot,
        inputs.fallback.as_deref(),
        inputs.pubkey,
        inputs.expectation,
    )?;
    auth.m3_extras = Some(build_m3_boot_extras(
        auth.selection,
        &inputs.boot_identity,
        inputs.boot_identity_bytes,
        &armed_wdt,
    )?);

    let (mounted, repo) = mount_zfs_store_and_products(&inputs.boot_identity, &auth.manifest)?;
    enforce_boot_state_contracts(&auth, &mounted, &repo)?;
    drop(repo);

    mount_remaining_zfs_datasets(&inputs.boot_identity).map_err(|e| {
        InitFailure::simple(
            "mount_datasets",
            "mount_error",
            Some(mounted.detected_insecure),
            format!("{e:#}"),
        )
    })?;
    mount_surviving_esps(Path::new(PERSIST_MNT), &inputs.boot_identity).map_err(|e| {
        InitFailure::simple(
            "mount_esps",
            "esp_mount_error",
            Some(mounted.detected_insecure),
            format!("{e:#}"),
        )
    })?;

    let probe_mode = resolve_m3_probe_mode(cmdline, mounted.detected_insecure)?;
    prepare_sysroot(&auth, &mounted, probe_mode)?;
    project_confined_persist_identities(Path::new(PERSIST_MNT), &inputs.boot_identity).map_err(
        |e| {
            InitFailure::simple(
                "project_identities",
                "identity_error",
                Some(mounted.detected_insecure),
                format!("{e:#}"),
            )
        },
    )?;

    // 10. Switch root into systemd with final watchdog keepalive & clean close handoff!
    finish_switch_root(true, true, Some(armed_wdt)).map_err(|e| {
        InitFailure::simple(
            "switch_root",
            "switch_root_error",
            Some(mounted.detected_insecure),
            format!("{e:#}"),
        )
    })
}

fn mount_zfs_store_and_products(
    boot_identity: &BootIdentity,
    manifest: &loam_core::seed::SeedManifest,
) -> std::result::Result<(crate::tier3::MountedProducts, Repository<Sha256HashValue>), InitFailure>
{
    let store_dev = match boot_identity.store_backend {
        StoreBackend::Zvol => discover_zvol_device(
            &format!("{}/local/seed-store", boot_identity.pool_name),
            DISCOVERY_TIMEOUT,
        ),
        StoreBackend::Mdraid1 => assemble_mdraid_store(boot_identity, DISCOVERY_TIMEOUT),
    }
    .map_err(|e| {
        InitFailure::simple(
            "discover_store",
            "store_discovery_error",
            None,
            format!("{e:#}"),
        )
    })?;

    let observed_uuid = read_ext4_superblock_uuid(&store_dev).map_err(|e| {
        InitFailure::simple(
            "verify_store_uuid",
            "store_uuid_error",
            None,
            format!("{e:#}"),
        )
    })?;
    if observed_uuid != boot_identity.store_fs_uuid {
        return Err(InitFailure::simple(
            "verify_store_uuid",
            "store_uuid_mismatch",
            None,
            format!(
                "seed-store ext4 UUID '{observed_uuid}' != boot-identity '{}'",
                boot_identity.store_fs_uuid
            ),
        ));
    }

    fs::create_dir_all(STORE_RW_MNT)
        .map_err(|e| InitFailure::simple("mount_store_rw", "io_error", None, format!("{e}")))?;
    fs::set_permissions(STORE_RW_MNT, fs::Permissions::from_mode(0o700))
        .map_err(|e| InitFailure::simple("mount_store_rw", "chmod_error", None, format!("{e}")))?;
    mount(
        store_dev.as_path(),
        STORE_RW_MNT,
        "ext4",
        MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
        Some(c"errors=remount-ro"),
    )
    .map_err(|e| InitFailure::simple("mount_store_rw", "mount_error", None, format!("{e:#}")))?;
    enforce_mounted_store_root_0700(Path::new(STORE_RW_MNT)).map_err(|e| {
        InitFailure::simple("mount_store_rw", "store_perm_error", None, format!("{e:#}"))
    })?;

    fs::create_dir_all(STORE_RO_MNT)
        .map_err(|e| InitFailure::simple("mount_store_ro", "io_error", None, format!("{e}")))?;
    mount(STORE_RW_MNT, STORE_RO_MNT, "", MountFlags::BIND, None).map_err(|e| {
        InitFailure::simple("mount_store_ro", "mount_error", None, format!("{e:#}"))
    })?;
    mount_remount(
        STORE_RO_MNT,
        MountFlags::BIND
            | MountFlags::RDONLY
            | MountFlags::NODEV
            | MountFlags::NOSUID
            | MountFlags::NOEXEC,
        "",
    )
    .map_err(|e| InitFailure::simple("mount_store_ro", "mount_error", None, format!("{e:#}")))?;

    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, format!("{STORE_RO_MNT}/repo"))
        .map_err(|e| InitFailure::simple("open_repo", "open_repo_error", None, format!("{e:#}")))?;
    let detected_insecure = repo.is_insecure();
    repo.require_verity().map_err(|e| {
        InitFailure::simple(
            "require_verity",
            "verity_required",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .map_err(|e| {
            InitFailure::simple(
                "set_policy",
                "policy_error",
                Some(detected_insecure),
                format!("{e:#}"),
            )
        })?;

    mount_three_products_from_repo(manifest, repo, detected_insecure)
}

fn verify_and_rollback_blank_root(boot_identity: &BootIdentity) -> Result<()> {
    let root_ds = format!("{}/local/root", boot_identity.pool_name);
    let actual_root_guid = run_cmd_stdout(
        "/usr/bin/zfs",
        &["get", "-Hp", "-o", "value", "guid", &root_ds],
        "zfs get root guid",
    )?;
    ensure!(
        actual_root_guid.trim() == boot_identity.root_dataset_guid,
        "root dataset guid '{}' != pinned '{}'",
        actual_root_guid.trim(),
        boot_identity.root_dataset_guid
    );

    let list_out = run_cmd_stdout(
        "/usr/bin/zfs",
        &[
            "list",
            "-H",
            "-t",
            "snapshot,bookmark",
            "-o",
            "name,guid",
            "-d",
            "1",
            &root_ds,
        ],
        "zfs list snapshots/bookmarks on local/root",
    )?;
    let lines: Vec<&str> = list_out.lines().filter(|l| !l.trim().is_empty()).collect();
    let expected_snap = format!("{root_ds}@blank");
    ensure!(
        lines.len() == 1,
        "expected exactly 1 snapshot/bookmark on {root_ds} ({expected_snap}), found {}: {lines:?}",
        lines.len()
    );
    let (snap_name, snap_guid) = lines[0]
        .split_once('\t')
        .with_context(|| format!("malformed zfs list line '{}'", lines[0]))?;
    ensure!(
        snap_name == expected_snap && snap_guid == boot_identity.blank_snapshot_guid,
        "snapshot ({snap_name}, guid={snap_guid}) != expected ({expected_snap}, guid={})",
        boot_identity.blank_snapshot_guid
    );

    // Plain `zfs rollback` (NEVER `-r`!).
    let _ = run_cmd_stdout(
        "/usr/bin/zfs",
        &["rollback", &expected_snap],
        "zfs rollback @blank",
    )?;
    Ok(())
}

fn mount_remaining_zfs_datasets(boot_identity: &BootIdentity) -> Result<()> {
    let p = &boot_identity.pool_name;
    for (ds, rel_mp) in [
        (format!("{p}/safe/home"), "home"),
        (format!("{p}/safe/data"), "data"),
    ] {
        let dst = Path::new(SYSROOT).join(rel_mp);
        fs::create_dir_all(&dst)?;
        mount(ds.as_str(), dst.as_path(), "zfs", MountFlags::empty(), None)
            .with_context(|| format!("mounting {ds} at {}", dst.display()))?;
    }
    for extra in &boot_identity.extra_datasets {
        let ds = format!("{p}/{}", extra.name);
        let rel = extra.mountpoint.trim_start_matches('/');
        let dst = Path::new(SYSROOT).join(rel);
        fs::create_dir_all(&dst)?;
        mount(ds.as_str(), dst.as_path(), "zfs", MountFlags::empty(), None)
            .with_context(|| format!("mounting extra {ds} at {}", dst.display()))?;
    }
    Ok(())
}

fn mount_surviving_esps(persist_root: &Path, boot_identity: &BootIdentity) -> Result<()> {
    let layout_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(DISK_LAYOUT_REL_PATH))
            .context("reading /persist/var/lib/loam/disk-layout.json")?;
    let layout: DiskLayout =
        serde_json::from_slice(&layout_raw).context("parsing disk-layout.json")?;
    layout.validate()?;

    let mut uuid_to_mount: BTreeMap<String, String> = BTreeMap::new();
    for m in &layout.members {
        uuid_to_mount.insert(m.esp_fat_uuid.to_ascii_uppercase(), m.esp_mount.clone());
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut mounted_esps: BTreeMap<String, PathBuf> = BTreeMap::new();
    loop {
        let candidates =
            scan_gpt_partitions_by_guid(boot_identity.esp_part_num, &GPT_GUID_EF00_ESP);
        for part in candidates {
            if let Ok(uuid) = read_fat32_volume_uuid(&part)
                && let Some(mp) = uuid_to_mount.get(&uuid)
                && !mounted_esps.contains_key(mp)
            {
                let dst = Path::new(SYSROOT).join(mp.trim_start_matches('/'));
                fs::create_dir_all(&dst)?;
                mount(
                    part.as_path(),
                    dst.as_path(),
                    "vfat",
                    MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV,
                    Some(c"umask=0077"),
                )
                .with_context(|| format!("mounting ESP {} at {}", part.display(), dst.display()))?;
                mounted_esps.insert(mp.clone(), part);
            }
        }
        if mounted_esps.len() == uuid_to_mount.len() || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn project_confined_persist_identities(
    persist_root: &Path,
    boot_identity: &BootIdentity,
) -> Result<()> {
    let sysroot_etc = Path::new(SYSROOT).join("etc");

    // 1. Confined machine-id (0444, root-owned, matches config host.machine_id).
    let expected_mid = fs::read_to_string(sysroot_etc.join("machine-id"))
        .context("reading config-projected machine-id")?;
    let persist_mid = read_confined_strict_mode(persist_root, Path::new("etc/machine-id"), 0o444)?;
    ensure!(
        persist_mid == expected_mid.as_bytes(),
        "/persist/etc/machine-id does not match host.machine_id"
    );

    // 2. Confined hostid (0444, root-owned, matches boot_identity.host_id).
    let persist_hostid = read_confined_strict_mode(persist_root, Path::new("etc/hostid"), 0o444)?;
    let expected_hostid = host_id_to_le_bytes(&boot_identity.host_id)?;
    ensure!(
        persist_hostid.as_slice() == expected_hostid.as_slice(),
        "/persist/etc/hostid does not match boot_identity.host_id"
    );
    let hostid_dst = sysroot_etc.join("hostid");
    fs::write(&hostid_dst, &persist_hostid)?;
    fs::set_permissions(&hostid_dst, fs::Permissions::from_mode(0o444))?;

    // 3. Confined SSH host keypair (0755 root-owned dir, 0600 private key, 0644 pubkey).
    verify_root_owned_dir_mode(&persist_root.join("etc/ssh"), 0o755)?;
    let _priv_key = read_confined_strict_mode(
        persist_root,
        Path::new("etc/ssh/ssh_host_ed25519_key"),
        0o600,
    )?;
    let _pub_key = read_confined_strict_mode(
        persist_root,
        Path::new("etc/ssh/ssh_host_ed25519_key.pub"),
        0o644,
    )?;
    let ssh_dst = sysroot_etc.join("ssh");
    fs::create_dir_all(&ssh_dst)?;
    mount(
        persist_root.join("etc/ssh").as_path(),
        ssh_dst.as_path(),
        "",
        MountFlags::BIND,
        None,
    )
    .context("bind-mounting /persist/etc/ssh -> /sysroot/etc/ssh")?;
    Ok(())
}

fn verify_root_owned_dir_mode(dir: &Path, expected_mode: u32) -> Result<()> {
    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {} without following symlinks", dir.display()))?;
    let st = fstat(fd.as_fd())?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::Directory
            && st.st_uid == 0
            && st.st_gid == 0
            && (st.st_mode & 0o7777) == expected_mode,
        "directory {} ownership/mode mismatch (uid={}, gid={}, mode={:o}, expected {:o})",
        dir.display(),
        st.st_uid,
        st.st_gid,
        st.st_mode & 0o7777,
        expected_mode
    );
    Ok(())
}

fn enforce_mounted_store_root_0700(dir: &Path) -> Result<()> {
    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening mounted store root '{}'", dir.display()))?;
    let st_before = fstat(fd.as_fd())?;
    ensure!(
        FileType::from_raw_mode(st_before.st_mode) == FileType::Directory
            && st_before.st_uid == 0
            && st_before.st_gid == 0,
        "mounted store root '{}' must be a root-owned directory (uid={}, gid={})",
        dir.display(),
        st_before.st_uid,
        st_before.st_gid
    );
    fchmod(fd.as_fd(), Mode::from_raw_mode(0o700))
        .with_context(|| format!("fchmod 0700 on mounted store root '{}'", dir.display()))?;
    let st_after = fstat(fd.as_fd())?;
    ensure!(
        FileType::from_raw_mode(st_after.st_mode) == FileType::Directory
            && st_after.st_uid == 0
            && st_after.st_gid == 0
            && (st_after.st_mode & 0o7777) == 0o700,
        "mounted store root '{}' failed 0700 verification (uid={}, gid={}, mode=0{:o})",
        dir.display(),
        st_after.st_uid,
        st_after.st_gid,
        st_after.st_mode & 0o7777
    );
    Ok(())
}

fn read_confined_strict_mode(root: &Path, rel: &Path, expected_mode: u32) -> Result<Vec<u8>> {
    let bytes = read_confined_root_owned_file_under(root, rel)?;
    let meta = fs::symlink_metadata(root.join(rel))?;
    ensure!(
        meta.uid() == 0 && meta.gid() == 0 && (meta.mode() & 0o7777) == expected_mode,
        "file {} mode {:o} != expected {:o}",
        rel.display(),
        meta.mode() & 0o7777,
        expected_mode
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trial_deadline_dropin_uses_absolute_on_boot_sec_from_consumption_timestamp() {
        let now_ns = 12_000_000_001u64; // 12s + 1ns since kernel boot
        let (deadline_ns, deadline_secs) = compute_trial_deadline(now_ns, 30);
        assert_eq!(deadline_ns, 42_000_000_001);
        assert_eq!(deadline_secs, 43);
        let dropin = render_trial_deadline_dropin(deadline_secs);
        assert_eq!(dropin, "[Timer]\nOnBootSec=\nOnBootSec=43s\n");

        // Exact integer second boundary must not over-round.
        let (exact_ns, exact_secs) = compute_trial_deadline(12_000_000_000, 30);
        assert_eq!(exact_ns, 42_000_000_000);
        assert_eq!(exact_secs, 42);
    }
}
