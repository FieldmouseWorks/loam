//! Baseline `status`, `settle`, `internal-trial-timeout`, and `repair-esp`
//! flows for `loam-boot` (`M3_SPEC.md` §6.3, §6.4).

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR, TrialPhase,
};
use loam_core::boot_trial::{
    BOOT_FAILED_REL_PATH, BOOT_SETTLED_FILE, BOOT_SETTLED_SCHEMA, BootFailedEntry, BootFailedLog,
    BootSettledMarker, RUN_LOAM_ROOT, acquire_esp_lock, acquire_shared_switch_lock,
    read_verified_boot_settled,
};
use loam_core::disk::{BootIdentity, host_id_to_le_bytes};
use loam_core::durable::{
    BoundedFlock, kernel_boot_id, monotonic_now_ns, read_confined_file_checked,
    read_confined_root_owned_file_under, write_atomic_durable_under,
    write_atomic_durable_under_with_pre_rename_check,
};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::{
    ActiveWatchdogContext, BOOT_CONTEXT_SCHEMA, BOOT_VERIFY_SCHEMA, BootContext, BootMode,
    BootSelection, BootVerifyResult, resolve_watchdog_sysfs_dir,
};
use loam_core::seed::{TrustExpectation, verify_seed};
use loam_core::systemd::parse_systemd_timespan_usec;
use loam_core::zfs_compat::{
    ZFS_FEATURES_USR_REL, ZfsFeaturesManifest, parse_zpool_get_all_output,
    verify_pool_feature_compatibility,
};
use rustix::fs::{FileType, Mode, OFlags, fstat, major, minor, openat};
use serde::Serialize;

use crate::esp::{
    EspAuditSummary, audit_mounted_esps, build_canonical_esp_expectation,
    clear_next_entry_on_mounted_esps, collect_pstore_summary, force_reboot_now, load_disk_layout,
    query_zpool_health_and_properties, repair_mounted_esps, stop_trial_watchdog_timer,
};

const TRUST_DIR: &str = "/run/loam/trust";
const BOOT_VERIFY_RESULT_FILE: &str = "boot-verify-result.json";
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

struct TrustAnchor {
    pubkey: [u8; 32],
    expectation: TrustExpectation,
    boot_ctx: BootContext,
    boot_identity: Option<BootIdentity>,
    live_kboot: String,
}

#[derive(Debug, Serialize)]
struct StatusReport {
    ok: bool,
    boot_mode: BootMode,
    boot_selection: BootSelection,
    boot_id: String,
    kernel_boot_id: String,
    booted_seed_sha256: String,
    boot_settled: bool,
    booted_non_active_fallback: bool,
    active_boot_id: Option<String>,
    authorized_revision: Option<u64>,
    pool_health: Option<String>,
    watchdog_active: Option<bool>,
    esp_audit: Option<EspAuditSummary>,
}

fn load_trust_anchor() -> Result<TrustAnchor> {
    let live_kboot = kernel_boot_id()?;
    let trust_dir = Path::new(TRUST_DIR);
    let pk_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("pubkey.ed25519"))?;
    let pubkey: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("trusted pubkey.ed25519 must be 32 bytes"))?;
    let expect_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("expect.json"))?;
    let expectation: TrustExpectation =
        serde_json::from_slice(&expect_bytes).context("parsing expect.json")?;
    let ctx_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("boot-context.json"))?;
    let boot_ctx: BootContext =
        serde_json::from_slice(&ctx_bytes).context("parsing boot-context.json")?;
    ensure!(
        boot_ctx.schema == BOOT_CONTEXT_SCHEMA,
        "unsupported boot-context.json schema {}",
        boot_ctx.schema
    );
    ensure!(
        boot_ctx.kernel_boot_id == live_kboot,
        "boot-context kernel_boot_id '{}' != live '{live_kboot}'",
        boot_ctx.kernel_boot_id
    );

    let boot_identity =
        match read_confined_file_checked(trust_dir, Path::new("boot-identity.json"), true, true)? {
            Some(raw) => {
                let id: BootIdentity =
                    serde_json::from_slice(&raw).context("parsing trusted boot-identity.json")?;
                id.validate()?;
                Some(id)
            }
            None => None,
        };

    Ok(TrustAnchor {
        pubkey,
        expectation,
        boot_ctx,
        boot_identity,
        live_kboot,
    })
}

fn verify_boot_verify_passed(anchor: &TrustAnchor) -> Result<()> {
    let raw = read_confined_root_owned_file_under(
        Path::new(RUN_LOAM_ROOT),
        Path::new(BOOT_VERIFY_RESULT_FILE),
    )
    .context("reading /run/loam/boot-verify-result.json")?;
    let res: BootVerifyResult =
        serde_json::from_slice(&raw).context("parsing boot-verify-result.json")?;
    ensure!(
        res.schema == BOOT_VERIFY_SCHEMA
            && res.ok
            && res.kernel_boot_id == anchor.live_kboot
            && res.boot_id == anchor.boot_ctx.boot_id
            && res.booted_seed_sha256 == anchor.boot_ctx.booted_seed_sha256,
        "boot-verify-result.json did not pass for active boot (ok={}, err={:?})",
        res.ok,
        res.error
    );
    Ok(())
}

/// Verifies the identity-pinned hardware watchdog is active, `nowayout=1`,
/// held open by PID 1 at exact `(major, minor)`, and matches systemd's
/// `RuntimeWatchdogUSec` (`M3_SPEC.md` §5.1, §6.4).
pub fn verify_active_hardware_watchdog(w: &ActiveWatchdogContext) -> Result<()> {
    let sys_root = Path::new("/sys/class/watchdog");
    let resolved = resolve_watchdog_sysfs_dir(sys_root, &w.identity)
        .context("re-resolving identity-pinned hardware watchdog in sysfs")?;
    ensure!(
        resolved.dev_path == w.dev_path && resolved.major == w.major && resolved.minor == w.minor,
        "resolved watchdog {:?} ({}:{}) != boot-context {:?} ({}:{})",
        resolved.dev_path,
        resolved.major,
        resolved.minor,
        w.dev_path,
        w.major,
        w.minor
    );

    let dev_sys_dir = sys_root.join(&resolved.sysfs_name);
    let state = fs::read_to_string(dev_sys_dir.join("state"))
        .with_context(|| format!("reading {}/state", dev_sys_dir.display()))?;
    ensure!(
        state.trim() == "active",
        "watchdog {} state is '{}', expected 'active'",
        resolved.dev_path,
        state.trim()
    );
    let nowayout = fs::read_to_string(dev_sys_dir.join("nowayout"))
        .with_context(|| format!("reading {}/nowayout", dev_sys_dir.display()))?;
    ensure!(
        nowayout.trim() == "1",
        "watchdog {} nowayout is '{}', expected '1'",
        resolved.dev_path,
        nowayout.trim()
    );

    ensure!(
        pid1_holds_char_device(w.major, w.minor)?,
        "PID 1 does not hold an open character-device fd for {} ({}:{})",
        w.dev_path,
        w.major,
        w.minor
    );

    let out = Command::new("/usr/bin/systemctl")
        .args(["show", "--property=RuntimeWatchdogUSec", "--value"])
        .output()
        .context("querying systemd RuntimeWatchdogUSec")?;
    ensure!(
        out.status.success(),
        "systemctl show RuntimeWatchdogUSec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let actual_usec = if let Ok(raw) = val_str.parse::<u64>() {
        raw
    } else {
        parse_systemd_timespan_usec(&val_str)
            .with_context(|| format!("parsing RuntimeWatchdogUSec '{val_str}'"))?
    };
    let expected_usec = u64::from(w.runtime_timeout_secs) * 1_000_000;
    ensure!(
        actual_usec == expected_usec,
        "systemd RuntimeWatchdogUSec {actual_usec} != expected {expected_usec} ('{val_str}')"
    );
    Ok(())
}

fn pid1_holds_char_device(expected_major: u32, expected_minor: u32) -> Result<bool> {
    let fd_dir = Path::new("/proc/1/fd");
    let entries = fs::read_dir(fd_dir).context("reading /proc/1/fd")?;
    for entry in entries.flatten() {
        let p = entry.path();
        // Follow the /proc/1/fd/<N> magic link with stat (not lstat) to verify
        // the underlying open file is the exact character device (major, minor).
        let Ok(fd) = openat(
            rustix::fs::CWD,
            &p,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(st) = fstat(fd.as_fd()) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice
            && major(st.st_rdev) == expected_major
            && minor(st.st_rdev) == expected_minor
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_hostid_matches(boot_identity: &BootIdentity) -> Result<()> {
    let expected = host_id_to_le_bytes(&boot_identity.host_id)?;
    let actual = fs::read("/etc/hostid").context("reading /etc/hostid")?;
    ensure!(
        actual.as_slice() == expected.as_slice(),
        "/etc/hostid bytes {:?} != expected {:?}",
        actual,
        expected
    );
    Ok(())
}

fn verify_booted_pool_i9(boot_identity: &BootIdentity) -> Result<String> {
    let (health, props_text) = query_zpool_health_and_properties(&boot_identity.pool_name)?;
    let feat_bytes =
        read_confined_root_owned_file_under(Path::new("/usr"), Path::new(ZFS_FEATURES_USR_REL))
            .context("reading /usr/share/loam/zfs-features.json")?;
    let feat_manifest: ZfsFeaturesManifest =
        serde_json::from_slice(&feat_bytes).context("parsing /usr/share/loam/zfs-features.json")?;
    feat_manifest.validate()?;
    let parsed_pool = parse_zpool_get_all_output(&props_text)?;
    verify_pool_feature_compatibility(
        &parsed_pool,
        &boot_identity.pool_compatibility,
        &boot_identity.pinned_profile_feature_guids,
        &feat_manifest.supported_rw_features,
        &[("booted base", &feat_manifest.supported_rw_features)],
    )?;
    Ok(health)
}

pub fn run_status(json_mode: bool) -> Result<()> {
    let anchor = load_trust_anchor()?;
    let boot_settled = anchor
        .boot_ctx
        .consumed_trial_id
        .as_deref()
        .is_some_and(|tid| {
            read_verified_boot_settled(
                Path::new(RUN_LOAM_ROOT),
                &anchor.live_kboot,
                &anchor.boot_ctx.boot_id,
                &anchor.boot_ctx.booted_seed_sha256,
                tid,
            )
            .is_ok()
        });

    let mut active_boot_id = None;
    let mut authorized_revision = None;
    let mut booted_non_active_fallback = false;
    let mut pool_health = None;
    let mut esp_audit = None;

    if let Some(persist_str) = anchor.boot_ctx.persist_root.as_deref() {
        let persist_root = Path::new(persist_str);
        if let Ok(raw) =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
            && let Ok(auth) = AuthorizedDeployments::from_verified_bytes(&raw)
        {
            booted_non_active_fallback = auth.active_boot_id != anchor.boot_ctx.boot_id
                && matches!(
                    anchor.boot_ctx.boot_selection,
                    BootSelection::FallbackPrevious | BootSelection::FallbackPinned
                );
            active_boot_id = Some(auth.active_boot_id.clone());
            authorized_revision = Some(auth.revision);

            if let Some(id) = anchor.boot_identity.as_ref() {
                pool_health = verify_booted_pool_i9(id).ok();
                if let Ok(layout) = load_disk_layout(persist_root)
                    && let Ok(exp) = build_canonical_esp_expectation(
                        persist_root,
                        &auth,
                        id,
                        &anchor.pubkey,
                        &anchor.expectation,
                    )
                {
                    esp_audit = audit_mounted_esps(&layout, &exp, false).ok();
                }
            }
        }
    }

    let watchdog_active = anchor
        .boot_ctx
        .watchdog
        .as_ref()
        .map(|w| verify_active_hardware_watchdog(w).is_ok());

    let report = StatusReport {
        ok: true,
        boot_mode: anchor.boot_ctx.boot_mode,
        boot_selection: anchor.boot_ctx.boot_selection,
        boot_id: anchor.boot_ctx.boot_id,
        kernel_boot_id: anchor.live_kboot,
        booted_seed_sha256: anchor.boot_ctx.booted_seed_sha256,
        boot_settled,
        booted_non_active_fallback,
        active_boot_id,
        authorized_revision,
        pool_health,
        watchdog_active,
        esp_audit,
    };

    if json_mode {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "boot_id={} selection={:?} active={:?} pool={:?} watchdog={:?}",
            report.boot_id,
            report.boot_selection,
            report.active_boot_id,
            report.pool_health,
            report.watchdog_active
        );
    }
    Ok(())
}

pub fn run_settle(json_mode: bool) -> Result<()> {
    let anchor = load_trust_anchor()?;
    verify_boot_verify_passed(&anchor)?;

    // M1 DirectSeed or M2 non-ZFS single-disk boot: no ZFS/dual-ESP state.
    if anchor.boot_ctx.boot_mode == BootMode::Seed || anchor.boot_ctx.store_rw_repo_path.is_none() {
        if json_mode {
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "mode": "non_zfs_noop",
                    "boot_id": anchor.boot_ctx.boot_id,
                })
            );
        }
        return Ok(());
    }

    let boot_identity = anchor
        .boot_identity
        .as_ref()
        .context("M3 ZFS boot missing trusted /run/loam/trust/boot-identity.json")?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("M3 ZFS boot missing persist_root")?,
    );

    verify_hostid_matches(boot_identity)?;
    let wdt = anchor
        .boot_ctx
        .watchdog
        .as_ref()
        .context("M3 ZFS boot missing active watchdog context in boot-context.json")?;
    verify_active_hardware_watchdog(wdt)?;
    let pool_health = verify_booted_pool_i9(boot_identity)?;

    match anchor.boot_ctx.boot_selection {
        BootSelection::PendingTrial => settle_pending_trial(
            &anchor,
            boot_identity,
            persist_root,
            &pool_health,
            json_mode,
        ),
        BootSelection::Confirmed
        | BootSelection::FallbackPrevious
        | BootSelection::FallbackPinned => reconcile_non_trial_boot(
            &anchor,
            boot_identity,
            persist_root,
            &pool_health,
            json_mode,
        ),
        BootSelection::DirectSeed => Ok(()),
    }
}

fn settle_pending_trial(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    pool_health: &str,
    json_mode: bool,
) -> Result<()> {
    let consumed_tid = anchor
        .boot_ctx
        .consumed_trial_id
        .as_deref()
        .context("PendingTrial boot-context missing consumed_trial_id")?;
    let deadline_ns = anchor
        .boot_ctx
        .trial_deadline_mono_ns
        .context("PendingTrial boot-context missing trial_deadline_mono_ns")?;

    let now_ns = monotonic_now_ns()?;
    let remaining = Duration::from_nanos(deadline_ns.saturating_sub(now_ns)).min(LOCK_TIMEOUT);
    let _esp_lock = acquire_esp_lock(remaining)?;
    let _sw_lock = acquire_shared_switch_lock(remaining)?;
    let _auth_lock =
        BoundedFlock::acquire_under(persist_root, Path::new(AUTHORIZED_LOCK_REL_PATH), remaining)
            .map_err(|e| anyhow::anyhow!("acquiring authorized.lock: {e}"))?;

    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;
    let trial = authorized
        .trial
        .as_ref()
        .context("authorized.json missing active trial record for promotion")?;
    ensure!(
        trial.boot_id == anchor.boot_ctx.boot_id
            && trial.seed_sha256 == anchor.boot_ctx.booted_seed_sha256,
        "trial record ({}, {}) does not match booted context ({}, {})",
        trial.boot_id,
        trial.seed_sha256,
        anchor.boot_ctx.boot_id,
        anchor.boot_ctx.booted_seed_sha256
    );
    let seed_epochs = collect_all_authorized_seed_epochs(anchor, persist_root, &authorized)?;

    authorized.commit_trial_promotion(consumed_tid, &anchor.live_kboot, &seed_epochs)?;
    let auth_bytes = authorized.to_canonical_bytes()?;
    write_atomic_durable_under_with_pre_rename_check(
        persist_root,
        Path::new(AUTHORIZED_REL_PATH),
        &auth_bytes,
        0o644,
        || {
            let now = monotonic_now_ns()?;
            ensure!(
                now < deadline_ns,
                "trial settle deadline expired immediately before commit ({now} >= {deadline_ns})"
            );
            Ok(())
        },
    )?;

    let settled_revision = authorized.revision;
    drop(_auth_lock);
    drop(_sw_lock);

    let marker = BootSettledMarker {
        schema: BOOT_SETTLED_SCHEMA,
        kernel_boot_id: anchor.live_kboot.clone(),
        boot_id: anchor.boot_ctx.boot_id.clone(),
        seed_sha256: anchor.boot_ctx.booted_seed_sha256.clone(),
        trial_id: consumed_tid.to_string(),
        settled_revision,
    };
    marker.validate()?;
    write_atomic_durable_under(
        Path::new(RUN_LOAM_ROOT),
        Path::new(BOOT_SETTLED_FILE),
        &to_jcs_bytes(&marker)?,
        0o644,
    )?;

    let layout = load_disk_layout(persist_root)?;
    let exp = build_canonical_esp_expectation(
        persist_root,
        &authorized,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let synced_esps = repair_mounted_esps(persist_root, &layout, &exp, true)?;
    drop(_esp_lock);
    stop_trial_watchdog_timer();

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "promoted_trial",
                "boot_id": anchor.boot_ctx.boot_id,
                "trial_id": consumed_tid,
                "authorized_revision": settled_revision,
                "pool_health": pool_health,
                "synced_esps": synced_esps,
            })
        );
    }
    Ok(())
}

fn reconcile_non_trial_boot(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    pool_health: &str,
    json_mode: bool,
) -> Result<()> {
    let layout = load_disk_layout(persist_root)?;

    // Check if an abandoned/failed trial record needs 3-phase reconciliation.
    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;
    let mut reconciled_trial_id = None;

    if let Some(trial) = authorized.trial.clone() {
        // Phase 1: Defensive durable invalidation to Failed if still Arming|Armed|Consumed.
        let reason = match &trial.phase {
            TrialPhase::Failed { reason } => reason.clone(),
            _ => {
                let _sw = acquire_shared_switch_lock(LOCK_TIMEOUT)?;
                let _al = BoundedFlock::acquire_under(
                    persist_root,
                    Path::new(AUTHORIZED_LOCK_REL_PATH),
                    LOCK_TIMEOUT,
                )
                .map_err(|e| anyhow::anyhow!("acquiring authorized.lock: {e}"))?;
                let fresh_raw = read_confined_root_owned_file_under(
                    persist_root,
                    Path::new(AUTHORIZED_REL_PATH),
                )?;
                let mut fresh = AuthorizedDeployments::from_verified_bytes(&fresh_raw)?;
                let r = "abandoned_trial_reconciled_in_userspace".to_string();
                if let Some(t) = fresh.trial.as_ref()
                    && t.trial_id == trial.trial_id
                    && !matches!(t.phase, TrialPhase::Failed { .. })
                {
                    fresh.fail_trial(&trial.trial_id, r.clone())?;
                    write_atomic_durable_under(
                        persist_root,
                        Path::new(AUTHORIZED_REL_PATH),
                        &fresh.to_canonical_bytes()?,
                        0o644,
                    )?;
                }
                authorized = fresh;
                r
            }
        };

        // Phase 2: Idempotent boot-failed.json record + ESP next_entry cleanup under esp.lock.
        let _esp = acquire_esp_lock(LOCK_TIMEOUT)?;
        let pstore = collect_pstore_summary();
        record_boot_failed_idempotent(
            persist_root,
            BootFailedEntry {
                trial_id: trial.trial_id.clone(),
                boot_id: trial.boot_id.clone(),
                seed_sha256: trial.seed_sha256.clone(),
                kernel_boot_id: trial.kernel_boot_id.clone(),
                reason,
                pstore,
            },
        )?;
        let _ = clear_next_entry_on_mounted_esps(&layout)?;
        drop(_esp);

        // Phase 3: Clear trial = None under switch.lock -> authorized.lock.
        let _sw = acquire_shared_switch_lock(LOCK_TIMEOUT)?;
        let _al = BoundedFlock::acquire_under(
            persist_root,
            Path::new(AUTHORIZED_LOCK_REL_PATH),
            LOCK_TIMEOUT,
        )
        .map_err(|e| anyhow::anyhow!("acquiring authorized.lock: {e}"))?;
        let fresh_raw =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
        let mut fresh = AuthorizedDeployments::from_verified_bytes(&fresh_raw)?;
        if fresh.trial.as_ref().is_some_and(|t| {
            t.trial_id == trial.trial_id && matches!(t.phase, TrialPhase::Failed { .. })
        }) {
            fresh.clear_failed_trial(&trial.trial_id)?;
            write_atomic_durable_under(
                persist_root,
                Path::new(AUTHORIZED_REL_PATH),
                &fresh.to_canonical_bytes()?,
                0o644,
            )?;
            reconciled_trial_id = Some(trial.trial_id);
            authorized = fresh;
        }
    }

    let exp = build_canonical_esp_expectation(
        persist_root,
        &authorized,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let audit = audit_mounted_esps(&layout, &exp, true)?;

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "settled_confirmed_or_fallback",
                "boot_id": anchor.boot_ctx.boot_id,
                "boot_selection": anchor.boot_ctx.boot_selection,
                "reconciled_trial_id": reconciled_trial_id,
                "pool_health": pool_health,
                "esp_audit": audit,
            })
        );
    }
    Ok(())
}

pub fn run_internal_trial_timeout() -> Result<()> {
    let anchor = load_trust_anchor()?;
    if anchor.boot_ctx.boot_selection != BootSelection::PendingTrial {
        return Ok(());
    }
    let Some(consumed_tid) = anchor.boot_ctx.consumed_trial_id.as_deref() else {
        force_reboot_now();
    };
    let Some(persist_str) = anchor.boot_ctx.persist_root.as_deref() else {
        force_reboot_now();
    };
    let persist_root = Path::new(persist_str);

    let timeout = Duration::from_secs(5);
    let _al = match BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        timeout,
    ) {
        Ok(g) => g,
        Err(_) => force_reboot_now(),
    };
    let Ok(raw) = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
    else {
        force_reboot_now();
    };
    let Ok(mut auth) = AuthorizedDeployments::from_verified_bytes(&raw) else {
        force_reboot_now();
    };

    // Settler already won the commit point before timeout fired.
    if auth.trial.is_none() && auth.active_boot_id == anchor.boot_ctx.boot_id {
        return Ok(());
    }

    if let Some(t) = auth.trial.as_ref()
        && t.trial_id == consumed_tid
        && t.kernel_boot_id.as_deref() == Some(anchor.live_kboot.as_str())
        && auth
            .fail_trial(consumed_tid, "trial_settle_timeout".to_string())
            .is_ok()
        && let Ok(bytes) = auth.to_canonical_bytes()
    {
        let _ =
            write_atomic_durable_under(persist_root, Path::new(AUTHORIZED_REL_PATH), &bytes, 0o644);
    }
    drop(_al);

    let _ = record_boot_failed_idempotent(
        persist_root,
        BootFailedEntry {
            trial_id: consumed_tid.to_string(),
            boot_id: anchor.boot_ctx.boot_id.clone(),
            seed_sha256: anchor.boot_ctx.booted_seed_sha256.clone(),
            kernel_boot_id: Some(anchor.live_kboot.clone()),
            reason: "trial_settle_timeout".to_string(),
            pstore: None,
        },
    );
    if let Ok(layout) = load_disk_layout(persist_root) {
        let _ = clear_next_entry_on_mounted_esps(&layout);
    }
    force_reboot_now();
}

pub fn run_repair_esp(json_mode: bool) -> Result<()> {
    let anchor = load_trust_anchor()?;
    let boot_identity = anchor
        .boot_identity
        .as_ref()
        .context("repair-esp requires trusted /run/loam/trust/boot-identity.json")?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("repair-esp requires persist_root")?,
    );
    let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;
    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let auth = AuthorizedDeployments::from_verified_bytes(&raw)?;
    let layout = load_disk_layout(persist_root)?;
    let exp = build_canonical_esp_expectation(
        persist_root,
        &auth,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let clear_next = auth.trial.is_none();
    let synced = repair_mounted_esps(persist_root, &layout, &exp, clear_next)?;
    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "synced_esps": synced,
                "grub_cfg_sha256": exp.grub_cfg_sha256,
                "cleared_next_entry": clear_next,
            })
        );
    } else {
        println!("repaired ESPs: {}", synced.join(", "));
    }
    Ok(())
}

fn collect_all_authorized_seed_epochs(
    anchor: &TrustAnchor,
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
) -> Result<BTreeMap<String, u64>> {
    let mut epochs = BTreeMap::new();
    for digest in authorized.all_authorized_seed_digests() {
        let rel = Path::new(SEEDS_REL_DIR).join(format!("{digest}.json"));
        let bytes = read_confined_root_owned_file_under(persist_root, &rel)
            .with_context(|| format!("reading authorized seed {digest}"))?;
        let seed = verify_seed(&bytes, &digest, &anchor.pubkey, &anchor.expectation, None)
            .map_err(|e| anyhow::anyhow!("verifying authorized seed {digest}: {e}"))?;
        epochs.insert(digest, seed.policy_epoch);
    }
    Ok(epochs)
}

fn record_boot_failed_idempotent(persist_root: &Path, entry: BootFailedEntry) -> Result<()> {
    let mut log = match read_confined_file_checked(
        persist_root,
        Path::new(BOOT_FAILED_REL_PATH),
        true,
        true,
    )? {
        Some(raw) => serde_json::from_slice(&raw).context("parsing boot-failed.json")?,
        None => BootFailedLog::default(),
    };
    if log.record_idempotent(entry)? {
        write_atomic_durable_under(
            persist_root,
            Path::new(BOOT_FAILED_REL_PATH),
            &to_jcs_bytes(&log)?,
            0o644,
        )?;
    }
    Ok(())
}
