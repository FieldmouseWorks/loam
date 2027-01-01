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
use loam_core::seed::{AuthPolicy, TrustExpectation, verify_seed};
use loam_core::systemd::parse_systemd_timespan_usec;
use rustix::fs::{FileType, Mode, OFlags, fstat, major, minor, openat};

use crate::esp::{
    NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation,
    clear_next_entry_on_mounted_esps, collect_pstore_summary, force_reboot_now, load_disk_layout,
    repair_mounted_esps, stop_trial_watchdog_timer,
};
use crate::i9::{
    VerifiedPoolAndRescue, verify_mounted_esps_rescue_for_i9, verify_pool_i9_base_and_persist,
};
use crate::probes::{
    read_authenticated_boot_inventory_for_seed, verify_critical_health_probes,
    verify_network_reachability,
};

const TRUST_DIR: &str = "/run/loam/trust";
const BOOT_VERIFY_RESULT_FILE: &str = "boot-verify-result.json";
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct TrustAnchor {
    pub(crate) pubkey: [u8; 32],
    pub(crate) expectation: TrustExpectation,
    pub(crate) boot_ctx: BootContext,
    pub(crate) boot_identity: Option<BootIdentity>,
    pub(crate) live_kboot: String,
}

pub(crate) fn load_trust_anchor() -> Result<TrustAnchor> {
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

pub fn run_settle(json_mode: bool) -> Result<()> {
    let anchor = load_trust_anchor()?;

    // M1 DirectSeed or M2 non-ZFS single-disk boot: no ZFS/dual-ESP state.
    if anchor.boot_ctx.boot_mode == BootMode::Seed || anchor.boot_ctx.store_rw_repo_path.is_none() {
        verify_boot_verify_passed(&anchor)?;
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

    match run_settle_m3(&anchor, json_mode) {
        Ok(()) => Ok(()),
        Err(err) if anchor.boot_ctx.boot_selection == BootSelection::PendingTrial => {
            fail_pending_trial_and_reboot(&anchor, &err, json_mode)
        }
        Err(err) => Err(err),
    }
}

fn run_settle_m3(anchor: &TrustAnchor, json_mode: bool) -> Result<()> {
    verify_boot_verify_passed(anchor)?;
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

    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let auth_snapshot = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    let verified_i9 = verify_pool_i9_base_and_persist(
        persist_root,
        boot_identity,
        &auth_snapshot,
        &anchor.boot_ctx.base_erofs_verity_digest,
        &anchor.boot_ctx.store_repo_path,
        &anchor.pubkey,
        &anchor.expectation,
        LOCK_TIMEOUT,
    )?;

    match anchor.boot_ctx.boot_selection {
        BootSelection::PendingTrial => settle_pending_trial(
            anchor,
            boot_identity,
            persist_root,
            auth_snapshot.revision,
            &verified_i9,
            json_mode,
        ),
        BootSelection::Confirmed
        | BootSelection::FallbackPrevious
        | BootSelection::FallbackPinned => {
            reconcile_non_trial_boot(anchor, boot_identity, persist_root, &verified_i9, json_mode)
        }
        BootSelection::DirectSeed => Ok(()),
    }
}

/// Handles `M3_SPEC.md` §6.4 step 4: when PendingTrial verification fails
/// BEFORE deadline, transitions `trial.phase = Failed { reason }` under
/// `authorized.lock`, records `boot-failed.json` idempotently, clears ESP
/// `next_entry`, and immediately reboots into the previous confirmed default.
fn fail_pending_trial_and_reboot(
    anchor: &TrustAnchor,
    failure: &anyhow::Error,
    json_mode: bool,
) -> Result<()> {
    let reason = format!("trial_settle_failed: {failure:#}");
    let Some(consumed_tid) = anchor.boot_ctx.consumed_trial_id.as_deref() else {
        force_reboot_now();
    };
    let Some(persist_str) = anchor.boot_ctx.persist_root.as_deref() else {
        force_reboot_now();
    };
    let persist_root = Path::new(persist_str);
    let timeout = Duration::from_secs(5);

    if let Ok(_esp) = acquire_esp_lock(timeout) {
        let already_promoted = if let (Ok(_sw), Ok(_al)) = (
            acquire_shared_switch_lock(timeout),
            BoundedFlock::acquire_under(persist_root, Path::new(AUTHORIZED_LOCK_REL_PATH), timeout),
        ) {
            if let Ok(raw) =
                read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
                && let Ok(mut auth) = AuthorizedDeployments::from_verified_bytes(&raw)
            {
                if auth.trial.is_none() && auth.active_boot_id == anchor.boot_ctx.boot_id {
                    true
                } else {
                    if auth.trial.as_ref().is_some_and(|t| {
                        t.trial_id == consumed_tid
                            && t.kernel_boot_id.as_deref() == Some(anchor.live_kboot.as_str())
                    }) && auth.fail_trial(consumed_tid, reason.clone()).is_ok()
                        && let Ok(bytes) = auth.to_canonical_bytes()
                    {
                        let _ = write_atomic_durable_under(
                            persist_root,
                            Path::new(AUTHORIZED_REL_PATH),
                            &bytes,
                            0o644,
                        );
                    }
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if already_promoted {
            return Ok(());
        }

        let _ = record_boot_failed_idempotent(
            persist_root,
            BootFailedEntry {
                trial_id: consumed_tid.to_string(),
                boot_id: anchor.boot_ctx.boot_id.clone(),
                seed_sha256: anchor.boot_ctx.booted_seed_sha256.clone(),
                kernel_boot_id: Some(anchor.live_kboot.clone()),
                reason: reason.clone(),
                pstore: None,
            },
        );
        if let Ok(layout) = load_disk_layout(persist_root) {
            let _ = clear_next_entry_on_mounted_esps(&layout);
        }
    }

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": false,
                "action": "trial_failed_rebooting",
                "trial_id": consumed_tid,
                "boot_id": anchor.boot_ctx.boot_id,
                "reason": reason,
            })
        );
    } else {
        eprintln!(
            "loam-boot settle: trial {consumed_tid} failed ({reason}); rebooting to fallback"
        );
    }
    force_reboot_now();
}

fn settle_pending_trial(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    checked_revision: u64,
    verified_i9: &VerifiedPoolAndRescue,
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

    // Verify offline network reachability probe (when declared in boot.json)
    // and critical health probes strictly outside transaction locks (`M3_SPEC.md` §6.4).
    let expected_seed = Some(anchor.boot_ctx.booted_seed_sha256.as_str());
    let boot_inv = read_authenticated_boot_inventory_for_seed(expected_seed)?;
    let network_peer = verify_network_reachability(&boot_inv)?;
    let pre_probe_now_ns = monotonic_now_ns()?;
    let health_budget = Duration::from_nanos(deadline_ns.saturating_sub(pre_probe_now_ns))
        .saturating_sub(Duration::from_secs(2))
        .min(Duration::from_secs(15));
    let verified_health_probes = verify_critical_health_probes(expected_seed, health_budget)?;

    let now_ns = monotonic_now_ns()?;
    let remaining = Duration::from_nanos(deadline_ns.saturating_sub(now_ns)).min(LOCK_TIMEOUT);
    let _esp_lock = acquire_esp_lock(remaining)?;
    // Verify installed rescue manifest & payloads on EVERY mounted ESP under
    // esp.lock BEFORE committing trial promotion (`M3_SPEC.md` §3.3, §6.4).
    let layout = load_disk_layout(persist_root)?;
    verify_mounted_esps_rescue_for_i9(
        &layout,
        &verified_i9.rescue_manifest,
        &verified_i9.rescue_manifest_bytes,
    )?;

    let _sw_lock = acquire_shared_switch_lock(remaining)?;
    let _auth_lock =
        BoundedFlock::acquire_under(persist_root, Path::new(AUTHORIZED_LOCK_REL_PATH), remaining)
            .map_err(|e| anyhow::anyhow!("acquiring authorized.lock: {e}"))?;

    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;
    ensure!(
        authorized.revision == checked_revision,
        "authorized.json revision drifted from {checked_revision} to {} before trial promotion commit",
        authorized.revision
    );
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

    publish_boot_settled_marker(anchor, consumed_tid, settled_revision)?;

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
                "pool_health": verified_i9.pool_health,
                "network_probe_peer": network_peer,
                "health_probes": verified_health_probes,
                "synced_esps": synced_esps,
            })
        );
    }
    Ok(())
}

fn publish_boot_settled_marker(
    anchor: &TrustAnchor,
    consumed_tid: &str,
    settled_revision: u64,
) -> Result<()> {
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
    )
}

fn reconcile_non_trial_boot(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    verified_i9: &VerifiedPoolAndRescue,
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

    let _esp_audit_lock = acquire_esp_lock(LOCK_TIMEOUT)?;
    let exp = build_canonical_esp_expectation(
        persist_root,
        &authorized,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let audit = audit_mounted_esps(&layout, &exp, &NextEntryExpectation::Empty)?;

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "settled_confirmed_or_fallback",
                "boot_id": anchor.boot_ctx.boot_id,
                "boot_selection": anchor.boot_ctx.boot_selection,
                "reconciled_trial_id": reconciled_trial_id,
                "pool_health": verified_i9.pool_health,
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
        let policy = AuthPolicy {
            format: 1,
            min_policy_epoch: authorized.min_policy_epoch,
            authorized_seeds: Some(vec![digest.clone()]),
        };
        let seed = verify_seed(
            &bytes,
            &digest,
            &anchor.pubkey,
            &anchor.expectation,
            Some(&policy),
        )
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
