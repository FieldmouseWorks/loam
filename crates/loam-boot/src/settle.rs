//! Baseline `status`, `settle`, `internal-trial-timeout`, and `repair-esp`
//! flows for `loam-boot` (`M3_SPEC.md` §6.3, §6.4).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR, TrialPhase,
};
use loam_core::boot_trial::{
    BOOT_FAILED_REL_PATH, BOOT_SETTLED_FILE, BOOT_SETTLED_SCHEMA, BootFailedEntry, BootFailedLog,
    BootSettledMarker, RUN_LOAM_ROOT, acquire_esp_lock, acquire_shared_switch_lock,
};
use loam_core::disk::BootIdentity;
use loam_core::durable::{
    BoundedFlock, kernel_boot_id, monotonic_now_ns, read_confined_file_checked,
    read_confined_root_owned_file_under, write_atomic_durable_under,
    write_atomic_durable_under_with_pre_rename_check,
};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::{BOOT_CONTEXT_SCHEMA, BootContext, BootMode, BootSelection};
use loam_core::seed::{AuthPolicy, TrustExpectation, verify_seed};

use crate::esp::{
    NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation,
    clear_next_entry_on_mounted_esps, collect_pstore_summary, force_reboot_now, load_disk_layout,
    repair_mounted_esps, stop_trial_watchdog_timer,
};
use crate::i9::{
    VerifiedPoolAndRescue, verify_mounted_esps_rescue_for_i9, verify_pool_i9_base_and_persist,
};
use crate::probes::{
    read_authenticated_boot_inventory_from, verify_active_hardware_watchdog,
    verify_boot_verify_passed, verify_critical_health_probes_in, verify_current_product_mounts,
    verify_hostid_matches, verify_network_reachability,
};

const TRUST_DIR: &str = "/run/loam/trust";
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

/// Distinguishes pre-commit settlement errors (which MUST fail the pending
/// trial and reboot to the previous default) from post-commit errors AFTER
/// promotion is durably committed in `authorized.json` (which MUST propagate
/// without rebooting or masking the error, `S6`).
enum SettleError {
    PreCommit(anyhow::Error),
    PostCommit(anyhow::Error),
}

impl From<anyhow::Error> for SettleError {
    fn from(err: anyhow::Error) -> Self {
        Self::PreCommit(err)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PendingTrialResolution {
    PendingForThisBoot,
    AlreadyPromotedNoNewTrial {
        revision: u64,
    },
    AlreadyPromotedNewerTrialArmed {
        revision: u64,
        newer_trial_id: String,
    },
    Unexpected(String),
}

fn classify_pending_trial_state(
    auth: &AuthorizedDeployments,
    booted_boot_id: &str,
    booted_seed_sha256: &str,
    consumed_tid: &str,
    live_kboot: &str,
) -> PendingTrialResolution {
    if let Some(trial) = &auth.trial {
        if trial.trial_id == consumed_tid {
            if trial.phase == TrialPhase::Consumed
                && trial.boot_id == booted_boot_id
                && trial.seed_sha256 == booted_seed_sha256
                && trial.kernel_boot_id.as_deref() == Some(live_kboot)
            {
                return PendingTrialResolution::PendingForThisBoot;
            }
            return PendingTrialResolution::Unexpected(format!(
                "matching trial_id '{consumed_tid}' is not Consumed for this boot (phase={:?}, boot_id={}, seed={}, kboot={:?})",
                trial.phase, trial.boot_id, trial.seed_sha256, trial.kernel_boot_id
            ));
        }
        if auth.active_boot_id == booted_boot_id {
            return PendingTrialResolution::AlreadyPromotedNewerTrialArmed {
                revision: auth.revision,
                newer_trial_id: trial.trial_id.clone(),
            };
        }
        return PendingTrialResolution::Unexpected(format!(
            "authorized.json tracks unrelated trial '{}' while active_boot_id is '{}'",
            trial.trial_id, auth.active_boot_id
        ));
    }
    if auth.active_boot_id == booted_boot_id {
        return PendingTrialResolution::AlreadyPromotedNoNewTrial {
            revision: auth.revision,
        };
    }
    PendingTrialResolution::Unexpected(format!(
        "authorized.json has no trial record and active_boot_id '{}' != booted '{booted_boot_id}'",
        auth.active_boot_id
    ))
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
        Err(SettleError::PreCommit(err))
            if anchor.boot_ctx.boot_selection == BootSelection::PendingTrial =>
        {
            fail_pending_trial_and_reboot(&anchor, &err, json_mode)
        }
        Err(SettleError::PreCommit(err)) | Err(SettleError::PostCommit(err)) => Err(err),
    }
}

fn run_settle_m3(anchor: &TrustAnchor, json_mode: bool) -> std::result::Result<(), SettleError> {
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
            &auth_snapshot,
            &verified_i9,
            json_mode,
        ),
        BootSelection::Confirmed
        | BootSelection::FallbackPrevious
        | BootSelection::FallbackPinned => {
            reconcile_non_trial_boot(anchor, boot_identity, persist_root, &verified_i9, json_mode)
                .map_err(SettleError::PreCommit)
        }
        BootSelection::DirectSeed => Ok(()),
    }
}

/// Handles `M3_SPEC.md` §6.4 step 4 strictly for pre-commit PendingTrial
/// failures: under `esp.lock -> switch.lock -> authorized.lock`, verifies the
/// exact consumed trial for this boot is STILL active before marking Failed,
/// recording `boot-failed.json`, clearing ESP `next_entry`, and rebooting (`S6`/`S7`).
fn fail_pending_trial_and_reboot(
    anchor: &TrustAnchor,
    failure: &anyhow::Error,
    json_mode: bool,
) -> Result<()> {
    let reason = format!("trial_settle_failed: {failure:#}");
    let Some(consumed_tid) = anchor.boot_ctx.consumed_trial_id.as_deref() else {
        return Err(anyhow::anyhow!(
            "cannot fail pending trial without consumed_trial_id: {reason}"
        ));
    };
    let Some(persist_str) = anchor.boot_ctx.persist_root.as_deref() else {
        return Err(anyhow::anyhow!(
            "cannot fail pending trial without persist_root: {reason}"
        ));
    };
    let persist_root = Path::new(persist_str);
    let timeout = Duration::from_secs(5);

    let _esp = acquire_esp_lock(timeout)?;
    let should_fail_and_reboot = {
        let _sw = acquire_shared_switch_lock(timeout)?;
        let _al =
            BoundedFlock::acquire_under(persist_root, Path::new(AUTHORIZED_LOCK_REL_PATH), timeout)
                .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for trial failure: {e}"))?;
        let raw =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
        let mut auth = AuthorizedDeployments::from_verified_bytes(&raw)?;
        match classify_pending_trial_state(
            &auth,
            &anchor.boot_ctx.boot_id,
            &anchor.boot_ctx.booted_seed_sha256,
            consumed_tid,
            &anchor.live_kboot,
        ) {
            PendingTrialResolution::PendingForThisBoot => {
                auth.fail_trial(consumed_tid, reason.clone())?;
                write_atomic_durable_under(
                    persist_root,
                    Path::new(AUTHORIZED_REL_PATH),
                    &auth.to_canonical_bytes()?,
                    0o644,
                )?;
                true
            }
            PendingTrialResolution::AlreadyPromotedNoNewTrial { .. }
            | PendingTrialResolution::AlreadyPromotedNewerTrialArmed { .. }
            | PendingTrialResolution::Unexpected(_) => false,
        }
    };

    if !should_fail_and_reboot {
        return Err(anyhow::anyhow!(
            "trial {consumed_tid} is not the active pending trial; skipping failure reboot: {reason}"
        ));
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

fn complete_already_promoted_session(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    consumed_tid: &str,
    resolution: PendingTrialResolution,
    json_mode: bool,
) -> std::result::Result<(), SettleError> {
    match resolution {
        PendingTrialResolution::AlreadyPromotedNewerTrialArmed {
            revision,
            newer_trial_id,
        } => {
            publish_boot_settled_marker(anchor, consumed_tid, revision)
                .map_err(SettleError::PostCommit)?;
            stop_trial_watchdog_timer();
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "action": "already_promoted_newer_trial_armed",
                        "boot_id": anchor.boot_ctx.boot_id,
                        "trial_id": consumed_tid,
                        "newer_trial_id": newer_trial_id,
                        "authorized_revision": revision,
                    })
                );
            }
            Ok(())
        }
        PendingTrialResolution::AlreadyPromotedNoNewTrial { revision } => {
            let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT).map_err(SettleError::PostCommit)?;
            let layout = load_disk_layout(persist_root).map_err(SettleError::PostCommit)?;
            let fresh_raw =
                read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
                    .map_err(SettleError::PostCommit)?;
            let fresh_auth = AuthorizedDeployments::from_verified_bytes(&fresh_raw)
                .map_err(SettleError::PostCommit)?;
            if fresh_auth.trial.is_some() {
                publish_boot_settled_marker(anchor, consumed_tid, fresh_auth.revision)
                    .map_err(SettleError::PostCommit)?;
                stop_trial_watchdog_timer();
                return Ok(());
            }
            publish_boot_settled_marker(anchor, consumed_tid, revision)
                .map_err(SettleError::PostCommit)?;
            let exp = build_canonical_esp_expectation(
                persist_root,
                &fresh_auth,
                boot_identity,
                &anchor.pubkey,
                &anchor.expectation,
            )
            .map_err(SettleError::PostCommit)?;
            let synced_esps = repair_mounted_esps(persist_root, &layout, &exp, true)
                .map_err(SettleError::PostCommit)?;
            stop_trial_watchdog_timer();
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "action": "completed_post_commit_promotion",
                        "boot_id": anchor.boot_ctx.boot_id,
                        "trial_id": consumed_tid,
                        "authorized_revision": fresh_auth.revision,
                        "synced_esps": synced_esps,
                    })
                );
            }
            Ok(())
        }
        PendingTrialResolution::Unexpected(reason) => Err(SettleError::PostCommit(
            anyhow::anyhow!("refusing to settle or fail inconsistent PendingTrial state: {reason}"),
        )),
        PendingTrialResolution::PendingForThisBoot => Ok(()),
    }
}

fn settle_pending_trial(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    auth_snapshot: &AuthorizedDeployments,
    verified_i9: &VerifiedPoolAndRescue,
    json_mode: bool,
) -> std::result::Result<(), SettleError> {
    let consumed_tid = anchor
        .boot_ctx
        .consumed_trial_id
        .as_deref()
        .context("PendingTrial boot-context missing consumed_trial_id")?;
    let deadline_ns = anchor
        .boot_ctx
        .trial_deadline_mono_ns
        .context("PendingTrial boot-context missing trial_deadline_mono_ns")?;

    let state = classify_pending_trial_state(
        auth_snapshot,
        &anchor.boot_ctx.boot_id,
        &anchor.boot_ctx.booted_seed_sha256,
        consumed_tid,
        &anchor.live_kboot,
    );
    if state != PendingTrialResolution::PendingForThisBoot {
        return complete_already_promoted_session(
            anchor,
            boot_identity,
            persist_root,
            consumed_tid,
            state,
            json_mode,
        );
    }

    let checked_revision = auth_snapshot.revision;
    let verified_mounts = verify_current_product_mounts(
        anchor,
        auth_snapshot.min_policy_epoch,
        &anchor.boot_ctx.booted_seed_sha256,
    )?;
    let boot_inv = read_authenticated_boot_inventory_from(&verified_mounts.config_mount)?;
    let network_peer = verify_network_reachability(&boot_inv)?;
    let pre_probe_now_ns = monotonic_now_ns()?;
    let health_budget = Duration::from_nanos(deadline_ns.saturating_sub(pre_probe_now_ns))
        .saturating_sub(Duration::from_secs(2))
        .min(Duration::from_secs(15));
    let verified_health_probes =
        verify_critical_health_probes_in(&verified_mounts.config_mount, health_budget)?;

    let now_ns = monotonic_now_ns()?;
    let remaining = Duration::from_nanos(deadline_ns.saturating_sub(now_ns)).min(LOCK_TIMEOUT);
    let _esp_lock = acquire_esp_lock(remaining)?;
    let layout = load_disk_layout(persist_root)?;
    verify_mounted_esps_rescue_for_i9(
        &layout,
        &verified_i9.rescue_manifest,
        &verified_i9.rescue_manifest_bytes,
    )?;

    let authorized = commit_trial_promotion_locked(
        anchor,
        persist_root,
        checked_revision,
        consumed_tid,
        deadline_ns,
        remaining,
    )?;

    // === PROMOTION COMMITTED DURABLY; ALL SUBSEQUENT ERRORS ARE POST-COMMIT (S6) ===
    finalize_promoted_trial(
        anchor,
        boot_identity,
        persist_root,
        &layout,
        &authorized,
        consumed_tid,
        &verified_i9.pool_health,
        network_peer,
        verified_health_probes,
        _esp_lock,
        json_mode,
    )
    .map_err(SettleError::PostCommit)
}

fn commit_trial_promotion_locked(
    anchor: &TrustAnchor,
    persist_root: &Path,
    checked_revision: u64,
    consumed_tid: &str,
    deadline_ns: u64,
    lock_budget: Duration,
) -> Result<AuthorizedDeployments> {
    let _sw_lock = acquire_shared_switch_lock(lock_budget)?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        lock_budget,
    )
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
    Ok(authorized)
}

#[allow(clippy::too_many_arguments)]
fn finalize_promoted_trial(
    anchor: &TrustAnchor,
    boot_identity: &BootIdentity,
    persist_root: &Path,
    layout: &loam_core::disk::DiskLayout,
    authorized: &AuthorizedDeployments,
    consumed_tid: &str,
    pool_health: &str,
    network_peer: Option<String>,
    verified_health_probes: Vec<String>,
    esp_lock: BoundedFlock,
    json_mode: bool,
) -> Result<()> {
    publish_boot_settled_marker(anchor, consumed_tid, authorized.revision)?;
    let exp = build_canonical_esp_expectation(
        persist_root,
        authorized,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let synced_esps = repair_mounted_esps(persist_root, layout, &exp, true)?;
    drop(esp_lock);
    stop_trial_watchdog_timer();

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "promoted_trial",
                "boot_id": anchor.boot_ctx.boot_id,
                "trial_id": consumed_tid,
                "authorized_revision": authorized.revision,
                "pool_health": pool_health,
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

    // S7: Require exact `PendingForThisBoot` (Consumed match for this boot)
    // before mutating authorized.json, recording boot-failed.json, clearing
    // ESP next_entry, or rebooting. Already-promoted and non-Consumed/unexpected
    // states log the refusal and exit 0 so `FailureAction=reboot-force` never
    // reboots an unrelated session.
    match classify_pending_trial_state(
        &auth,
        &anchor.boot_ctx.boot_id,
        &anchor.boot_ctx.booted_seed_sha256,
        consumed_tid,
        &anchor.live_kboot,
    ) {
        PendingTrialResolution::AlreadyPromotedNoNewTrial { .. }
        | PendingTrialResolution::AlreadyPromotedNewerTrialArmed { .. } => return Ok(()),
        PendingTrialResolution::Unexpected(reason) => {
            eprintln!(
                "loam-boot internal-trial-timeout: refusing action on non-Consumed/unexpected state for trial '{consumed_tid}': {reason}"
            );
            return Ok(());
        }
        PendingTrialResolution::PendingForThisBoot => {}
    }

    if auth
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

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::boot_auth::StagedBootEntry;

    #[test]
    fn pending_trial_classifier_protects_already_promoted_session_and_newer_armed_trial() {
        let a = format!("sha256:{}", "a".repeat(64));
        let b = format!("sha256:{}", "b".repeat(64));
        let c = format!("sha256:{}", "c".repeat(64));
        let sa = "1".repeat(64);
        let sb = "2".repeat(64);
        let sc = "3".repeat(64);
        let kboot = "01234567-89ab-cdef-0123-456789abcdef";
        let t1 = "11111111111111111111111111111111";
        let t2 = "22222222222222222222222222222222";

        let mut auth = AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &a, &sa);
        auth.stage_boot(
            b.clone(),
            StagedBootEntry {
                seed_sha256: sb.clone(),
                kernel_sha256: format!("sha256:{sb}"),
                initrd_sha256: format!("sha256:{sb}"),
                microcode_sha256: None,
                staged_at_revision: 2,
            },
        )
        .unwrap();
        auth.begin_trial_arming(t1.into(), b.clone(), sb.clone())
            .unwrap();
        let rev_arm = auth.revision;
        auth.promote_trial_to_armed(t1, rev_arm).unwrap();
        auth.resolve_boot(&b, None, kboot).unwrap();

        assert_eq!(
            classify_pending_trial_state(&auth, &b, &sb, t1, kboot),
            PendingTrialResolution::PendingForThisBoot
        );

        // S7: Already-Failed trial record for the same boot MUST NOT classify as PendingForThisBoot.
        let mut failed_clone = auth.clone();
        failed_clone
            .fail_trial(t1, "already_failed".into())
            .unwrap();
        assert!(matches!(
            classify_pending_trial_state(&failed_clone, &b, &sb, t1, kboot),
            PendingTrialResolution::Unexpected(_)
        ));

        let epochs = BTreeMap::from([(sa.clone(), 1u64), (sb.clone(), 1u64)]);
        auth.commit_trial_promotion(t1, kboot, &epochs).unwrap();
        assert!(matches!(
            classify_pending_trial_state(&auth, &b, &sb, t1, kboot),
            PendingTrialResolution::AlreadyPromotedNoNewTrial { .. }
        ));

        auth.stage_boot(
            c.clone(),
            StagedBootEntry {
                seed_sha256: sc.clone(),
                kernel_sha256: format!("sha256:{sc}"),
                initrd_sha256: format!("sha256:{sc}"),
                microcode_sha256: None,
                staged_at_revision: auth.revision + 1,
            },
        )
        .unwrap();
        auth.begin_trial_arming(t2.into(), c, sc).unwrap();
        let rev2 = auth.revision;
        auth.promote_trial_to_armed(t2, rev2).unwrap();
        assert_eq!(
            classify_pending_trial_state(&auth, &b, &sb, t1, kboot),
            PendingTrialResolution::AlreadyPromotedNewerTrialArmed {
                revision: auth.revision,
                newer_trial_id: t2.into(),
            }
        );
    }
}
