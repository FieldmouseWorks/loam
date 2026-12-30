//! `loam-switch switch` admission, §6.2 classification, safety-timer arming,
//! and transient activation launch (`M2_SPEC.md` §6.1–§6.3 steps 1–3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AuthorizedDeployments, LiveAdmissionError, compute_boot_id,
};
use loam_core::durable::{BoundedFlock, monotonic_now_ms, monotonic_now_usec};
use loam_core::etc_reconcile::{load_managed_etc_inventory, plan_etc_tx};
use loam_core::state_contract::{
    RetainedContractEntry, check_boot_state_contracts, load_observed_state_schemas,
};
use loam_core::units_manifest::{
    ManagedRestartPolicy, UnitsManifest, check_never_restart_live_propagation,
    render_resolved_units,
};
use loam_core::vendor_units::VendorUnitsIndex;
use serde::Serialize;
use zbus::zvariant::{OwnedValue, Str, Value};

use crate::dbus_systemd::SystemdClient;
use crate::dir_scan::{
    GeneratorVerifyExpected, ScanOptions, scan_systemd_override_dirs, verify_generator_dirs_stage_b,
};
use crate::error::{SwitchError, SwitchExit, SwitchResult};
use crate::held::{WaitedJob, wait_for_jobs};
use crate::reconcile::compute_post_reload_actions;
use crate::recovery::{
    claim_retiring_under_lock, drain_terminal_tx_outside_locks, finish_pre_pub_retirement,
    has_lingering_terminal_tx_artifacts, load_authorized_from_persist,
    reconcile_confirmed_tx_under_locks, stop_tx_timers,
};
use crate::stage::{
    StagedCandidate, TrustedAnchor, load_trusted_anchor_raw, stage_candidate_lock_free,
    verify_candidate_seed_file, verify_confirmed_boot_gate,
};
use crate::state::{
    CURRENT_LINK, ETC_STATE_DIR, GC_ROOTS_DIR, GENERATIONS_DIR, GcRootPinGuard, TX_DIR,
    TX_STATE_SCHEMA, TxDeadlines, TxPhase, TxState, acquire_switch_lock, load_tx_state,
    read_pid_start_time_ticks, save_tx_state,
};
use crate::verify_systemd::verify_trusted_recovery_units;

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REVISION_RETRIES: usize = 3;

#[derive(Debug, Serialize)]
pub struct SwitchOutput {
    pub ok: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    pub boot_id: String,
    pub prev_seed_sha256: String,
    pub cand_seed_sha256: String,
    pub policy_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revert_deadline_mono_ms: Option<u64>,
}

/// `loam-switch switch <seed.json> [--window <secs>] [--allow-downgrade]`.
pub fn run_switch(
    seed_path: &Path,
    window_secs: u64,
    allow_downgrade: bool,
) -> SwitchResult<SwitchOutput> {
    let t_start = std::time::Instant::now();
    TxDeadlines::compute(window_secs, 0)
        .map_err(|e| SwitchError::new(SwitchExit::Usage, format!("{e:#}")))?;

    let anchor = load_trusted_anchor_raw()?;
    verify_confirmed_boot_gate(&anchor)?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .ok_or_else(|| SwitchError::rejected("boot-context missing persist_root"))?,
    );

    let tx_id = loam_core::durable::random_tx_id()
        .map_err(|e| SwitchError::operational(format!("allocating tx_id: {e:#}")))?;

    let admitted = admit_and_stage_loop(
        &anchor,
        persist_root,
        &tx_id,
        seed_path,
        window_secs,
        allow_downgrade,
    )?;

    let (staged, state) = match admitted {
        AdmitOutcome::NoDeploy {
            prev_seed_sha256,
            cand_seed_sha256,
        } => {
            return Ok(SwitchOutput {
                ok: true,
                status: "no-deploy".to_string(),
                tx_id: None,
                boot_id: anchor.boot_ctx.boot_id,
                prev_seed_sha256,
                cand_seed_sha256,
                policy_only: false,
                activation_ms: Some(t_start.elapsed().as_millis() as u64),
                window_secs: None,
                revert_deadline_mono_ms: None,
            });
        }
        AdmitOutcome::Arming(staged, state) => (staged, *state),
    };

    let mut client = SystemdClient::connect_resilient(Duration::from_secs(10))
        .map_err(|e| SwitchError::operational(format!("connecting systemd D-Bus: {e:#}")))?;
    let (obs_rev_usec, obs_esc_usec) = match arm_safety_timers(&mut client, &state) {
        Ok(pair) => pair,
        Err(err) => {
            abort_failed_arming(&anchor.live_kboot, &tx_id);
            return Err(err);
        }
    };

    transition_arming_to_armed(
        &anchor.live_kboot,
        persist_root,
        &tx_id,
        obs_rev_usec,
        obs_esc_usec,
        &mut client,
    )?;

    let now_usec = monotonic_now_usec()
        .map_err(|e| SwitchError::operational(format!("reading monotonic clock: {e:#}")))?;
    let act_deadline_usec = state.deadlines.activation_deadline_mono_ms * 1_000;
    let rem_act_usec = act_deadline_usec.saturating_sub(now_usec);
    if rem_act_usec < 5_000_000 || now_usec + rem_act_usec + 4_000_000 > obs_rev_usec {
        let _ = client.start_unit(&format!("loam-revert@{tx_id}.service"), "replace");
        return Err(SwitchError::activation(format!(
            "activation budget exhausted before launch (rem_act_usec={rem_act_usec}, obs_rev_usec={obs_rev_usec})"
        )));
    }

    start_and_wait_activate_unit(&mut client, &tx_id, rem_act_usec, &state.deadlines)?;

    let final_st = load_tx_state(Path::new(TX_DIR), true)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    if let Some(st) = final_st
        && st.kernel_boot_id == anchor.live_kboot
        && st.tx_id == tx_id
        && st.state == TxPhase::PendingConfirmation
    {
        return Ok(SwitchOutput {
            ok: true,
            status: "pending-confirmation".to_string(),
            tx_id: Some(tx_id),
            boot_id: anchor.boot_ctx.boot_id,
            prev_seed_sha256: staged.running_seed_sha256,
            cand_seed_sha256: staged.cand_seed_sha256,
            policy_only: state.policy_only,
            activation_ms: Some(t_start.elapsed().as_millis() as u64),
            window_secs: Some(window_secs),
            revert_deadline_mono_ms: Some(state.deadlines.revert_deadline_mono_ms),
        });
    }

    let detail = load_tx_state(Path::new(TX_DIR), true)
        .ok()
        .flatten()
        .and_then(|s| s.last_error)
        .unwrap_or_else(|| "activation unit failed and triggered revert".to_string());
    Err(SwitchError::activation(detail))
}

fn transition_arming_to_armed(
    live_kboot: &str,
    persist_root: &Path,
    tx_id: &str,
    obs_rev_usec: u64,
    obs_esc_usec: u64,
    client: &mut SystemdClient,
) -> SwitchResult<()> {
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
        .map_err(|e| SwitchError::operational(format!("acquiring switch.lock: {e:#}")))?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| SwitchError::operational(format!("acquiring authorized.lock: {e}")))?;
    let authorized = load_authorized_from_persist(persist_root)
        .map_err(|e| SwitchError::rejected(format!("{e:#}")))?;
    let mut cur = load_tx_state(Path::new(TX_DIR), true)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?
        .ok_or_else(|| SwitchError::operational("tx state.json disappeared while arming"))?;
    if cur.kernel_boot_id != live_kboot
        || cur.tx_id != tx_id
        || cur.state != TxPhase::Arming
        || authorized.revision != cur.authorized_revision
    {
        drop(_auth_lock);
        drop(_sw_lock);
        stop_tx_timers(client, tx_id);
        return Err(SwitchError::operational(
            "transaction superseded or authorized.revision drifted during timer arming",
        ));
    }
    cur.observed_revert_elapse_usec = Some(obs_rev_usec);
    cur.observed_escalation_elapse_usec = Some(obs_esc_usec);
    cur.transition_to(TxPhase::Armed)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    save_tx_state(Path::new(TX_DIR), &cur).map_err(|e| SwitchError::operational(format!("{e:#}")))
}

enum AdmitOutcome {
    NoDeploy {
        prev_seed_sha256: String,
        cand_seed_sha256: String,
    },
    Arming(Box<StagedCandidate>, Box<TxState>),
}

fn admit_and_stage_loop(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    seed_path: &Path,
    window_secs: u64,
    allow_downgrade: bool,
) -> SwitchResult<AdmitOutcome> {
    // S16: Authenticate the candidate seed and pin its digest with a scoped RAII
    // guard BEFORE mounting or staging; disarm ONLY once durable `state.json`
    // (`Arming`) assumes ownership!
    let (cand_seed_bytes, cand_seed_sha256, cand_seed) =
        verify_candidate_seed_file(anchor, seed_path)?;
    let pin_guard = GcRootPinGuard::pin(Path::new(GC_ROOTS_DIR), tx_id, &cand_seed_sha256)
        .map_err(|e| SwitchError::operational(format!("pinning candidate gc-root: {e:#}")))?;

    for _attempt in 0..MAX_REVISION_RETRIES {
        let (auth_snap, running_seed_sha) = {
            let _auth_lock = BoundedFlock::acquire_under(
                persist_root,
                Path::new(AUTHORIZED_LOCK_REL_PATH),
                LOCK_TIMEOUT,
            )
            .map_err(|e| SwitchError::operational(format!("acquiring authorized.lock: {e}")))?;
            let auth = load_authorized_from_persist(persist_root)
                .map_err(|e| SwitchError::rejected(format!("{e:#}")))?;
            if auth.pending_trial.is_some() {
                return Err(SwitchError::rejected(
                    "live switch refused while pending_trial is armed",
                ));
            }
            let slots = auth
                .deployments
                .get(&anchor.boot_ctx.boot_id)
                .ok_or_else(|| {
                    SwitchError::rejected(format!(
                        "active boot_id '{}' missing from authorized.json",
                        anchor.boot_ctx.boot_id
                    ))
                })?;
            (auth.clone(), slots.current_confirmed.clone())
        };

        let staged = stage_candidate_lock_free(
            anchor,
            tx_id,
            &cand_seed_bytes,
            &cand_seed_sha256,
            cand_seed.clone(),
            &auth_snap,
            &running_seed_sha,
        )?;

        match try_admit_under_locks(
            anchor,
            persist_root,
            tx_id,
            &staged,
            auth_snap.revision,
            window_secs,
            allow_downgrade,
        )? {
            LockAdmitStep::RetryAfterTerminalDrain(stale_tx) => {
                drain_terminal_tx_outside_locks(&stale_tx)
                    .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            }
            LockAdmitStep::RetryAfterPrePubTakeover(old_tx) => {
                finish_pre_pub_retirement(&old_tx, &anchor.live_kboot)
                    .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            }
            LockAdmitStep::RetryRevisionDrift => {}
            LockAdmitStep::Done(outcome) => {
                if matches!(*outcome, AdmitOutcome::Arming(_, _)) {
                    pin_guard.disarm();
                }
                return Ok(*outcome);
            }
        }
    }

    Err(SwitchError::operational(
        "authorized.json revision drifted across maximum admission retries",
    ))
}

enum LockAdmitStep {
    RetryAfterTerminalDrain(String),
    RetryAfterPrePubTakeover(String),
    RetryRevisionDrift,
    Done(Box<AdmitOutcome>),
}

#[allow(clippy::too_many_arguments)]
fn try_admit_under_locks(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    staged: &StagedCandidate,
    expected_revision: u64,
    window_secs: u64,
    allow_downgrade: bool,
) -> SwitchResult<LockAdmitStep> {
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
        .map_err(|e| SwitchError::operational(format!("acquiring switch.lock: {e:#}")))?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| SwitchError::operational(format!("acquiring authorized.lock: {e}")))?;

    let authorized = load_authorized_from_persist(persist_root)
        .map_err(|e| SwitchError::rejected(format!("{e:#}")))?;

    if let Some(mut existing) = load_tx_state(Path::new(TX_DIR), true)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?
        && existing.kernel_boot_id == anchor.live_kboot
    {
        if reconcile_confirmed_tx_under_locks(&mut existing, &authorized, &anchor.live_kboot)
            .map_err(|e| SwitchError::operational(format!("{e:#}")))?
        {
            return Ok(LockAdmitStep::RetryAfterTerminalDrain(existing.tx_id));
        }
        // S9: If a previous terminal tx crashed before stopping its transient
        // timers, drain its artifacts outside locks before running the override scan!
        if existing.state.is_terminal() && has_lingering_terminal_tx_artifacts(&existing.tx_id) {
            return Ok(LockAdmitStep::RetryAfterTerminalDrain(existing.tx_id));
        }
        let now_ms = monotonic_now_ms()
            .map_err(|e| SwitchError::operational(format!("reading monotonic clock: {e:#}")))?;
        if existing.state.is_pre_publication() && existing.is_pre_pub_takeover_eligible(now_ms) {
            let old_tx = existing.tx_id.clone();
            claim_retiring_under_lock(&mut existing, now_ms)
                .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            return Ok(LockAdmitStep::RetryAfterPrePubTakeover(old_tx));
        }
        if existing.state.is_active() {
            return Err(SwitchError::pending(format!(
                "active transaction '{}' in phase {:?} blocks new live switch",
                existing.tx_id, existing.state
            )));
        }
    }

    if authorized.revision != expected_revision {
        return Ok(LockAdmitStep::RetryRevisionDrift);
    }
    if authorized.pending_trial.is_some() {
        return Err(SwitchError::rejected(
            "live switch refused while pending_trial is armed",
        ));
    }
    let slots = authorized
        .deployments
        .get(&anchor.boot_ctx.boot_id)
        .ok_or_else(|| SwitchError::rejected("active boot_id missing from authorized.json"))?;
    if slots.current_confirmed != staged.running_seed_sha256 {
        return Ok(LockAdmitStep::RetryRevisionDrift);
    }

    let expected_cur = format!("{GENERATIONS_DIR}/{}", staged.running_seed_sha256);
    let live_cur = fs::read_link(CURRENT_LINK)
        .map_err(|e| SwitchError::rejected(format!("readlink {CURRENT_LINK}: {e}")))?
        .to_string_lossy()
        .into_owned();
    if live_cur != expected_cur {
        return Err(SwitchError::rejected(format!(
            "{CURRENT_LINK} points to '{live_cur}', expected '{expected_cur}'"
        )));
    }

    let policy_only =
        classify_live_candidate(anchor, persist_root, &authorized, staged, allow_downgrade)?;
    let Some(policy_only) = policy_only else {
        return Ok(LockAdmitStep::Done(Box::new(AdmitOutcome::NoDeploy {
            prev_seed_sha256: staged.running_seed_sha256.clone(),
            cand_seed_sha256: staged.cand_seed_sha256.clone(),
        })));
    };

    run_pre_admission_etc_and_override_checks(anchor, tx_id, staged)?;
    let state = persist_arming_tx_state(
        anchor,
        tx_id,
        authorized.revision,
        window_secs,
        allow_downgrade,
        policy_only,
        staged,
    )?;
    Ok(LockAdmitStep::Done(Box::new(AdmitOutcome::Arming(
        Box::new(staged.clone()),
        Box::new(state),
    ))))
}

fn run_pre_admission_etc_and_override_checks(
    anchor: &TrustedAnchor,
    tx_id: &str,
    staged: &StagedCandidate,
) -> SwitchResult<()> {
    // S11: Validate the live shared `/run/systemd/generator{,.early,.late}` trees
    // against the currently running generation BEFORE reload can overwrite evidence!
    let run_prefix = staged.running_apps_mount.to_string_lossy();
    let run_tree = render_resolved_units(
        &staged.running_units,
        &staged.running_seed.products.apps.entries,
        &staged.running_apps_mount,
        &run_prefix,
        &staged.vendor_index,
    )
    .map_err(|e| {
        SwitchError::rejected(format!(
            "rendering running units for pre-admission scan: {e:#}"
        ))
    })?;
    verify_generator_dirs_stage_b(
        Path::new("/"),
        &GeneratorVerifyExpected {
            seed_sha256: &staged.running_seed_sha256,
            config_verity_digest: &staged.running_seed.products.config.erofs_verity_digest,
            apps_verity_digest: &staged.running_seed.products.apps.erofs_verity_digest,
            tree: &run_tree,
            require_root_owned: true,
        },
        &staged.vendor_index,
    )
    .map_err(|e| {
        SwitchError::rejected(format!("pre-admission live generator scan failed: {e:#}"))
    })?;

    scan_systemd_override_dirs(&ScanOptions {
        fs_root: Path::new("/"),
        boot_critical_masks: &anchor.boot_ctx.boot_critical_masks,
        trusted_initrd_probe: anchor.boot_ctx.trusted_initrd_probe.as_ref(),
        allowed_transient_units: &BTreeSet::new(),
        require_root_owned: true,
    })
    .map_err(|e| {
        SwitchError::rejected(format!("pre-admission systemd override scan failed: {e:#}"))
    })?;

    let current_etc_inv = load_managed_etc_inventory(Path::new(ETC_STATE_DIR), true)
        .map_err(|e| SwitchError::rejected(format!("loading managed-etc.json: {e:#}")))?;
    plan_etc_tx(
        Path::new("/etc"),
        Path::new(ETC_STATE_DIR),
        tx_id,
        "/run/loam/current/config",
        &staged.running_seed_sha256,
        &staged.cand_seed_sha256,
        &staged.running_etc,
        &staged.cand_etc,
        &current_etc_inv,
    )
    .map_err(|e| SwitchError::rejected(format!("/etc ownership preflight failed: {e:#}")))?;
    Ok(())
}

fn persist_arming_tx_state(
    anchor: &TrustedAnchor,
    tx_id: &str,
    authorized_revision: u64,
    window_secs: u64,
    allow_downgrade: bool,
    policy_only: bool,
    staged: &StagedCandidate,
) -> SwitchResult<TxState> {
    let (affected_units, candidate_only_units) = compute_tx_unit_sets(staged)?;
    let t0_mono_ms = monotonic_now_ms()
        .map_err(|e| SwitchError::operational(format!("reading monotonic clock: {e:#}")))?;
    let deadlines = TxDeadlines::compute(window_secs, t0_mono_ms)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    let my_pid = std::process::id();
    let my_ticks = read_pid_start_time_ticks(my_pid)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;

    let state = TxState {
        schema: TX_STATE_SCHEMA,
        tx_id: tx_id.to_string(),
        kernel_boot_id: anchor.live_kboot.clone(),
        boot_id: anchor.boot_ctx.boot_id.clone(),
        state: TxPhase::Arming,
        authorized_revision,
        allow_downgrade,
        policy_only,
        owner_pid: my_pid,
        owner_start_time_ticks: my_ticks,
        owner_started_mono_ms: t0_mono_ms,
        retirer_pid: None,
        retirer_start_time_ticks: None,
        retiring_started_mono_ms: None,
        deadlines,
        observed_revert_elapse_usec: None,
        observed_escalation_elapse_usec: None,
        prev_seed_sha256: staged.running_seed_sha256.clone(),
        cand_seed_sha256: staged.cand_seed_sha256.clone(),
        expected_cgroup: format!("/system.slice/loam-switch-activate@{tx_id}.service"),
        published_reached: false,
        pre_activation_running_jobs: None,
        intended_actions: Vec::new(),
        affected_units,
        candidate_only_units,
        newly_enabled_inactive_units: BTreeSet::new(),
        submitted_jobs: Vec::new(),
        last_error: None,
    };
    save_tx_state(Path::new(TX_DIR), &state)
        .map_err(|e| SwitchError::operational(format!("writing state.json: {e:#}")))?;
    Ok(state)
}

/// Runs the exact §6.2 shared classification order:
/// - `Ok(None)` -> `no-deploy` (`exit 0`)
/// - `Ok(Some(policy_only))` -> admitted for live switch
/// - `Err(SwitchError)` -> deterministic exit code (`3`, `6`, `7`, `8`).
fn classify_live_candidate(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    staged: &StagedCandidate,
    allow_downgrade: bool,
) -> SwitchResult<Option<bool>> {
    let mut all_paths: BTreeSet<String> = staged.running_contracts.keys().cloned().collect();
    all_paths.extend(staged.cand_contracts.keys().cloned());
    for slot in &staged.retained_contracts {
        all_paths.extend(slot.contracts.keys().cloned());
    }
    let observed = load_observed_state_schemas(persist_root, &all_paths)
        .map_err(|e| SwitchError::rejected(format!("inspecting persisted state schemas: {e:#}")))?;
    let mut retained_refs: Vec<RetainedContractEntry<'_>> =
        Vec::with_capacity(1 + staged.retained_contracts.len());
    retained_refs.push(RetainedContractEntry {
        label: format!("running({})", &staged.running_seed_sha256[..12]),
        contracts: &staged.running_contracts,
    });
    for slot in &staged.retained_contracts {
        retained_refs.push(RetainedContractEntry {
            label: slot.label.clone(),
            contracts: &slot.contracts,
        });
    }
    let i7_violations =
        check_boot_state_contracts(&staged.cand_contracts, &observed, &retained_refs);
    if !i7_violations.is_empty() {
        let summary: Vec<String> = i7_violations
            .iter()
            .map(|v| format!("{} [{}]: {}", v.path, v.rule, v.detail))
            .collect();
        return Err(SwitchError::migration_required(summary.join("; ")));
    }

    let cand_boot_id = compute_boot_id(&staged.cand_seed)
        .map_err(|e| SwitchError::rejected(format!("computing candidate boot_id: {e:#}")))?;
    if cand_boot_id != anchor.boot_ctx.boot_id {
        return Err(SwitchError::trial_boot_required(format!(
            "candidate boot_id '{cand_boot_id}' != running boot_id '{}'",
            anchor.boot_ctx.boot_id
        )));
    }

    if staged.cand_seed.products.apps.requires_base != anchor.boot_ctx.base_abi_id {
        return Err(SwitchError::rejected(format!(
            "candidate apps.requires_base '{}' != running base_abi_id '{}'",
            staged.cand_seed.products.apps.requires_base, anchor.boot_ctx.base_abi_id
        )));
    }

    if let Err(err) = authorized.check_live_admission(
        &anchor.boot_ctx.boot_id,
        &staged.running_seed,
        &staged.cand_seed,
        &staged.cand_seed_sha256,
        allow_downgrade,
    ) {
        return Err(match err {
            LiveAdmissionError::MissingBootDeployment { .. } => {
                SwitchError::rejected(err.to_string())
            }
            _ => SwitchError::downgrade_or_replay(err.to_string()),
        });
    }

    if staged
        .cand_seed
        .deployment_relevant_eq(&staged.running_seed)
    {
        if staged.cand_seed.policy_epoch == staged.running_seed.policy_epoch {
            return Ok(None);
        }
        return Ok(Some(true));
    }

    check_live_never_restart_continuity(
        &staged.running_units,
        &staged.cand_units,
        &staged.vendor_index,
    )?;
    Ok(Some(false))
}

/// Enforces `never-restart-live` continuity and reversibility in BOTH
/// directions before admission (`S8`, `exit 6`): rejects live addition, live
/// removal, live policy flip in either direction, and transitive propagation in
/// either generation.
fn check_live_never_restart_continuity(
    running: &UnitsManifest,
    cand: &UnitsManifest,
    vendor: &VendorUnitsIndex,
) -> SwitchResult<()> {
    let running_by_name: BTreeMap<&str, &loam_core::units_manifest::ManagedUnitEntry> = running
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| (u.name.as_str(), u))
        .collect();
    let cand_by_name: BTreeMap<&str, &loam_core::units_manifest::ManagedUnitEntry> = cand
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| (u.name.as_str(), u))
        .collect();

    for u in running_by_name.values() {
        if u.restart_policy != ManagedRestartPolicy::NeverRestartLive {
            continue;
        }
        match cand_by_name.get(u.name.as_str()) {
            None => {
                return Err(SwitchError::trial_boot_required(format!(
                    "live removal of never-restart-live unit '{}' requires trial boot",
                    u.name
                )));
            }
            Some(c) if c.restart_policy != ManagedRestartPolicy::NeverRestartLive => {
                return Err(SwitchError::trial_boot_required(format!(
                    "live restart-policy flip on never-restart-live unit '{}' requires trial boot",
                    u.name
                )));
            }
            Some(_) => {}
        }
    }

    for u in cand_by_name.values() {
        if u.restart_policy != ManagedRestartPolicy::NeverRestartLive {
            continue;
        }
        match running_by_name.get(u.name.as_str()) {
            None => {
                return Err(SwitchError::trial_boot_required(format!(
                    "live addition of never-restart-live unit '{}' requires trial boot",
                    u.name
                )));
            }
            Some(r) if r.restart_policy != ManagedRestartPolicy::NeverRestartLive => {
                return Err(SwitchError::trial_boot_required(format!(
                    "live restart-policy flip into never-restart-live on unit '{}' requires trial boot",
                    u.name
                )));
            }
            Some(_) => {}
        }
    }

    for (label, units) in [("running", &running.units), ("candidate", &cand.units)] {
        let violations = check_never_restart_live_propagation(units, vendor);
        if !violations.is_empty() {
            return Err(SwitchError::trial_boot_required(format!(
                "{label} propagation violations: {}",
                violations.join("; ")
            )));
        }
    }
    Ok(())
}

fn compute_tx_unit_sets(
    staged: &StagedCandidate,
) -> SwitchResult<(BTreeSet<String>, BTreeSet<String>)> {
    let run_prefix = staged.running_apps_mount.to_string_lossy();
    let cand_prefix = staged.cand_apps_mount.to_string_lossy();

    let run_tree = render_resolved_units(
        &staged.running_units,
        &staged.running_seed.products.apps.entries,
        &staged.running_apps_mount,
        &run_prefix,
        &staged.vendor_index,
    )
    .map_err(|e| SwitchError::rejected(format!("rendering running units: {e:#}")))?;
    let cand_tree = render_resolved_units(
        &staged.cand_units,
        &staged.cand_seed.products.apps.entries,
        &staged.cand_apps_mount,
        &cand_prefix,
        &staged.vendor_index,
    )
    .map_err(|e| SwitchError::rejected(format!("rendering candidate units: {e:#}")))?;

    let running_names: BTreeSet<String> = staged
        .running_units
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| u.name.clone())
        .collect();
    let cand_names: BTreeSet<String> = staged
        .cand_units
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| u.name.clone())
        .collect();

    let cand_only: BTreeSet<String> = cand_names.difference(&running_names).cloned().collect();
    let mut affected: BTreeSet<String> = compute_post_reload_actions(
        &staged.running_units,
        &run_tree,
        &staged.cand_units,
        &cand_tree,
    )
    .into_iter()
    .map(|a| a.unit)
    .collect();
    for u in running_names.difference(&cand_names) {
        affected.insert(u.clone());
    }
    for u in &cand_only {
        affected.insert(u.clone());
    }
    Ok((affected, cand_only))
}

fn arm_safety_timers(client: &mut SystemdClient, state: &TxState) -> SwitchResult<(u64, u64)> {
    client
        .subscribe()
        .map_err(|e| SwitchError::operational(format!("subscribing JobRemoved: {e:#}")))?;

    let esc_timer = format!("loam-revert-escalate@{}.timer", state.tx_id);
    let esc_svc = format!("loam-revert-escalate@{}.service", state.tx_id);
    let obs_esc_usec = start_and_verify_timer(
        client,
        &esc_timer,
        &esc_svc,
        state.deadlines.escalation_deadline_mono_ms,
        15_000_000,
    )?;

    let rev_timer = format!("loam-revert@{}.timer", state.tx_id);
    let rev_svc = format!("loam-revert@{}.service", state.tx_id);
    let obs_rev_usec = start_and_verify_timer(
        client,
        &rev_timer,
        &rev_svc,
        state.deadlines.revert_deadline_mono_ms,
        10_000_000,
    )?;

    if obs_rev_usec + 5_000_000 > obs_esc_usec {
        return Err(SwitchError::operational(format!(
            "safety timer separation too small: rev={obs_rev_usec}us, esc={obs_esc_usec}us"
        )));
    }

    verify_trusted_recovery_units(client, &state.tx_id)
        .map_err(|e| SwitchError::rejected(format!("trusted recovery unit check failed: {e:#}")))?;

    Ok((obs_rev_usec, obs_esc_usec))
}

fn start_and_verify_timer(
    client: &mut SystemdClient,
    timer_unit: &str,
    target_service: &str,
    target_deadline_mono_ms: u64,
    min_remaining_usec: u64,
) -> SwitchResult<u64> {
    let now_usec = monotonic_now_usec()
        .map_err(|e| SwitchError::operational(format!("reading monotonic clock: {e:#}")))?;
    let target_usec = target_deadline_mono_ms * 1_000;
    let rem_usec = target_usec.saturating_sub(now_usec);
    if rem_usec < min_remaining_usec {
        return Err(SwitchError::operational(format!(
            "insufficient remaining time to arm {timer_unit}: rem={rem_usec}us < min={min_remaining_usec}us"
        )));
    }

    let timers_monotonic: Vec<(String, u64)> = vec![("OnActiveSec".to_string(), rem_usec)];
    let timers_monotonic_val = OwnedValue::try_from(Value::from(timers_monotonic))
        .map_err(|e| SwitchError::operational(format!("encoding TimersMonotonic: {e}")))?;

    let props: Vec<(&str, OwnedValue)> = vec![
        (
            "Description",
            OwnedValue::from(Str::from(format!("Loam safety timer {timer_unit}"))),
        ),
        ("TimersMonotonic", timers_monotonic_val),
        ("AccuracyUSec", OwnedValue::from(1_000_000u64)),
        ("RemainAfterElapse", OwnedValue::from(true)),
    ];

    if let Some(jid) = client
        .start_transient_unit(timer_unit, "replace", &props)
        .map_err(|e| SwitchError::operational(format!("StartTransientUnit({timer_unit}): {e:#}")))?
    {
        let waited = BTreeMap::from([(jid, WaitedJob::new(timer_unit, "start"))]);
        let wait_deadline =
            monotonic_now_ms().map_err(|e| SwitchError::operational(format!("{e:#}")))? + 5_000;
        wait_for_jobs(client, &waited, true, &[], wait_deadline, true).map_err(|e| {
            SwitchError::operational(format!("waiting for {timer_unit} start: {e:#}"))
        })?;
    }

    let path = client
        .load_unit_resilient(timer_unit)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    let up = client
        .get_unit_properties_resilient(&path.as_ref())
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    let tp = client
        .get_timer_properties_resilient(&path.as_ref())
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;

    if up.load_state != "loaded" || up.active_state != "active" || up.sub_state != "waiting" {
        return Err(SwitchError::operational(format!(
            "armed timer {timer_unit} not active/waiting (load={}, active={}, sub={})",
            up.load_state, up.active_state, up.sub_state
        )));
    }
    // R2-9: Verify concrete transient provenance per M2_SPEC §4.2.
    let expected_frag = format!("/run/systemd/transient/{timer_unit}");
    if up.fragment_path != expected_frag || !up.drop_in_paths.is_empty() {
        return Err(SwitchError::rejected(format!(
            "armed timer {timer_unit} provenance invalid (frag='{}' != '{expected_frag}', dropins={:?})",
            up.fragment_path, up.drop_in_paths
        )));
    }
    if tp.unit != target_service {
        return Err(SwitchError::operational(format!(
            "armed timer {timer_unit} Unit='{}' != expected '{target_service}'",
            tp.unit
        )));
    }
    let obs = tp.next_elapse_usec_monotonic;
    if obs == 0 || obs.abs_diff(target_usec) > 2_000_000 {
        return Err(SwitchError::operational(format!(
            "armed timer {timer_unit} NextElapseUSecMonotonic={obs}us drifted >2s from target={target_usec}us"
        )));
    }
    Ok(obs)
}

fn start_and_wait_activate_unit(
    client: &mut SystemdClient,
    tx_id: &str,
    rem_act_usec: u64,
    deadlines: &TxDeadlines,
) -> SwitchResult<()> {
    let act_unit = format!("loam-switch-activate@{tx_id}.service");
    let exec_start: Vec<(String, Vec<String>, bool)> = vec![(
        "/usr/bin/loam-switch".to_string(),
        vec![
            "/usr/bin/loam-switch".to_string(),
            "internal-activate".to_string(),
            "--tx".to_string(),
            tx_id.to_string(),
        ],
        false,
    )];
    let exec_stop_post: Vec<(String, Vec<String>, bool)> = vec![(
        "/usr/bin/loam-switch".to_string(),
        vec![
            "/usr/bin/loam-switch".to_string(),
            "internal-activation-stopped".to_string(),
            "--tx".to_string(),
            tx_id.to_string(),
        ],
        false,
    )];

    let exec_start_val = OwnedValue::try_from(Value::from(exec_start))
        .map_err(|e| SwitchError::operational(format!("encoding ExecStart: {e}")))?;
    let exec_stop_post_val = OwnedValue::try_from(Value::from(exec_stop_post))
        .map_err(|e| SwitchError::operational(format!("encoding ExecStopPost: {e}")))?;

    let props: Vec<(&str, OwnedValue)> = vec![
        (
            "Description",
            OwnedValue::from(Str::from(format!("Loam live switch activation {tx_id}"))),
        ),
        ("Type", OwnedValue::from(Str::from("oneshot"))),
        // S5: Pin directly under system.slice so cgroup path is deterministically
        // `/system.slice/loam-switch-activate@<tx_id>.service` before the writer runs.
        ("Slice", OwnedValue::from(Str::from("system.slice"))),
        ("ManagedOOMPreference", OwnedValue::from(Str::from("omit"))),
        ("KillMode", OwnedValue::from(Str::from("control-group"))),
        ("TimeoutStartUSec", OwnedValue::from(rem_act_usec)),
        (
            "TimeoutStartFailureMode",
            OwnedValue::from(Str::from("kill")),
        ),
        ("TimeoutStopUSec", OwnedValue::from(3_000_000u64)),
        ("TimeoutAbortUSec", OwnedValue::from(3_000_000u64)),
        ("ExecStart", exec_start_val),
        ("ExecStopPost", exec_stop_post_val),
    ];

    let wait_deadline = deadlines.activation_deadline_mono_ms.saturating_add(5_000);
    if let Some(jid) = client
        .start_transient_unit(&act_unit, "replace", &props)
        .map_err(|e| SwitchError::activation(format!("StartTransientUnit({act_unit}): {e:#}")))?
    {
        // R2-9: Check concrete transient provenance if the service is still loaded.
        if let Ok(Some(path)) = client.get_unit_if_loaded(&act_unit)
            && let Ok(up) = client.get_unit_properties_resilient(&path.as_ref())
            && up.load_state == "loaded"
        {
            let expected_frag = format!("/run/systemd/transient/{act_unit}");
            if up.fragment_path != expected_frag || !up.drop_in_paths.is_empty() {
                return Err(SwitchError::rejected(format!(
                    "activation service {act_unit} provenance invalid (frag='{}', dropins={:?})",
                    up.fragment_path, up.drop_in_paths
                )));
            }
        }
        let waited = BTreeMap::from([(jid, WaitedJob::new(&act_unit, "start"))]);
        let _ = wait_for_jobs(client, &waited, true, &[], wait_deadline, false);
    }

    // Ensure `loam-switch-activate@<tx>.service` is no longer activating/active
    // in case Manager.Reload() caused a transient wait interruption.
    loop {
        let still_running = client
            .get_unit_if_loaded(&act_unit)
            .ok()
            .flatten()
            .and_then(|p| client.get_unit_properties_resilient(&p.as_ref()).ok())
            .is_some_and(|up| {
                matches!(
                    up.active_state.as_str(),
                    "activating" | "active" | "reloading"
                )
            });
        let now = monotonic_now_ms().unwrap_or(wait_deadline);
        if !still_running || now >= wait_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn abort_failed_arming(live_kboot: &str, tx_id: &str) {
    if let Ok(_sw_lock) = acquire_switch_lock(LOCK_TIMEOUT)
        && let Ok(Some(mut st)) = load_tx_state(Path::new(TX_DIR), true)
        && st.kernel_boot_id == live_kboot
        && st.tx_id == tx_id
        && st.state.is_pre_publication()
        && let Ok(now) = monotonic_now_ms()
    {
        let _ = claim_retiring_under_lock(&mut st, now);
    }
    let _ = finish_pre_pub_retirement(tx_id, live_kboot);
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::units_manifest::{
        ManagedServiceType, ManagedUnitEntry, ManagedUnitExec, ManagedUnitKind,
    };

    fn mk_unit(name: &str, policy: ManagedRestartPolicy) -> ManagedUnitEntry {
        ManagedUnitEntry {
            name: name.into(),
            kind: ManagedUnitKind::Service,
            description: "d".into(),
            service_type: Some(ManagedServiceType::Simple),
            restart_policy: policy,
            inert: false,
            exec: Some(ManagedUnitExec::Static {
                binary: "/usr/bin/true".into(),
                args: Vec::new(),
            }),
            exec_stop: None,
            user: None,
            runtime_directory: None,
            environment: BTreeMap::new(),
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(5),
            timeout_start_secs: None,
            remain_after_exit: false,
            wanted_by: vec!["multi-user.target".into()],
            required_by: Vec::new(),
            after: Vec::new(),
            before: Vec::new(),
            wants: Vec::new(),
            requires: Vec::new(),
            requisite: Vec::new(),
            part_of: Vec::new(),
            binds_to: Vec::new(),
            conflicts: Vec::new(),
            socket_listen_stream: None,
            timer_on_calendar: None,
            timer_on_active_sec: None,
            timer_persistent: false,
            path_exists: None,
            activation_sources: Vec::new(),
            aliases: Vec::new(),
        }
    }

    #[test]
    fn live_continuity_rejects_add_remove_and_both_policy_flips() {
        let vendor = VendorUnitsIndex {
            schema: 1,
            vendor_unit_names: BTreeSet::from(["multi-user.target".to_string()]),
            allowed_vendor_edges: BTreeSet::new(),
            vendor_aliases: BTreeMap::new(),
            generator_allowlist: loam_core::vendor_units::GeneratorAllowlist::default(),
        };
        let empty = UnitsManifest {
            schema: 1,
            units: Vec::new(),
            masks: Vec::new(),
        };
        let with_worker = UnitsManifest {
            schema: 1,
            units: vec![mk_unit("w.service", ManagedRestartPolicy::NeverRestartLive)],
            masks: Vec::new(),
        };
        let with_restartable = UnitsManifest {
            schema: 1,
            units: vec![mk_unit("w.service", ManagedRestartPolicy::RestartOnChange)],
            masks: Vec::new(),
        };

        // Unchanged protected worker is allowed.
        check_live_never_restart_continuity(&with_worker, &with_worker, &vendor).unwrap();
        // S8: Adding, removing, or flipping policy in EITHER direction MUST require trial boot (exit 6).
        for (r, c) in [
            (&empty, &with_worker),
            (&with_worker, &empty),
            (&with_worker, &with_restartable),
            (&with_restartable, &with_worker),
        ] {
            let err = check_live_never_restart_continuity(r, c, &vendor).unwrap_err();
            assert_eq!(err.exit, SwitchExit::TrialBootRequired);
        }
    }
}
