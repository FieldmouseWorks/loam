//! Operator control subcommands (`confirm`, `abort`, `status`) for
//! `loam-switch` (`M2_SPEC.md` §6.1, §6.3 steps 6–7, `R3-3`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, ConfirmedTxRef, SEEDS_REL_DIR,
};
use loam_core::durable::{
    BoundedFlock, monotonic_now_ms, read_confined_root_owned_file_under,
    write_atomic_durable_under, write_atomic_durable_under_with_pre_rename_check,
};
use loam_core::manifests::{BootMode, BootSelection};
use loam_core::seed::verify_seed;
use serde::Serialize;

use crate::dbus_systemd::SystemdClient;
use crate::error::{SwitchError, SwitchExit, SwitchResult};
use crate::held::{WaitedJob, wait_for_jobs};
use crate::recovery::{
    claim_retiring_under_lock, finish_pre_pub_retirement, load_authorized_from_persist,
    reconcile_confirmed_tx_under_locks, stop_tx_timers,
};
use crate::stage::{load_trusted_anchor_raw, verify_confirmed_boot_gate};
use crate::state::{
    CURRENT_LINK, ETC_STATE_DIR, GENERATIONS_DIR, TX_DIR, TxPhase, TxState, acquire_switch_lock,
    load_tx_state, read_done_marker, save_tx_state, validate_tx_id_token, write_done_marker,
};

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Serialize)]
pub struct ConfirmOutput {
    pub ok: bool,
    pub status: String,
    pub tx_id: String,
    pub boot_id: String,
    pub seed_sha256: String,
    pub authorized_revision: u64,
}

#[derive(Debug, Serialize)]
pub struct AbortOutput {
    pub ok: bool,
    pub status: String,
    pub tx_id: String,
    pub terminal_state: TxPhase,
}

#[derive(Debug, Serialize)]
pub struct StatusOutput {
    pub ok: bool,
    pub boot_id: String,
    pub kernel_boot_id: String,
    pub boot_mode: BootMode,
    pub boot_selection: BootSelection,
    pub booted_seed_sha256: String,
    pub current_target: String,
    pub authorized_revision: Option<u64>,
    pub current_confirmed_seed: Option<String>,
    pub active_tx: Option<TxState>,
}

/// `loam-switch confirm --tx <tx_id>` (`M2_SPEC.md` §6.3 step 6).
pub fn run_confirm(tx_id: &str) -> SwitchResult<ConfirmOutput> {
    validate_tx_id_token(tx_id)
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

    let mut client = SystemdClient::connect_resilient(Duration::from_secs(2))
        .map_err(|e| SwitchError::operational(format!("connecting systemd D-Bus: {e:#}")))?;

    let (new_revision, cand_seed_sha256) =
        commit_confirm_under_locks(&anchor, persist_root, tx_id, &mut client)?;

    stop_tx_timers(&mut client, tx_id);
    let _ = fs::remove_dir_all(Path::new(ETC_STATE_DIR).join(format!("tx-{tx_id}")));

    Ok(ConfirmOutput {
        ok: true,
        status: "confirmed".to_string(),
        tx_id: tx_id.to_string(),
        boot_id: anchor.boot_ctx.boot_id,
        seed_sha256: cand_seed_sha256,
        authorized_revision: new_revision,
    })
}

fn commit_confirm_under_locks(
    anchor: &crate::stage::TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    client: &mut SystemdClient,
) -> SwitchResult<(u64, String)> {
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
        .map_err(|e| SwitchError::operational(format!("acquiring switch.lock: {e:#}")))?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| SwitchError::operational(format!("acquiring authorized.lock: {e}")))?;

    let (mut state, mut authorized, expected_gen) =
        validate_confirm_preconditions(anchor, persist_root, tx_id, client)?;

    let (cand_seed_bytes, seed_epochs) =
        collect_confirm_seed_epochs(anchor, persist_root, &authorized, &state, &expected_gen)?;

    let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{}.json", state.cand_seed_sha256));
    write_atomic_durable_under(persist_root, &seed_rel, &cand_seed_bytes, 0o444)
        .map_err(|e| SwitchError::operational(format!("persisting cand seed.json: {e:#}")))?;

    // S4: Verify revert inactivity AFTER slow seed verification/fsync, build
    // canonical authorized.json, fsync its temporary file, and recheck the
    // monotonic deadline IMMEDIATELY BEFORE the authoritative `renameat`!
    ensure_revert_not_active(client, tx_id)?;

    authorized
        .commit_live_confirmation(
            &anchor.boot_ctx.boot_id,
            &state.prev_seed_sha256,
            &state.cand_seed_sha256,
            ConfirmedTxRef {
                tx_id: tx_id.to_string(),
                kernel_boot_id: anchor.live_kboot.clone(),
            },
            &seed_epochs,
        )
        .map_err(|e| SwitchError::rejected(format!("commit_live_confirmation: {e:#}")))?;
    let auth_bytes = authorized
        .to_canonical_bytes()
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    let faults =
        crate::state::load_test_fault_config(anchor.boot_ctx.trusted_initrd_probe.is_some());
    let revert_deadline_mono_ms = state.deadlines.revert_deadline_mono_ms;
    write_atomic_durable_under_with_pre_rename_check(
        persist_root,
        Path::new(AUTHORIZED_REL_PATH),
        &auth_bytes,
        0o644,
        || {
            if faults.crash_confirm_before_auth_rename {
                crate::state::trigger_self_sigkill();
            }
            let now = monotonic_now_ms()
                .map_err(|e| SwitchError::operational(format!("reading monotonic clock: {e:#}")))?;
            check_confirm_deadline(now, revert_deadline_mono_ms)
        },
    )?;
    if faults.crash_confirm_after_auth_rename {
        crate::state::trigger_self_sigkill();
    }

    write_done_marker(
        Path::new(TX_DIR),
        tx_id,
        &anchor.live_kboot,
        TxPhase::Confirmed,
    )
    .map_err(|e| SwitchError::operational(format!("writing done marker: {e:#}")))?;
    state
        .transition_to(TxPhase::Confirmed)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    save_tx_state(Path::new(TX_DIR), &state)
        .map_err(|e| SwitchError::operational(format!("updating state.json: {e:#}")))?;

    Ok((authorized.revision, state.cand_seed_sha256))
}

fn validate_confirm_preconditions(
    anchor: &crate::stage::TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    client: &mut SystemdClient,
) -> SwitchResult<(
    TxState,
    loam_core::boot_auth::AuthorizedDeployments,
    std::path::PathBuf,
)> {
    let state = load_tx_state(Path::new(TX_DIR), true)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?
        .ok_or_else(|| SwitchError::pending("no active transaction to confirm"))?;
    if state.kernel_boot_id != anchor.live_kboot || state.tx_id != tx_id {
        return Err(SwitchError::pending(format!(
            "transaction '{tx_id}' does not match active tx '{}'",
            state.tx_id
        )));
    }
    if state.state != TxPhase::PendingConfirmation {
        return Err(SwitchError::pending(format!(
            "transaction '{tx_id}' is in phase {:?}, expected PendingConfirmation",
            state.state
        )));
    }
    let now_ms = monotonic_now_ms().map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    check_confirm_deadline(now_ms, state.deadlines.revert_deadline_mono_ms)?;

    let authorized = load_authorized_from_persist(persist_root)
        .map_err(|e| SwitchError::rejected(format!("{e:#}")))?;
    if authorized.trial.is_some() {
        return Err(SwitchError::rejected(
            "cannot confirm live switch while a trial record is active",
        ));
    }
    if authorized.active_boot_id != anchor.boot_ctx.boot_id {
        return Err(SwitchError::rejected(format!(
            "cannot confirm live switch: booted boot_id '{}' != authorized active_boot_id '{}'",
            anchor.boot_ctx.boot_id, authorized.active_boot_id
        )));
    }
    if authorized.revision != state.authorized_revision {
        return Err(SwitchError::rejected(format!(
            "authorized.json revision drifted ({} != expected {})",
            authorized.revision, state.authorized_revision
        )));
    }
    let current_slots = authorized
        .deployments
        .get(&anchor.boot_ctx.boot_id)
        .ok_or_else(|| SwitchError::rejected("active boot_id missing from authorized.json"))?;
    if current_slots.current_confirmed != state.prev_seed_sha256 {
        return Err(SwitchError::rejected(format!(
            "authorized current_confirmed '{}' != tx prev '{}'",
            current_slots.current_confirmed, state.prev_seed_sha256
        )));
    }

    let expected_gen = Path::new(GENERATIONS_DIR).join(&state.cand_seed_sha256);
    let live_cur = fs::canonicalize(CURRENT_LINK)
        .map_err(|e| SwitchError::rejected(format!("canonicalize {CURRENT_LINK}: {e}")))?;
    if live_cur != expected_gen {
        return Err(SwitchError::rejected(format!(
            "{CURRENT_LINK} resolves to '{}', expected '{}'",
            live_cur.display(),
            expected_gen.display()
        )));
    }

    ensure_revert_not_active(client, tx_id)?;

    Ok((state, authorized, expected_gen))
}

fn check_confirm_deadline(now_ms: u64, revert_deadline_mono_ms: u64) -> SwitchResult<()> {
    if now_ms >= revert_deadline_mono_ms {
        return Err(SwitchError::rejected(format!(
            "confirm deadline expired ({now_ms}ms >= {revert_deadline_mono_ms}ms)"
        )));
    }
    Ok(())
}

/// Fail-closed revert-unit absence check (`S4`): propagates lookup errors and
/// accepts ONLY explicit absence / `not-found` / `inactive` with zero queued jobs.
fn ensure_revert_not_active(client: &mut SystemdClient, tx_id: &str) -> SwitchResult<()> {
    let revert_unit = format!("loam-revert@{tx_id}.service");
    let jobs = client.list_jobs().map_err(|e| {
        SwitchError::operational(format!(
            "checking live jobs for {revert_unit} before confirm: {e:#}"
        ))
    })?;
    let has_job = jobs.iter().any(|j| j.unit == revert_unit);
    let unit_state = match client.get_unit_if_loaded(&revert_unit) {
        Ok(None) => None,
        Ok(Some(path)) => {
            let props = client
                .get_unit_properties_resilient(&path.as_ref())
                .map_err(|e| {
                    SwitchError::operational(format!(
                        "reading properties of {revert_unit} before confirm: {e:#}"
                    ))
                })?;
            Some((props.load_state, props.active_state))
        }
        Err(e) => {
            return Err(SwitchError::operational(format!(
                "querying {revert_unit} before confirm: {e:#}"
            )));
        }
    };
    validate_revert_inactive_for_confirm(tx_id, &revert_unit, has_job, unit_state.as_ref())
}

fn validate_revert_inactive_for_confirm(
    tx_id: &str,
    revert_unit: &str,
    has_live_job: bool,
    unit_state: Option<&(String, String)>,
) -> SwitchResult<()> {
    if has_live_job {
        return Err(SwitchError::pending(format!(
            "cannot confirm '{tx_id}': {revert_unit} has a live job in systemd"
        )));
    }
    if let Some((load_state, active_state)) = unit_state
        && load_state != "not-found"
        && active_state != "inactive"
    {
        return Err(SwitchError::pending(format!(
            "cannot confirm '{tx_id}': {revert_unit} is load={load_state} active={active_state}"
        )));
    }
    Ok(())
}

fn collect_confirm_seed_epochs(
    anchor: &crate::stage::TrustedAnchor,
    persist_root: &Path,
    authorized: &loam_core::boot_auth::AuthorizedDeployments,
    state: &TxState,
    expected_gen: &Path,
) -> SwitchResult<(Vec<u8>, BTreeMap<String, u64>)> {
    let cand_seed_bytes = read_confined_root_owned_file_under(expected_gen, Path::new("seed.json"))
        .map_err(|e| SwitchError::rejected(format!("reading cand seed.json: {e:#}")))?;
    let cand_seed = verify_seed(
        &cand_seed_bytes,
        &state.cand_seed_sha256,
        &anchor.pubkey,
        &anchor.expectation,
        None,
    )
    .map_err(|e| SwitchError::rejected(format!("verifying cand seed.json: {e}")))?;

    let seed_epochs = collect_authorized_seed_epochs_with(
        authorized,
        &state.cand_seed_sha256,
        cand_seed.policy_epoch,
        |digest| {
            let rel = Path::new(SEEDS_REL_DIR).join(format!("{digest}.json"));
            let bytes = read_confined_root_owned_file_under(persist_root, &rel).map_err(|e| {
                SwitchError::rejected(format!("reading authorized seed {digest}: {e:#}"))
            })?;
            let seed = verify_seed(&bytes, digest, &anchor.pubkey, &anchor.expectation, None)
                .map_err(|e| {
                    SwitchError::rejected(format!("verifying authorized seed {digest}: {e}"))
                })?;
            Ok(seed.policy_epoch)
        },
    )?;
    Ok((cand_seed_bytes, seed_epochs))
}

fn collect_authorized_seed_epochs_with(
    authorized: &loam_core::boot_auth::AuthorizedDeployments,
    cand_seed_sha256: &str,
    cand_policy_epoch: u64,
    mut load_epoch: impl FnMut(&str) -> SwitchResult<u64>,
) -> SwitchResult<BTreeMap<String, u64>> {
    let mut seed_epochs = BTreeMap::new();
    seed_epochs.insert(cand_seed_sha256.to_string(), cand_policy_epoch);
    for digest in authorized.all_authorized_seed_digests() {
        if seed_epochs.contains_key(&digest) {
            continue;
        }
        let epoch = load_epoch(&digest)?;
        seed_epochs.insert(digest, epoch);
    }
    Ok(seed_epochs)
}

/// `loam-switch abort [--tx <tx_id>]` (`M2_SPEC.md` §6.3 step 7, `R3-3`).
pub fn run_abort(opt_tx_id: Option<&str>) -> SwitchResult<AbortOutput> {
    if let Some(tx) = opt_tx_id {
        validate_tx_id_token(tx)
            .map_err(|e| SwitchError::new(SwitchExit::Usage, format!("{e:#}")))?;
    }
    let anchor = load_trusted_anchor_raw()?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .ok_or_else(|| SwitchError::rejected("boot-context missing persist_root"))?,
    );

    if let Some(tx) = opt_tx_id
        && let Ok(Some(done)) = read_done_marker(Path::new(TX_DIR), tx, true)
        && done.kernel_boot_id == anchor.live_kboot
    {
        return Ok(AbortOutput {
            ok: true,
            status: "terminal-noop".to_string(),
            tx_id: tx.to_string(),
            terminal_state: done.terminal_state,
        });
    }

    let action = decide_abort_action_under_locks(&anchor, persist_root, opt_tx_id)?;
    execute_abort_action(&anchor.live_kboot, action)
}

enum AbortAction {
    TerminalNoop(String, TxPhase, bool),
    RetirePrePub(String),
    InvokeOrJoinRevert(String, u64),
}

fn decide_abort_action_under_locks(
    anchor: &crate::stage::TrustedAnchor,
    persist_root: &Path,
    opt_tx_id: Option<&str>,
) -> SwitchResult<AbortAction> {
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
        .map_err(|e| SwitchError::operational(format!("acquiring switch.lock: {e:#}")))?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| SwitchError::operational(format!("acquiring authorized.lock: {e}")))?;

    let mut state = load_tx_state(Path::new(TX_DIR), true)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?
        .ok_or_else(|| SwitchError::pending("no transaction found for current boot"))?;
    if state.kernel_boot_id != anchor.live_kboot {
        return Err(SwitchError::pending(
            "no transaction found for current kernel boot",
        ));
    }
    if let Some(tx) = opt_tx_id
        && state.tx_id != tx
    {
        return Err(SwitchError::pending(format!(
            "requested --tx '{tx}' does not match current tx '{}'",
            state.tx_id
        )));
    }
    let tx = state.tx_id.clone();

    if state.state == TxPhase::RebootEscalation {
        return Err(SwitchError::operational(format!(
            "transaction '{tx}' is already in RebootEscalation"
        )));
    }
    let authorized = load_authorized_from_persist(persist_root)
        .map_err(|e| SwitchError::rejected(format!("{e:#}")))?;
    if reconcile_confirmed_tx_under_locks(&mut state, &authorized, &anchor.live_kboot)
        .map_err(|e| SwitchError::operational(format!("{e:#}")))?
    {
        return Ok(AbortAction::TerminalNoop(tx, TxPhase::Confirmed, true));
    }

    match state.state {
        TxPhase::Confirmed => {
            let _ = write_done_marker(
                Path::new(TX_DIR),
                &tx,
                &anchor.live_kboot,
                TxPhase::Confirmed,
            );
            Ok(AbortAction::TerminalNoop(tx, TxPhase::Confirmed, true))
        }
        TxPhase::PreviousConfirmed | TxPhase::AbortedPrePublish => {
            let _ = write_done_marker(Path::new(TX_DIR), &tx, &anchor.live_kboot, state.state);
            Ok(AbortAction::TerminalNoop(tx, state.state, false))
        }
        TxPhase::Preparing | TxPhase::Arming | TxPhase::Retiring => {
            let now_ms =
                monotonic_now_ms().map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            claim_retiring_under_lock(&mut state, now_ms)
                .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            Ok(AbortAction::RetirePrePub(tx))
        }
        TxPhase::Armed
        | TxPhase::Published
        | TxPhase::Reconciling
        | TxPhase::PendingConfirmation => {
            state
                .transition_to(TxPhase::Fencing)
                .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            save_tx_state(Path::new(TX_DIR), &state)
                .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            Ok(AbortAction::InvokeOrJoinRevert(
                tx,
                state.deadlines.escalation_deadline_mono_ms,
            ))
        }
        TxPhase::Fencing | TxPhase::Reverting => Ok(AbortAction::InvokeOrJoinRevert(
            tx,
            state.deadlines.escalation_deadline_mono_ms,
        )),
        TxPhase::RebootEscalation => unreachable!(),
    }
}

fn execute_abort_action(live_kboot: &str, action: AbortAction) -> SwitchResult<AbortOutput> {
    match action {
        AbortAction::TerminalNoop(tx, phase, stop_timers) => {
            if stop_timers
                && let Ok(mut c) = SystemdClient::connect_resilient(Duration::from_secs(5))
            {
                stop_tx_timers(&mut c, &tx);
            }
            Ok(AbortOutput {
                ok: true,
                status: "terminal-noop".to_string(),
                tx_id: tx,
                terminal_state: phase,
            })
        }
        AbortAction::RetirePrePub(tx) => {
            finish_pre_pub_retirement(&tx, live_kboot)
                .map_err(|e| SwitchError::operational(format!("{e:#}")))?;
            Ok(AbortOutput {
                ok: true,
                status: "aborted-pre-publish".to_string(),
                tx_id: tx,
                terminal_state: TxPhase::AbortedPrePublish,
            })
        }
        AbortAction::InvokeOrJoinRevert(tx, esc_deadline_ms) => {
            let mut client =
                SystemdClient::connect_resilient(Duration::from_secs(10)).map_err(|e| {
                    SwitchError::operational(format!("connecting systemd D-Bus: {e:#}"))
                })?;
            client
                .subscribe()
                .map_err(|e| SwitchError::operational(format!("subscribing JobRemoved: {e:#}")))?;
            let revert_unit = format!("loam-revert@{tx}.service");
            let wait_deadline = esc_deadline_ms.max(
                monotonic_now_ms().map_err(|e| SwitchError::operational(format!("{e:#}")))?
                    + 15_000,
            );
            let wait_res = match client
                .start_unit(&revert_unit, "replace")
                .map_err(|e| SwitchError::operational(format!("starting {revert_unit}: {e:#}")))?
            {
                (Some(jid), before_inv) => {
                    let waited = BTreeMap::from([(
                        jid,
                        WaitedJob::with_before_invocation(&revert_unit, "start", before_inv),
                    )]);
                    wait_for_jobs(&mut client, &waited, true, &[], wait_deadline, false).map(|_| ())
                }
                (None, _) => Ok(()),
            };

            // Wait until either `done/<tx>.json` appears or `loam-revert@<tx>.service`
            // is no longer activating/active (never returning prematurely across Manager.Reload()).
            let poll_end = monotonic_now_ms()
                .map_err(|e| SwitchError::operational(format!("{e:#}")))?
                + 10_000;
            loop {
                if let Ok(Some(done)) = read_done_marker(Path::new(TX_DIR), &tx, true)
                    && done.kernel_boot_id == live_kboot
                {
                    return Ok(AbortOutput {
                        ok: true,
                        status: match done.terminal_state {
                            TxPhase::Confirmed => "already-confirmed",
                            TxPhase::PreviousConfirmed => "reverted",
                            _ => "aborted-pre-publish",
                        }
                        .to_string(),
                        tx_id: tx,
                        terminal_state: done.terminal_state,
                    });
                }
                let still_running = client
                    .get_unit_if_loaded(&revert_unit)
                    .ok()
                    .flatten()
                    .and_then(|p| client.get_unit_properties_resilient(&p.as_ref()).ok())
                    .is_some_and(|up| {
                        matches!(
                            up.active_state.as_str(),
                            "activating" | "active" | "reloading"
                        )
                    });
                let now =
                    monotonic_now_ms().map_err(|e| SwitchError::operational(format!("{e:#}")))?;
                if !still_running || now >= poll_end.min(wait_deadline) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }

            let cur_state = load_tx_state(Path::new(TX_DIR), true).ok().flatten();
            Err(SwitchError::operational(format!(
                "revert for transaction '{tx}' did not reach terminal state (wait_res={:?}, state={:?}, err={:?})",
                wait_res.err().map(|e| format!("{e:#}")),
                cur_state.as_ref().map(|s| s.state),
                cur_state.and_then(|s| s.last_error),
            )))
        }
    }
}

/// `loam-switch status` (`M2_SPEC.md` §6.1).
pub fn run_status() -> SwitchResult<StatusOutput> {
    let anchor = load_trusted_anchor_raw()?;
    let current_target = fs::read_link(CURRENT_LINK)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "<missing>".to_string());
    let (authorized_revision, current_confirmed_seed) = anchor
        .boot_ctx
        .persist_root
        .as_deref()
        .and_then(|p| load_authorized_from_persist(Path::new(p)).ok())
        .map(|auth| {
            let cur = auth
                .deployments
                .get(&anchor.boot_ctx.boot_id)
                .map(|s| s.current_confirmed.clone());
            (Some(auth.revision), cur)
        })
        .unwrap_or((None, None));
    let active_tx = load_tx_state(Path::new(TX_DIR), true)
        .ok()
        .flatten()
        .filter(|s| s.kernel_boot_id == anchor.live_kboot);

    Ok(StatusOutput {
        ok: true,
        boot_id: anchor.boot_ctx.boot_id,
        kernel_boot_id: anchor.live_kboot,
        boot_mode: anchor.boot_ctx.boot_mode,
        boot_selection: anchor.boot_ctx.boot_selection,
        booted_seed_sha256: anchor.boot_ctx.booted_seed_sha256,
        current_target,
        authorized_revision,
        current_confirmed_seed,
        active_tx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_preconditions_reject_expired_deadline_and_non_inactive_revert() {
        check_confirm_deadline(999, 1_000).unwrap();
        assert_eq!(
            check_confirm_deadline(1_000, 1_000).unwrap_err().exit,
            SwitchExit::Rejected
        );
        assert_eq!(
            check_confirm_deadline(1_001, 1_000).unwrap_err().exit,
            SwitchExit::Rejected
        );

        let tx = "1".repeat(32);
        let unit = format!("loam-revert@{tx}.service");
        validate_revert_inactive_for_confirm(&tx, &unit, false, None).unwrap();
        validate_revert_inactive_for_confirm(
            &tx,
            &unit,
            false,
            Some(&("not-found".into(), "inactive".into())),
        )
        .unwrap();
        validate_revert_inactive_for_confirm(
            &tx,
            &unit,
            false,
            Some(&("loaded".into(), "inactive".into())),
        )
        .unwrap();

        for bad in [
            "activating",
            "active",
            "reloading",
            "deactivating",
            "failed",
        ] {
            assert_eq!(
                validate_revert_inactive_for_confirm(
                    &tx,
                    &unit,
                    false,
                    Some(&("loaded".into(), bad.into()))
                )
                .unwrap_err()
                .exit,
                SwitchExit::Pending
            );
        }
        assert_eq!(
            validate_revert_inactive_for_confirm(&tx, &unit, true, None)
                .unwrap_err()
                .exit,
            SwitchExit::Pending
        );
    }

    #[test]
    fn live_confirmation_collects_staged_seed_epochs_and_commits_cleanly() {
        use loam_core::boot_auth::{AuthorizedDeployments, ConfirmedTxRef, StagedBootEntry};

        let boot_a = format!("sha256:{}", "a".repeat(64));
        let boot_staged = format!("sha256:{}", "b".repeat(64));
        let sha_a = "1".repeat(64);
        let sha_live_cand = "2".repeat(64);
        let sha_staged = "3".repeat(64);

        let mut auth =
            AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &boot_a, &sha_a);
        auth.stage_boot(
            boot_staged,
            StagedBootEntry {
                seed_sha256: sha_staged.clone(),
                kernel_sha256: format!("sha256:{}", "4".repeat(64)),
                initrd_sha256: format!("sha256:{}", "5".repeat(64)),
                microcode_sha256: None,
                staged_at_revision: 1,
            },
        )
        .unwrap();

        let disk_epochs = BTreeMap::from([(sha_a.clone(), 1u64), (sha_staged.clone(), 1u64)]);
        let collected = collect_authorized_seed_epochs_with(&auth, &sha_live_cand, 2, |digest| {
            disk_epochs
                .get(digest)
                .copied()
                .ok_or_else(|| SwitchError::rejected(format!("missing seed {digest}")))
        })
        .unwrap();
        assert_eq!(collected.get(&sha_staged), Some(&1));

        auth.commit_live_confirmation(
            &boot_a,
            &sha_a,
            &sha_live_cand,
            ConfirmedTxRef {
                tx_id: "9".repeat(32),
                kernel_boot_id: "11111111-2222-3333-4444-555555555555".into(),
            },
            &collected,
        )
        .unwrap();
        assert_eq!(auth.deployments[&boot_a].current_confirmed, sha_live_cand);
        assert_eq!(auth.min_policy_epoch, 1);

        // Missing staged Seed on disk must fail closed rather than silently skip.
        let missing = collect_authorized_seed_epochs_with(&auth, &sha_live_cand, 2, |digest| {
            if digest == sha_staged {
                Err(SwitchError::rejected("missing staged seed"))
            } else {
                Ok(1)
            }
        });
        assert!(missing.is_err());
    }
}
