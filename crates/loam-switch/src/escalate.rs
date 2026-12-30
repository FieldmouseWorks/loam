//! Bounded reboot escalation (`internal-escalate-reboot`) and fail-closed
//! lock-timeout identity resolution (`M2_SPEC.md` §6.3 step 8, `R3-1`, `S10`).

use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use loam_core::boot_auth::{AUTHORIZED_LOCK_REL_PATH, AuthorizedDeployments};
use loam_core::durable::{BoundedFlock, monotonic_now_ms};
use rustix::system::RebootCommand;

use crate::dbus_systemd::SystemdClient;
use crate::recovery::{
    claim_retiring_under_lock, finish_pre_pub_retirement, load_authorized_from_persist,
    reconcile_confirmed_tx_under_locks,
};
use crate::stage::{TrustedAnchor, load_trusted_anchor_raw};
use crate::state::{
    EscalationTraceEntry, TX_DIR, TxPhase, TxState, acquire_switch_lock, append_escalation_trace,
    load_test_fault_config, load_tx_state, read_done_marker, save_tx_state, validate_tx_id_token,
    write_done_marker,
};

const ESCALATE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EscalationDecision {
    Noop,
    StopTimersOnly,
    RetirePrePub,
    Reboot(String),
}

pub(crate) fn is_confirmed_tx(
    auth: &AuthorizedDeployments,
    boot_id: &str,
    tx_id: &str,
    live_kboot: &str,
) -> bool {
    auth.deployments
        .get(boot_id)
        .and_then(|s| s.confirmed_tx.as_ref())
        .is_some_and(|c| c.tx_id == tx_id && c.kernel_boot_id == live_kboot)
}

/// Pure lock-timeout escalation decision (`S10`): distinguishes proven
/// terminal/stale/pre-publication callbacks from missing or unreadable
/// `state.json`, failing closed via `Reboot` on missing/corrupt state.
pub(crate) fn decide_escalation_without_locks(
    tx_id: &str,
    live_kboot: &str,
    has_done_marker: bool,
    has_confirmed_tx: bool,
    state_result: Result<Option<&TxState>, &str>,
) -> EscalationDecision {
    if has_done_marker || has_confirmed_tx {
        return EscalationDecision::StopTimersOnly;
    }
    match state_result {
        Ok(Some(st)) => {
            if st.kernel_boot_id != live_kboot
                || st.tx_id != tx_id
                || st.state.is_pre_publication()
                || st.state.is_terminal()
            {
                EscalationDecision::Noop
            } else {
                EscalationDecision::Reboot(format!(
                    "lock timeout while matching tx in {:?}",
                    st.state
                ))
            }
        }
        Ok(None) => EscalationDecision::Reboot(
            "lock timeout and state.json missing without terminal marker".to_string(),
        ),
        Err(err) => {
            EscalationDecision::Reboot(format!("lock timeout and state.json unreadable: {err}"))
        }
    }
}

pub(crate) fn escalate_after_failure(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    source: &str,
    detail: &str,
) -> Result<()> {
    if let Ok(_sw_lock) = acquire_switch_lock(ESCALATE_LOCK_TIMEOUT)
        && let Ok(Some(mut st)) = load_tx_state(Path::new(TX_DIR), true)
        && st.kernel_boot_id == anchor.live_kboot
        && st.tx_id == tx_id
    {
        st.last_error = Some(detail.to_string());
        let _ = st.transition_to(TxPhase::RebootEscalation);
        let _ = save_tx_state(Path::new(TX_DIR), &st);
    }
    execute_bounded_reboot(anchor, persist_root, tx_id, source, detail)
}

/// `loam-switch internal-escalate-reboot --tx <tx_id>` (`M2_SPEC.md` §6.3 step
/// 8, `R3-1`, `S10`).
pub fn run_internal_escalate_reboot(tx_id: &str, source: &str) -> Result<()> {
    validate_tx_id_token(tx_id)?;
    let anchor = load_trusted_anchor_raw().map_err(|e| anyhow::anyhow!("{e}"))?;

    // Step 1 (Lock-independent): if done/<tx_id>.json exists for this boot,
    // this tx is already terminal — return immediately WITHOUT running blocking
    // D-Bus cleanup RPCs that could trip the 15s FailureAction=reboot-force (R3-1)!
    // Lingering terminal timers are drained outside locks before next admission (S9).
    if let Ok(Some(done)) = read_done_marker(Path::new(TX_DIR), tx_id, true)
        && done.kernel_boot_id == anchor.live_kboot
    {
        return Ok(());
    }

    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("boot-context missing persist_root")?,
    );

    // Step 2 (Bounded 2s lock claim): establish callback identity and
    // atomically claim RebootEscalation before releasing locks.
    let claim = try_claim_escalation_with_locks(&anchor, persist_root, tx_id)?;
    match claim {
        EscalationDecision::Noop | EscalationDecision::StopTimersOnly => Ok(()),
        EscalationDecision::RetirePrePub => finish_pre_pub_retirement(tx_id, &anchor.live_kboot),
        EscalationDecision::Reboot(detail) => {
            execute_bounded_reboot(&anchor, persist_root, tx_id, source, &detail)
        }
    }
}

fn try_claim_escalation_with_locks(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
) -> Result<EscalationDecision> {
    let locks = (|| -> Result<_> {
        let sw = acquire_switch_lock(ESCALATE_LOCK_TIMEOUT)?;
        let auth = BoundedFlock::acquire_under(
            persist_root,
            Path::new(AUTHORIZED_LOCK_REL_PATH),
            ESCALATE_LOCK_TIMEOUT,
        )?;
        Ok((sw, auth))
    })();

    match locks {
        Ok((_sw_lock, _auth_lock)) => claim_escalation_locked(anchor, persist_root, tx_id),
        Err(_) => Ok(claim_escalation_lock_timeout(anchor, persist_root, tx_id)),
    }
}

fn claim_escalation_locked(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
) -> Result<EscalationDecision> {
    if let Ok(Some(done)) = read_done_marker(Path::new(TX_DIR), tx_id, true)
        && done.kernel_boot_id == anchor.live_kboot
    {
        return Ok(EscalationDecision::StopTimersOnly);
    }
    let auth_res = load_authorized_from_persist(persist_root);
    match load_tx_state(Path::new(TX_DIR), true) {
        Ok(Some(mut state)) => {
            if state.kernel_boot_id != anchor.live_kboot || state.tx_id != tx_id {
                return Ok(EscalationDecision::StopTimersOnly);
            }
            if state.state.is_terminal() {
                let _ =
                    write_done_marker(Path::new(TX_DIR), tx_id, &anchor.live_kboot, state.state);
                return Ok(EscalationDecision::StopTimersOnly);
            }
            if state.state.is_pre_publication() {
                claim_retiring_under_lock(&mut state, monotonic_now_ms()?)?;
                return Ok(EscalationDecision::RetirePrePub);
            }
            // R2-1: Unreadable authorized.json on a post-publication tx
            // MUST escalate rather than silently treating confirmation as absent!
            let authorized = match auth_res {
                Ok(a) => a,
                Err(e) => {
                    let _ = state.transition_to(TxPhase::RebootEscalation);
                    let _ = save_tx_state(Path::new(TX_DIR), &state);
                    return Ok(EscalationDecision::Reboot(format!(
                        "unreadable authorized.json during escalation check: {e:#}"
                    )));
                }
            };
            if reconcile_confirmed_tx_under_locks(&mut state, &authorized, &anchor.live_kboot)? {
                return Ok(EscalationDecision::StopTimersOnly);
            }
            let prev_phase = state.state;
            state.transition_to(TxPhase::RebootEscalation)?;
            save_tx_state(Path::new(TX_DIR), &state)?;
            Ok(EscalationDecision::Reboot(format!(
                "claimed RebootEscalation from {:?}",
                prev_phase
            )))
        }
        Ok(None) | Err(_)
            if auth_res.as_ref().is_ok_and(|a| {
                is_confirmed_tx(a, &anchor.boot_ctx.boot_id, tx_id, &anchor.live_kboot)
            }) =>
        {
            let _ = write_done_marker(
                Path::new(TX_DIR),
                tx_id,
                &anchor.live_kboot,
                TxPhase::Confirmed,
            );
            Ok(EscalationDecision::StopTimersOnly)
        }
        Ok(None) => Ok(EscalationDecision::Reboot(
            "missing state.json without terminal marker or confirmed_tx".to_string(),
        )),
        Err(e) => Ok(EscalationDecision::Reboot(format!(
            "unreadable state.json without terminal marker: {e:#}"
        ))),
    }
}

fn claim_escalation_lock_timeout(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
) -> EscalationDecision {
    let has_done = read_done_marker(Path::new(TX_DIR), tx_id, true)
        .ok()
        .flatten()
        .is_some_and(|d| d.kernel_boot_id == anchor.live_kboot);
    let has_confirmed = load_authorized_from_persist(persist_root)
        .ok()
        .is_some_and(|a| is_confirmed_tx(&a, &anchor.boot_ctx.boot_id, tx_id, &anchor.live_kboot));
    let loaded = load_tx_state(Path::new(TX_DIR), true);
    let state_ref = match &loaded {
        Ok(opt) => Ok(opt.as_ref()),
        Err(e) => Err(format!("{e:#}")),
    };
    decide_escalation_without_locks(
        tx_id,
        &anchor.live_kboot,
        has_done,
        has_confirmed,
        state_ref.as_ref().map(|o| *o).map_err(String::as_str),
    )
}

fn log_console(msg: &str) {
    eprintln!("{msg}");
    if let Ok(mut f) = fs::OpenOptions::new().write(true).open("/dev/console") {
        use std::io::Write;
        let _ = writeln!(f, "{msg}");
    }
}

pub(crate) fn execute_bounded_reboot(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    source: &str,
    detail: &str,
) -> Result<()> {
    log_console(&format!(
        "loam-switch: REBOOT ESCALATION source={source} tx={tx_id}: {detail}"
    ));
    let faults = load_test_fault_config(anchor.boot_ctx.trusted_initrd_probe.is_some());
    if faults.fail_escalate_helper {
        // Test-only M2-E4c hook: exit non-zero so `FailureAction=reboot-force`
        // on `loam-revert-escalate@.service` forces reboot independently!
        let _ = append_escalation_trace(
            persist_root,
            &EscalationTraceEntry {
                event: "escalation_helper_failed",
                source,
                tx_id,
                kernel_boot_id: &anchor.live_kboot,
                mono_ms: monotonic_now_ms().unwrap_or(0),
                detail: "fault-injected escalation helper failure",
            },
        );
        bail!("fault-injected escalation helper failure (testing FailureAction=reboot-force)");
    }

    let _ = append_escalation_trace(
        persist_root,
        &EscalationTraceEntry {
            event: "reboot_escalation",
            source,
            tx_id,
            kernel_boot_id: &anchor.live_kboot,
            mono_ms: monotonic_now_ms().unwrap_or(0),
            detail,
        },
    );

    // Bounded 2s best-effort sync() on a detached helper thread.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        rustix::fs::sync();
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(Duration::from_secs(2));

    if let Ok(mut client) = SystemdClient::connect_resilient(Duration::from_secs(2))
        && client.reboot().is_ok()
    {
        // Give systemd a brief window to act on Manager.Reboot() before falling back.
        thread::sleep(Duration::from_secs(3));
    }

    rustix::system::reboot(RebootCommand::Restart)
        .map_err(|e| anyhow::anyhow!("direct reboot(Restart) syscall failed: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn escalation_fails_closed_on_missing_or_corrupt_state_and_skips_stale_or_done() {
        let kboot = "11111111-2222-3333-4444-555555555555";
        let tx_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tx_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let st_b = TxState {
            schema: crate::state::TX_STATE_SCHEMA,
            tx_id: tx_b.into(),
            kernel_boot_id: kboot.into(),
            boot_id: format!("sha256:{}", "a".repeat(64)),
            state: TxPhase::Reconciling,
            authorized_revision: 1,
            allow_downgrade: false,
            policy_only: false,
            owner_pid: std::process::id(),
            owner_start_time_ticks: 1,
            owner_started_mono_ms: 1_000,
            retirer_pid: None,
            retirer_start_time_ticks: None,
            retiring_started_mono_ms: None,
            deadlines: crate::state::TxDeadlines::compute(60, 1_000).unwrap(),
            observed_revert_elapse_usec: None,
            observed_escalation_elapse_usec: None,
            prev_seed_sha256: "b".repeat(64),
            cand_seed_sha256: "c".repeat(64),
            expected_cgroup: format!("/system.slice/loam-switch-activate@{tx_b}.service"),
            published_reached: true,
            pre_activation_running_jobs: None,
            intended_actions: Vec::new(),
            affected_units: BTreeSet::new(),
            candidate_only_units: BTreeSet::new(),
            newly_enabled_inactive_units: BTreeSet::new(),
            submitted_jobs: Vec::new(),
            last_error: None,
        };

        assert!(matches!(
            decide_escalation_without_locks(tx_a, kboot, false, false, Ok(None)),
            EscalationDecision::Reboot(_)
        ));
        assert!(matches!(
            decide_escalation_without_locks(tx_a, kboot, false, false, Err("corrupt")),
            EscalationDecision::Reboot(_)
        ));
        assert_eq!(
            decide_escalation_without_locks(tx_a, kboot, true, false, Ok(None)),
            EscalationDecision::StopTimersOnly
        );
        assert_eq!(
            decide_escalation_without_locks(tx_a, kboot, false, true, Ok(None)),
            EscalationDecision::StopTimersOnly
        );
        assert_eq!(
            decide_escalation_without_locks(tx_a, kboot, false, false, Ok(Some(&st_b))),
            EscalationDecision::Noop
        );
        assert!(matches!(
            decide_escalation_without_locks(tx_b, kboot, false, false, Ok(Some(&st_b))),
            EscalationDecision::Reboot(_)
        ));
    }
}
