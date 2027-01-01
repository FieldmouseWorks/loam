//! Internal systemd recovery callbacks (`internal-activate`,
//! `internal-activation-stopped`, `internal-revert`, `internal-escalate-reboot`)
//! and recursive cgroup v2 writer fencing (`M2_SPEC.md` §6.3 steps 4–8, `R3-1`,
//! `R3-2`, `R3-8`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments};
use loam_core::durable::{BoundedFlock, monotonic_now_ms, read_confined_root_owned_file_under};

use crate::dbus_systemd::SystemdClient;
use crate::escalate::{escalate_after_failure, execute_bounded_reboot, is_confirmed_tx};
use crate::held::{WaitedJob, capture_pre_activation_running_jobs, wait_for_jobs};
use crate::reconcile::{ConvergeDirection, run_shared_convergence};
use crate::stage::{TrustedAnchor, load_trusted_anchor_raw};
use crate::state::{
    CURRENT_LINK, ETC_STATE_DIR, EscalationTraceEntry, GC_ROOTS_DIR, GENERATIONS_DIR, RUN_LOAM_DIR,
    TX_DIR, TestFaultConfig, TxPhase, TxState, acquire_switch_lock, append_escalation_trace,
    load_test_fault_config, load_tx_state, read_done_marker, read_pid_start_time_ticks,
    remove_gc_root_pin, save_tx_state, validate_tx_id_token, write_done_marker,
};

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const SIGKILL: i32 = 9;
const TRANSIENT_DIR: &str = "/run/systemd/transient";

/// Loads and verifies `/persist/var/lib/loam/deployments/authorized.json`.
pub(crate) fn load_authorized_from_persist(persist_root: &Path) -> Result<AuthorizedDeployments> {
    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
        .context("reading authorized.json")?;
    AuthorizedDeployments::from_verified_bytes(&raw).context("verifying authorized.json")
}

/// Reconciles `state.json` against `authorized.json` STRICTLY for `state.tx_id`
/// on `live_kboot`, never overwriting `RebootEscalation`.
pub(crate) fn reconcile_confirmed_tx_under_locks(
    state: &mut TxState,
    authorized: &AuthorizedDeployments,
    live_kboot: &str,
) -> Result<bool> {
    if state.kernel_boot_id != live_kboot
        || state.state == TxPhase::RebootEscalation
        || state.state.is_terminal()
    {
        return Ok(false);
    }
    let Some(slots) = authorized.deployments.get(&state.boot_id) else {
        return Ok(false);
    };
    let Some(confirmed) = &slots.confirmed_tx else {
        return Ok(false);
    };
    if confirmed.tx_id == state.tx_id && confirmed.kernel_boot_id == live_kboot {
        write_done_marker(
            Path::new(TX_DIR),
            &state.tx_id,
            live_kboot,
            TxPhase::Confirmed,
        )?;
        state.transition_to(TxPhase::Confirmed)?;
        save_tx_state(Path::new(TX_DIR), state)?;
        return Ok(true);
    }
    Ok(false)
}

/// Returns true if any transient timer/activation unit or GC pin for `tx_id`
/// still exists after a terminal transition (e.g. confirm died after saving
/// `Confirmed` before stopping timers, `S9`).
pub(crate) fn has_lingering_terminal_tx_artifacts(tx_id: &str) -> bool {
    if validate_tx_id_token(tx_id).is_err() {
        return false;
    }
    let gc_pin = Path::new(GC_ROOTS_DIR).join(format!("tx-{tx_id}.json"));
    if fs::symlink_metadata(&gc_pin).is_ok() {
        return true;
    }
    let transient = Path::new(TRANSIENT_DIR);
    for name in [
        format!("loam-revert@{tx_id}.timer"),
        format!("loam-revert-escalate@{tx_id}.timer"),
        format!("loam-switch-activate@{tx_id}.service"),
    ] {
        if fs::symlink_metadata(transient.join(name)).is_ok() {
            return true;
        }
    }
    false
}

/// Idempotently drains lingering transient units, GC root pin, and `/etc` tx
/// scratch for a known terminal transaction strictly OUTSIDE locks (`S9`).
pub(crate) fn drain_terminal_tx_outside_locks(tx_id: &str) -> Result<()> {
    validate_tx_id_token(tx_id)?;
    let units = [
        format!("loam-revert@{tx_id}.timer"),
        format!("loam-revert-escalate@{tx_id}.timer"),
        format!("loam-switch-activate@{tx_id}.service"),
    ];
    let mut client = SystemdClient::connect_resilient(Duration::from_secs(5))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        for u in &units {
            let _ = client.stop_unit(u, "replace");
            let _ = client.reset_failed_unit(u);
        }
        remove_gc_root_pin(Path::new(RUN_LOAM_DIR), tx_id);
        let _ = fs::remove_dir_all(Path::new(ETC_STATE_DIR).join(format!("tx-{tx_id}")));
        if !has_lingering_terminal_tx_artifacts(tx_id) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "lingering transient artifacts for terminal tx '{tx_id}' did not clear within 3s"
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Stops both transaction safety timers best-effort under one bounded 2s
/// aggregate client deadline (`R3-1`) and removes the tx GC pin.
pub(crate) fn stop_tx_timers(client: &mut SystemdClient, tx_id: &str) {
    let prev = client.deadline();
    let dl = Instant::now() + Duration::from_secs(2);
    client.set_deadline(Some(prev.map_or(dl, |p| p.min(dl))));
    let _ = client.stop_unit(&format!("loam-revert@{tx_id}.timer"), "replace");
    let _ = client.stop_unit(&format!("loam-revert-escalate@{tx_id}.timer"), "replace");
    let _ = client.reset_failed_unit(&format!("loam-revert@{tx_id}.timer"));
    let _ = client.reset_failed_unit(&format!("loam-revert-escalate@{tx_id}.timer"));
    client.set_deadline(prev);
    remove_gc_root_pin(Path::new(RUN_LOAM_DIR), tx_id);
}

/// Drains transient timers, activation unit, GC root pin, and `/etc` tx dir
/// for an unpublished transaction strictly OUTSIDE transaction locks (`R3-2`).
pub(crate) fn drain_pre_pub_tx_outside_locks(tx_id: &str) {
    if let Ok(mut client) = SystemdClient::connect_resilient(Duration::from_secs(5)) {
        stop_tx_timers(&mut client, tx_id);
        let act_unit = format!("loam-switch-activate@{tx_id}.service");
        let _ = client.stop_unit(&act_unit, "replace");
        let _ = client.kill_unit(&act_unit, "all", SIGKILL);
        let _ = client.reset_failed_unit(&act_unit);
    }
    remove_gc_root_pin(Path::new(RUN_LOAM_DIR), tx_id);
    if validate_tx_id_token(tx_id).is_ok() {
        let _ = fs::remove_dir_all(Path::new(ETC_STATE_DIR).join(format!("tx-{tx_id}")));
    }
}

/// Completes retirement of a pre-publication transaction after draining outside
/// locks: reacquires `switch.lock`, verifies `tx_id && Retiring`, writes
/// `done/<tx_id>.json` (`AbortedPrePublish`), and saves `state.json`.
pub(crate) fn finish_pre_pub_retirement(tx_id: &str, live_kboot: &str) -> Result<()> {
    drain_pre_pub_tx_outside_locks(tx_id);
    let has_probe =
        load_trusted_anchor_raw().is_ok_and(|a| a.boot_ctx.trusted_initrd_probe.is_some());
    if load_test_fault_config(has_probe).crash_retiring_after_drain {
        crate::state::trigger_self_sigkill();
    }
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
        .context("acquiring switch.lock to finalize pre-publication retirement")?;
    let Some(mut state) = load_tx_state(Path::new(TX_DIR), true)? else {
        return Ok(());
    };
    if state.kernel_boot_id == live_kboot
        && state.tx_id == tx_id
        && state.state == TxPhase::Retiring
    {
        write_done_marker(
            Path::new(TX_DIR),
            tx_id,
            live_kboot,
            TxPhase::AbortedPrePublish,
        )?;
        state.transition_to(TxPhase::AbortedPrePublish)?;
        save_tx_state(Path::new(TX_DIR), &state)?;
    }
    Ok(())
}

/// Retires an unpublished transaction whose safety-timer arming failed.
pub(crate) fn abort_failed_arming(live_kboot: &str, tx_id: &str) {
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

/// Marks a pre-publication transaction as `Retiring` owned by the current
/// process under `switch.lock`.
pub(crate) fn claim_retiring_under_lock(state: &mut TxState, now_mono_ms: u64) -> Result<()> {
    let my_pid = std::process::id();
    let my_ticks = read_pid_start_time_ticks(my_pid)?;
    state.transition_to(TxPhase::Retiring)?;
    state.retirer_pid = Some(my_pid);
    state.retirer_start_time_ticks = Some(my_ticks);
    state.retiring_started_mono_ms = Some(now_mono_ms);
    save_tx_state(Path::new(TX_DIR), state)
}

/// `loam-switch internal-activate --tx <tx_id>` (`M2_SPEC.md` §6.3 step 4).
pub fn run_internal_activate(tx_id: &str) -> Result<()> {
    validate_tx_id_token(tx_id)?;
    let anchor = load_trusted_anchor_raw().map_err(|e| anyhow::anyhow!("{e}"))?;
    let faults = load_test_fault_config(anchor.boot_ctx.trusted_initrd_probe.is_some());
    let mut client = SystemdClient::connect_resilient(Duration::from_secs(10))?;

    if faults.hang_activate_ignore_sigterm {
        // Test-only M2-E3a hook: hang ignoring SIGTERM inside our cgroup until
        // TimeoutStartFailureMode=kill sends SIGKILL at 3/4 * window!
        let _ = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; sleep 600"])
            .status();
        bail!("fault-injected activate hang unexpectedly returned");
    }

    // R2-9: Verify concrete transient provenance of this activation service
    // (FragmentPath == /run/systemd/transient/loam-switch-activate@<tx>.service,
    // empty DropInPaths) BEFORE transitioning `Armed -> Published`!
    let act_unit = format!("loam-switch-activate@{tx_id}.service");
    let act_path = client.load_unit_resilient(&act_unit)?;
    let act_props = client.get_unit_properties_resilient(&act_path.as_ref())?;
    let expected_frag = format!("/run/systemd/transient/{act_unit}");
    ensure!(
        act_props.load_state == "loaded"
            && act_props.fragment_path == expected_frag
            && act_props.drop_in_paths.is_empty(),
        "activation unit '{act_unit}' transient provenance invalid (load={}, frag='{}', dropins={:?})",
        act_props.load_state,
        act_props.fragment_path,
        act_props.drop_in_paths
    );

    // Capture `held::begin` snapshot BEFORE flipping /run/loam/current.
    let pre_act = capture_pre_activation_running_jobs(&mut client)?;
    let observed_cgroup = read_self_cgroup_path(tx_id)?;

    // Claim `Armed -> Published -> Reconciling` under switch.lock and persist
    // `expected_cgroup`, `published_reached`, and `pre_activation_running_jobs`
    // BEFORE any mutation (`R2-8`)!
    let mut state = {
        let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
            .context("acquiring switch.lock in internal-activate")?;
        let mut st = load_tx_state(Path::new(TX_DIR), true)?
            .context("missing tx state.json in internal-activate")?;
        ensure!(
            st.kernel_boot_id == anchor.live_kboot && st.tx_id == tx_id,
            "internal-activate tx/boot mismatch"
        );
        ensure!(
            st.state == TxPhase::Armed,
            "internal-activate expected Armed state, found {:?}",
            st.state
        );
        let now = monotonic_now_ms()?;
        ensure!(
            now < st.deadlines.activation_deadline_mono_ms,
            "internal-activate started past absolute activation deadline ({now}ms >= {}ms)",
            st.deadlines.activation_deadline_mono_ms
        );
        st.expected_cgroup = observed_cgroup;
        st.published_reached = true;
        st.pre_activation_running_jobs = Some(pre_act);
        st.transition_to(TxPhase::Published)?;
        save_tx_state(Path::new(TX_DIR), &st)?;
        st.transition_to(TxPhase::Reconciling)?;
        save_tx_state(Path::new(TX_DIR), &st)?;
        st
    };

    let deadline = state.deadlines.activation_deadline_mono_ms;
    if let Err(err) = run_shared_convergence(
        &mut client,
        &anchor,
        &mut state,
        ConvergeDirection::Forward,
        deadline,
        &faults,
    ) {
        record_last_error(&anchor.live_kboot, tx_id, &format!("{err:#}"));
        return Err(err);
    }

    // Transition `Reconciling -> PendingConfirmation` under switch.lock
    // (never overwriting `RebootEscalation`!).
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)
        .context("acquiring switch.lock to mark PendingConfirmation")?;
    let mut latest = load_tx_state(Path::new(TX_DIR), true)?
        .context("missing tx state.json after forward convergence")?;
    ensure!(
        latest.kernel_boot_id == anchor.live_kboot
            && latest.tx_id == tx_id
            && latest.state == TxPhase::Reconciling,
        "tx '{tx_id}' changed state to {:?} during forward convergence",
        latest.state
    );
    latest.transition_to(TxPhase::PendingConfirmation)?;
    save_tx_state(Path::new(TX_DIR), &latest)?;
    Ok(())
}

fn read_self_cgroup_path(tx_id: &str) -> Result<String> {
    let raw = fs::read_to_string("/proc/self/cgroup").context("reading /proc/self/cgroup")?;
    parse_and_verify_self_cgroup(&raw, tx_id)
}

/// Verifies `/proc/self/cgroup` places `loam-switch-activate@<tx_id>.service`
/// directly in `/system.slice/` (`S5`) and fails closed on any mismatch.
pub(crate) fn parse_and_verify_self_cgroup(raw: &str, tx_id: &str) -> Result<String> {
    let expected = format!("/system.slice/loam-switch-activate@{tx_id}.service");
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            ensure!(
                trimmed == expected,
                "activation writer cgroup '{trimmed}' != expected '{expected}'"
            );
            return Ok(trimmed.to_string());
        }
    }
    bail!("missing cgroup v2 ('0::') entry in /proc/self/cgroup for tx '{tx_id}'")
}

fn record_last_error(live_kboot: &str, tx_id: &str, msg: &str) {
    if let Ok(_lock) = acquire_switch_lock(Duration::from_secs(2))
        && let Ok(Some(mut st)) = load_tx_state(Path::new(TX_DIR), true)
        && st.kernel_boot_id == live_kboot
        && st.tx_id == tx_id
    {
        st.last_error = Some(msg.to_string());
        let _ = save_tx_state(Path::new(TX_DIR), &st);
    }
}

/// `loam-switch internal-activation-stopped --tx <tx_id>` (`ExecStopPost`,
/// `M2_SPEC.md` §6.3 step 5).
pub fn run_internal_activation_stopped(tx_id: &str) -> Result<()> {
    validate_tx_id_token(tx_id)?;
    let anchor = load_trusted_anchor_raw().map_err(|e| anyhow::anyhow!("{e}"))?;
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

    enum Action {
        Noop,
        StopTimers,
        TriggerRevert,
    }

    let action = {
        let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)?;
        let _auth_lock = BoundedFlock::acquire_under(
            persist_root,
            Path::new(AUTHORIZED_LOCK_REL_PATH),
            LOCK_TIMEOUT,
        )?;
        let auth_res = load_authorized_from_persist(persist_root);
        match load_tx_state(Path::new(TX_DIR), true) {
            Ok(Some(mut state)) => {
                if state.kernel_boot_id != anchor.live_kboot || state.tx_id != tx_id {
                    return Ok(());
                }
                if state.state == TxPhase::RebootEscalation || state.state.is_terminal() {
                    return Ok(());
                }
                match &auth_res {
                    Ok(auth)
                        if reconcile_confirmed_tx_under_locks(
                            &mut state,
                            auth,
                            &anchor.live_kboot,
                        )? =>
                    {
                        Action::StopTimers
                    }
                    // R2-1: Unreadable authorized.json triggers revert/escalation (never assumes unconfirmed).
                    Err(_) => Action::TriggerRevert,
                    Ok(_)
                        if matches!(
                            state.state,
                            TxPhase::Armed | TxPhase::Published | TxPhase::Reconciling
                        ) =>
                    {
                        state.transition_to(TxPhase::Fencing)?;
                        save_tx_state(Path::new(TX_DIR), &state)?;
                        Action::TriggerRevert
                    }
                    Ok(_) => Action::Noop,
                }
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
                Action::StopTimers
            }
            // S10/R2-1: Missing/unreadable state.json or authorized.json fails closed via revert/escalation.
            Ok(None) | Err(_) => Action::TriggerRevert,
        }
    };

    match action {
        Action::Noop => Ok(()),
        Action::StopTimers => {
            if let Ok(mut client) = SystemdClient::connect_resilient(Duration::from_secs(5)) {
                stop_tx_timers(&mut client, tx_id);
            }
            Ok(())
        }
        Action::TriggerRevert => {
            let mut client = SystemdClient::connect_resilient(Duration::from_secs(10))?;
            let _ = client.start_unit(&format!("loam-revert@{tx_id}.service"), "replace")?;
            Ok(())
        }
    }
}

enum RevertPlan {
    Noop,
    StopTimersOnly,
    RetirePrePub,
    FenceAndRevert(Box<TxState>),
    Escalate(&'static str, String),
}

/// `loam-switch internal-revert --tx <tx_id>` (`M2_SPEC.md` §6.3 step 7, `S9`,
/// `S10`).
pub fn run_internal_revert(tx_id: &str) -> Result<()> {
    validate_tx_id_token(tx_id)?;
    let anchor = load_trusted_anchor_raw().map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Ok(Some(done)) = read_done_marker(Path::new(TX_DIR), tx_id, true)
        && done.kernel_boot_id == anchor.live_kboot
    {
        if let Ok(mut client) = SystemdClient::connect_resilient(Duration::from_secs(2)) {
            stop_tx_timers(&mut client, tx_id);
        }
        return Ok(());
    }

    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("boot-context missing persist_root")?,
    );
    let faults = load_test_fault_config(anchor.boot_ctx.trusted_initrd_probe.is_some());
    if let Some(stall_secs) = faults.pre_lock_stall_revert_secs {
        // Test-only M2-E4b hook: durably record monotonic stall entry BEFORE
        // sleeping so the host proves the abort entered pre-lock stall (~2s)
        // and independent escalation fired cleanly (~30s) (`S10`).
        let _ = append_escalation_trace(
            persist_root,
            &EscalationTraceEntry {
                event: "revert_pre_lock_stall_entered",
                source: "revert_callback",
                tx_id,
                kernel_boot_id: &anchor.live_kboot,
                mono_ms: monotonic_now_ms().unwrap_or(0),
                detail: "fault-injected pre-lock revert stall entered",
            },
        );
        thread::sleep(Duration::from_secs(stall_secs));
    }
    match plan_revert_under_locks(&anchor, persist_root, tx_id)? {
        RevertPlan::Noop => Ok(()),
        RevertPlan::StopTimersOnly => {
            if let Ok(mut client) = SystemdClient::connect_resilient(Duration::from_secs(5)) {
                stop_tx_timers(&mut client, tx_id);
            }
            Ok(())
        }
        RevertPlan::RetirePrePub => finish_pre_pub_retirement(tx_id, &anchor.live_kboot),
        RevertPlan::FenceAndRevert(state) => {
            execute_fence_and_revert(&anchor, persist_root, *state, &faults)
        }
        RevertPlan::Escalate(source, detail) => {
            execute_bounded_reboot(&anchor, persist_root, tx_id, source, &detail)
        }
    }
}

fn plan_revert_under_locks(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
) -> Result<RevertPlan> {
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )?;
    if let Ok(Some(done)) = read_done_marker(Path::new(TX_DIR), tx_id, true)
        && done.kernel_boot_id == anchor.live_kboot
    {
        return Ok(RevertPlan::StopTimersOnly);
    }
    let auth_res = load_authorized_from_persist(persist_root);
    match load_tx_state(Path::new(TX_DIR), true) {
        Ok(Some(mut state)) => {
            if state.kernel_boot_id != anchor.live_kboot || state.tx_id != tx_id {
                Ok(RevertPlan::StopTimersOnly)
            } else if state.state == TxPhase::RebootEscalation {
                Ok(RevertPlan::Noop)
            } else if state.state.is_terminal() {
                let _ =
                    write_done_marker(Path::new(TX_DIR), tx_id, &anchor.live_kboot, state.state);
                Ok(RevertPlan::StopTimersOnly)
            } else if state.state.is_pre_publication() {
                claim_retiring_under_lock(&mut state, monotonic_now_ms()?)?;
                Ok(RevertPlan::RetirePrePub)
            } else {
                // R2-1: On any post-publication phase, an unreadable authorized.json
                // MUST escalate to reboot rather than assuming confirmation did not occur!
                let auth = match auth_res {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = state.transition_to(TxPhase::RebootEscalation);
                        let _ = save_tx_state(Path::new(TX_DIR), &state);
                        return Ok(RevertPlan::Escalate(
                            "revert_unreadable_authorized",
                            format!("cannot verify confirmation from authorized.json: {e:#}"),
                        ));
                    }
                };
                if reconcile_confirmed_tx_under_locks(&mut state, &auth, &anchor.live_kboot)? {
                    Ok(RevertPlan::StopTimersOnly)
                } else {
                    state.transition_to(TxPhase::Fencing)?;
                    save_tx_state(Path::new(TX_DIR), &state)?;
                    Ok(RevertPlan::FenceAndRevert(Box::new(state)))
                }
            }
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
            Ok(RevertPlan::StopTimersOnly)
        }
        Ok(None) => Ok(RevertPlan::Escalate(
            "revert_missing_state",
            "missing state.json without terminal marker or confirmed_tx".to_string(),
        )),
        Err(e) => Ok(RevertPlan::Escalate(
            "revert_corrupt_state",
            format!("unreadable state.json without terminal marker: {e:#}"),
        )),
    }
}

fn execute_fence_and_revert(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    mut state: TxState,
    faults: &TestFaultConfig,
) -> Result<()> {
    let tx_id = state.tx_id.clone();
    let mut client = match SystemdClient::connect_resilient(Duration::from_secs(10)) {
        Ok(c) => c,
        Err(err) => {
            return escalate_after_failure(
                anchor,
                persist_root,
                &tx_id,
                "revert_failure",
                &format!("connect_resilient failed: {err:#}"),
            );
        }
    };
    eprintln!(
        "loam-switch: internal-revert tx={tx_id} transport={}",
        client.transport().as_str()
    );

    // 1. Recursive cgroup v2 writer fencing (`I5`).
    if let Err(err) = fence_activation_writer(&mut client, &state, faults) {
        let _ = append_escalation_trace(
            persist_root,
            &EscalationTraceEntry {
                event: "fence_failed",
                source: "fence_failure",
                tx_id: &tx_id,
                kernel_boot_id: &anchor.live_kboot,
                mono_ms: monotonic_now_ms().unwrap_or(0),
                detail: &format!("{err:#}"),
            },
        );
        return escalate_after_failure(
            anchor,
            persist_root,
            &tx_id,
            "fence_failure",
            &format!("{err:#}"),
        );
    }

    // 2. Claim `Fencing -> Reverting` under switch.lock (abort unless still Fencing).
    {
        let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)?;
        let mut cur = load_tx_state(Path::new(TX_DIR), true)?
            .context("missing tx state.json before Reverting")?;
        if cur.kernel_boot_id != anchor.live_kboot
            || cur.tx_id != tx_id
            || cur.state != TxPhase::Fencing
        {
            return Ok(());
        }
        cur.transition_to(TxPhase::Reverting)?;
        save_tx_state(Path::new(TX_DIR), &cur)?;
        state = cur;
    }

    // 3. R2-8: If the writer was fenced BEFORE ever reaching `Published`,
    // `/run/loam/current` still points to `prev`, no jobs were submitted, and
    // `/etc` was never mutated, skip destructive `cand -> prev` convergence so
    // untouched running services and completed oneshots are not restarted!
    let current_target = fs::read_link(CURRENT_LINK)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let has_etc_ops_applied = etc_tx_has_applied_ops(&tx_id);
    let skip_convergence =
        is_clean_armed_abort(&state, current_target.as_deref(), has_etc_ops_applied);

    if !skip_convergence {
        let now_ms = monotonic_now_ms()?;
        let budget_end = now_ms.saturating_add(state.deadlines.revert_budget_secs * 1_000);
        let esc_guard = state
            .deadlines
            .escalation_deadline_mono_ms
            .saturating_sub(2_000);
        let revert_deadline = budget_end.min(esc_guard).max(now_ms.saturating_add(3_000));

        if let Err(err) = run_shared_convergence(
            &mut client,
            anchor,
            &mut state,
            ConvergeDirection::Revert,
            revert_deadline,
            faults,
        ) {
            return escalate_after_failure(
                anchor,
                persist_root,
                &tx_id,
                "revert_failure",
                &format!("{err:#}"),
            );
        }
    }

    // 4. Mark `PreviousConfirmed` + lock-independent `done/<tx_id>.json`.
    // S3: Only disarm timers, remove GC pin, and delete `/etc` journal if we
    // actually committed `PreviousConfirmed` (never when RebootEscalation won
    // or another transaction superseded this tx_id).
    if finalize_previous_confirmed(anchor, &tx_id)? {
        stop_tx_timers(&mut client, &tx_id);
        let _ = fs::remove_dir_all(Path::new(ETC_STATE_DIR).join(format!("tx-{tx_id}")));
    }
    Ok(())
}

fn finalize_previous_confirmed(anchor: &TrustedAnchor, tx_id: &str) -> Result<bool> {
    let _sw_lock = acquire_switch_lock(LOCK_TIMEOUT)?;
    finalize_previous_confirmed_in_dir(Path::new(TX_DIR), &anchor.live_kboot, tx_id, true)
}

fn finalize_previous_confirmed_in_dir(
    tx_dir: &Path,
    live_kboot: &str,
    tx_id: &str,
    require_root_owned: bool,
) -> Result<bool> {
    let mut cur = load_tx_state(tx_dir, require_root_owned)?
        .context("missing tx state.json after revert convergence")?;
    // R2-1 / §6.3: Only finalize `PreviousConfirmed` when this exact tx is
    // still in `Reverting` under switch.lock (rejecting `RebootEscalation`,
    // `Fencing` from a concurrent revert, and any terminal or superseded phase).
    if cur.kernel_boot_id != live_kboot || cur.tx_id != tx_id || cur.state != TxPhase::Reverting {
        return Ok(false);
    }
    write_done_marker(tx_dir, tx_id, live_kboot, TxPhase::PreviousConfirmed)?;
    cur.transition_to(TxPhase::PreviousConfirmed)?;
    save_tx_state(tx_dir, &cur)?;
    Ok(true)
}

/// Fences `loam-switch-activate@<tx_id>.service` until:
/// 1. Zero jobs in `ListJobs` for the unit,
/// 2. Unit is absent OR `ActiveState ∈ {"inactive", "failed"}`,
/// 3. If loaded with a non-empty `ControlGroup`, it matches `expected_cgroup` (`S5`), AND
/// 4. `/sys/fs/cgroup<expected_cgroup>` is `ENOENT` OR `cgroup.events` reads
///    `populated 0` AND `cgroup.procs` is empty.
///
/// All D-Bus operations and reconnects are bounded by the fencing budget (`S14`).
fn fence_activation_writer(
    client: &mut SystemdClient,
    state: &TxState,
    faults: &TestFaultConfig,
) -> Result<()> {
    let unit = format!("loam-switch-activate@{}.service", state.tx_id);
    let expected_exact = format!("/system.slice/{unit}");
    ensure!(
        state.expected_cgroup == expected_exact,
        "unexpected expected_cgroup '{}' != '{expected_exact}' for tx '{}'",
        state.expected_cgroup,
        state.tx_id
    );

    let timeout = Duration::from_secs(state.deadlines.fence_timeout_secs());
    let fence_deadline = Instant::now() + timeout;
    client.set_deadline(Some(fence_deadline));
    let res =
        fence_activation_writer_bounded(client, state, &unit, faults, timeout, fence_deadline);
    client.set_deadline(None);
    res
}

fn fence_activation_writer_bounded(
    client: &mut SystemdClient,
    state: &TxState,
    unit: &str,
    faults: &TestFaultConfig,
    timeout: Duration,
    fence_deadline: Instant,
) -> Result<()> {
    client.subscribe()?;
    if let Ok(Some(path)) = client.get_unit_if_loaded(unit)
        && let Ok(props) = client.get_unit_properties_resilient(&path.as_ref())
        && props.active_state != "inactive"
        && props.active_state != "failed"
    {
        if let Ok(Some(jid)) = client.stop_unit(unit, "replace") {
            let stop_jobs = BTreeMap::from([(jid, WaitedJob::new(unit, "stop"))]);
            let rem_ms = fence_deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(2_000) as u64;
            let stop_deadline = monotonic_now_ms()?.saturating_add(rem_ms);
            let _ = wait_for_jobs(client, &stop_jobs, true, &[], stop_deadline, false);
        }
        let _ = client.kill_unit(unit, "all", SIGKILL);
    }

    let cgroup_dir =
        Path::new("/sys/fs/cgroup").join(state.expected_cgroup.trim_start_matches('/'));

    loop {
        let jobs_ok = client
            .list_jobs()
            .is_ok_and(|jobs| !jobs.iter().any(|j| j.unit == unit));
        let unit_ok = match client.get_unit_if_loaded(unit) {
            Ok(None) => true,
            Ok(Some(path)) => match client.get_unit_properties_resilient(&path.as_ref()) {
                Ok(p) => {
                    // S5: Fail closed if PID 1 reports a non-empty ControlGroup
                    // inconsistent with `state.expected_cgroup`.
                    let cg_match = if p.load_state == "loaded" {
                        client
                            .get_service_properties_resilient(&path.as_ref())
                            .is_ok_and(|sp| {
                                sp.control_group.is_empty()
                                    || sp.control_group == state.expected_cgroup
                            })
                    } else {
                        true
                    };
                    cg_match
                        && (p.load_state == "not-found"
                            || p.active_state == "inactive"
                            || p.active_state == "failed")
                }
                Err(_) => false,
            },
            Err(_) => false,
        };
        let cgroup_ok = if faults.fail_fence_simulate_populated {
            false
        } else {
            is_cgroup_depopulated(&cgroup_dir)
        };

        if jobs_ok && unit_ok && cgroup_ok {
            let _ = client.reset_failed_unit(unit);
            return Ok(());
        }
        if Instant::now() >= fence_deadline {
            bail!(
                "activation writer fence timed out after {:?} (jobs_ok={jobs_ok}, unit_ok={unit_ok}, cgroup_ok={cgroup_ok}, cgroup={})",
                timeout,
                cgroup_dir.display()
            );
        }
        let _ = client.kill_unit(unit, "all", SIGKILL);
        thread::sleep(Duration::from_millis(50));
    }
}

pub(crate) fn is_clean_armed_abort(
    state: &TxState,
    current_link_target: Option<&str>,
    has_etc_ops_applied: bool,
) -> bool {
    let expected_prev = format!("{GENERATIONS_DIR}/{}", state.prev_seed_sha256);
    !state.published_reached
        && current_link_target == Some(expected_prev.as_str())
        && state.submitted_jobs.is_empty()
        && state.intended_actions.is_empty()
        && !has_etc_ops_applied
}

fn etc_tx_has_applied_ops(tx_id: &str) -> bool {
    if validate_tx_id_token(tx_id).is_err() {
        return true;
    }
    !loam_core::etc_reconcile::is_etc_tx_untouched(Path::new(ETC_STATE_DIR), tx_id, true)
}

pub(crate) fn is_cgroup_depopulated(cgroup_dir: &Path) -> bool {
    let events_path = cgroup_dir.join("cgroup.events");
    let events = match fs::read_to_string(&events_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let populated_zero = events.lines().any(|l| l.trim() == "populated 0");
    if !populated_zero {
        return false;
    }
    let procs_path = cgroup_dir.join("cgroup.procs");
    match fs::read_to_string(&procs_path) {
        Ok(s) => s.trim().is_empty(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn cgroup_depopulation_checks_events_and_procs_and_enoent() {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("cg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Missing cgroup directory counts as depopulated.
        assert!(is_cgroup_depopulated(&dir));

        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        fs::write(dir.join("cgroup.procs"), "").unwrap();
        assert!(!is_cgroup_depopulated(&dir));

        fs::write(dir.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        fs::write(dir.join("cgroup.procs"), "12345\n").unwrap();
        assert!(!is_cgroup_depopulated(&dir));

        fs::write(dir.join("cgroup.procs"), "\n").unwrap();
        assert!(is_cgroup_depopulated(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_confirmed_tx_is_noop_once_state_is_already_terminal() {
        use loam_core::boot_auth::{ConfirmedTxRef, DeploymentSlots};
        use std::collections::BTreeSet;

        let kboot = "11111111-2222-3333-4444-555555555555".to_string();
        let boot_id = format!("sha256:{}", "a".repeat(64));
        let tx_id = "2".repeat(32);
        let auth = AuthorizedDeployments {
            format: loam_core::boot_auth::AUTHORIZED_FORMAT,
            revision: 2,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            min_policy_epoch: 1,
            min_rescue_epoch: 1,
            active_boot_id: boot_id.clone(),
            previous_boot_id: None,
            pinned_boot_id: None,
            deployments: BTreeMap::from([(
                boot_id.clone(),
                DeploymentSlots {
                    current_confirmed: "c".repeat(64),
                    previous_confirmed: Some("b".repeat(64)),
                    pinned_fallback: None,
                    confirmed_tx: Some(ConfirmedTxRef {
                        tx_id: tx_id.clone(),
                        kernel_boot_id: kboot.clone(),
                    }),
                },
            )]),
            staged_boots: BTreeMap::new(),
            retired_seeds: BTreeSet::new(),
            trial: None,
        };
        let mut st = TxState {
            schema: crate::state::TX_STATE_SCHEMA,
            tx_id,
            kernel_boot_id: kboot.clone(),
            boot_id,
            state: TxPhase::Confirmed,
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
            expected_cgroup: "/system.slice/loam-switch-activate@x.service".into(),
            published_reached: false,
            pre_activation_running_jobs: None,
            intended_actions: Vec::new(),
            affected_units: BTreeSet::new(),
            candidate_only_units: BTreeSet::new(),
            newly_enabled_inactive_units: BTreeSet::new(),
            submitted_jobs: Vec::new(),
            last_error: None,
        };
        assert!(!reconcile_confirmed_tx_under_locks(&mut st, &auth, &kboot).unwrap());

        // S5: parse_and_verify_self_cgroup requires exact /system.slice/<unit> placement.
        let tx = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            parse_and_verify_self_cgroup(
                &format!("0::/system.slice/loam-switch-activate@{tx}.service\n"),
                tx
            )
            .unwrap(),
            format!("/system.slice/loam-switch-activate@{tx}.service")
        );
        assert!(
            parse_and_verify_self_cgroup(
                &format!(
                    "0::/system.slice/system-loam\\x2dswitch\\x2dactivate.slice/loam-switch-activate@{tx}.service\n"
                ),
                tx
            )
            .is_err()
        );
        assert!(parse_and_verify_self_cgroup("", tx).is_err());

        // R2-8: Writer dying in Armed before publication skips destructive cand->prev convergence.
        let prev_cur = format!("{GENERATIONS_DIR}/{}", st.prev_seed_sha256);
        assert!(is_clean_armed_abort(&st, Some(&prev_cur), false));
        assert!(!is_clean_armed_abort(&st, Some(&prev_cur), true));
        assert!(!is_clean_armed_abort(
            &st,
            Some("/run/loam/generations/other"),
            false
        ));
        st.published_reached = true;
        assert!(!is_clean_armed_abort(&st, Some(&prev_cur), false));
    }

    struct OwnedTestDir(PathBuf);
    impl Drop for OwnedTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn alloc_exclusive_test_dir(prefix: &str) -> OwnedTestDir {
        use std::os::fd::AsFd;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        use loam_core::durable::open_confined_dir_under;
        use rustix::fs::{Mode, mkdirat};
        use rustix::io::Errno;

        static SEQ: AtomicU64 = AtomicU64::new(0);
        // R2-2: Open parent directory strictly confined without following symlinks
        // (`open_confined_dir_under`) and create an exclusive child with `mkdirat`.
        // Restrict the workspace target fallback strictly to explicit CI hosts so
        // dev hosts like `remi` never silently leave `/data/scratch/loam-m1`.
        let is_ci =
            std::env::var_os("CI").is_some() || std::env::var_os("GITHUB_ACTIONS").is_some();
        let (root, rel) = if is_ci && !Path::new("/data/scratch/loam-m1").is_dir() {
            (
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"),
                PathBuf::from("loam-switch-test-tmp"),
            )
        } else {
            (
                PathBuf::from("/data/scratch/loam-m1"),
                PathBuf::from("unit-tests"),
            )
        };
        let parent_fd = open_confined_dir_under(&root, &rel, true, 0o700)
            .expect("opening confined test parent dir without following symlinks");
        let base = root.join(&rel);
        for _ in 0..32 {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let leaf = format!("{prefix}-{}-{nanos}-{n}", std::process::id());
            match mkdirat(parent_fd.as_fd(), leaf.as_str(), Mode::from_raw_mode(0o700)) {
                Ok(()) => return OwnedTestDir(base.join(leaf)),
                Err(Errno::EXIST) => continue,
                Err(e) => panic!("mkdirat exclusive test dir failed: {e}"),
            }
        }
        panic!(
            "failed to allocate exclusive test dir under {}",
            base.display()
        );
    }

    #[test]
    fn finalize_previous_confirmed_requires_reverting_phase_and_skips_stale_states() {
        use std::collections::BTreeSet;

        let owned = alloc_exclusive_test_dir("fin-prev");
        let dir = &owned.0;

        let kboot = "11111111-2222-3333-4444-555555555555";
        let tx = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut st = TxState {
            schema: crate::state::TX_STATE_SCHEMA,
            tx_id: tx.into(),
            kernel_boot_id: kboot.into(),
            boot_id: format!("sha256:{}", "a".repeat(64)),
            state: TxPhase::RebootEscalation,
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
            expected_cgroup: format!("/system.slice/loam-switch-activate@{tx}.service"),
            published_reached: true,
            pre_activation_running_jobs: None,
            intended_actions: Vec::new(),
            affected_units: BTreeSet::new(),
            candidate_only_units: BTreeSet::new(),
            newly_enabled_inactive_units: BTreeSet::new(),
            submitted_jobs: Vec::new(),
            last_error: None,
        };

        // S3 & R2-1: Reject every non-Reverting phase (RebootEscalation, Fencing,
        // PendingConfirmation, and all terminal phases) without writing a done
        // marker or mutating state.json.
        for stale_phase in [
            TxPhase::RebootEscalation,
            TxPhase::Fencing,
            TxPhase::PendingConfirmation,
            TxPhase::Confirmed,
            TxPhase::PreviousConfirmed,
            TxPhase::AbortedPrePublish,
        ] {
            st.state = stale_phase;
            save_tx_state(dir, &st).unwrap();
            assert!(
                !finalize_previous_confirmed_in_dir(dir, kboot, tx, false).unwrap(),
                "expected Ok(false) for stale phase {stale_phase:?}"
            );
            assert!(
                read_done_marker(dir, tx, false).unwrap().is_none(),
                "stale phase {stale_phase:?} must not write done marker"
            );
            assert_eq!(
                load_tx_state(dir, false).unwrap().unwrap().state,
                stale_phase
            );
        }

        // Positive control: Reverting commits PreviousConfirmed and returns Ok(true).
        st.state = TxPhase::Reverting;
        save_tx_state(dir, &st).unwrap();
        assert!(finalize_previous_confirmed_in_dir(dir, kboot, tx, false).unwrap());
        assert_eq!(
            load_tx_state(dir, false).unwrap().unwrap().state,
            TxPhase::PreviousConfirmed
        );
        assert_eq!(
            read_done_marker(dir, tx, false)
                .unwrap()
                .unwrap()
                .terminal_state,
            TxPhase::PreviousConfirmed
        );
    }
}
