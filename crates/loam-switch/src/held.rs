//! Strict recursive `Job.GetBefore` held-job reconciliation (`M2_SPEC.md` §6.4,
//! `M2-E5`, `R3-8`).
//!
//! During post-reload convergence (`whole_barrier == false`), a waited job may
//! finish early as `Held` ONLY when EVERY waited root job and EVERY
//! intermediate DFS vertex via `Job.GetBefore()` is a `waiting` `start` job
//! with a non-empty `GetBefore` list, zero cycles, zero missing vertices, zero
//! D-Bus errors, every leaf terminates strictly in pre-activation `running`
//! `start` jobs with unchanged `(job_id, kind == "start", non-zero InvocationID)`,
//! AND a second `ListJobs` snapshot revalidates that every referenced terminal
//! job is still `running` with unchanged `InvocationID` and no waited job
//! changed state.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use loam_core::durable::monotonic_now_ms;

use crate::dbus_systemd::{JobRemovedEvent, SystemdClient, SystemdJob};
use crate::state::PreActivationRunningJob;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitedJob {
    pub unit: String,
    pub kind: String,
    /// `Unit.InvocationID` observed BEFORE submitting the job (`S1`), required
    /// to prove a new invocation actually ran if `JobRemoved` is genuinely lost.
    pub before_invocation_id: Option<Vec<u8>>,
}

impl WaitedJob {
    pub fn new(unit: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            unit: unit.into(),
            kind: kind.into(),
            before_invocation_id: None,
        }
    }

    pub fn with_before_invocation(
        unit: impl Into<String>,
        kind: impl Into<String>,
        before_invocation_id: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unit: unit.into(),
            kind: kind.into(),
            before_invocation_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldCheck {
    Held { terminal_blockers: Vec<u32> },
    NotHeld { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobWaitOutcome {
    pub completed: BTreeMap<u32, String>,
    pub held_jobs: BTreeSet<u32>,
    pub terminal_blockers: Vec<u32>,
}

/// Captures `held::begin` snapshot of currently `running` `start` jobs with
/// non-zero `Unit.InvocationID` (`M2_SPEC.md` §6.3–§6.4, `R3-3`, `R3-8`).
/// Uses resilient property reads and distinguishes genuinely vanished jobs from
/// unresolved inspection failures so a broker drop never silently omits an
/// active blocker from the persisted snapshot!
pub fn capture_pre_activation_running_jobs(
    client: &mut SystemdClient,
) -> Result<Vec<PreActivationRunningJob>> {
    let jobs = client.list_jobs()?;
    let mut out = Vec::new();
    for job in jobs {
        if job.state != "running" || job.kind != "start" {
            continue;
        }
        let props = match client.get_unit_properties_resilient(&job.unit_path.as_ref()) {
            Ok(p) => p,
            Err(err) => {
                let still_running = client
                    .list_jobs()?
                    .iter()
                    .any(|j| j.id == job.id && j.state == "running" && j.kind == "start");
                if !still_running {
                    continue;
                }
                return Err(err.context(format!(
                    "reading InvocationID for running pre-activation job {} ({})",
                    job.id, job.unit
                )));
            }
        };
        let Some(inv_hex) = non_zero_invocation_id_hex(&props.invocation_id) else {
            let still_running = client
                .list_jobs()?
                .iter()
                .any(|j| j.id == job.id && j.state == "running" && j.kind == "start");
            if !still_running {
                continue;
            }
            bail!(
                "running pre-activation job {} ({}) reported empty/zero InvocationID",
                job.id,
                job.unit
            );
        };
        out.push(PreActivationRunningJob {
            job_id: job.id,
            unit: job.unit,
            kind: job.kind,
            invocation_id_hex: inv_hex,
        });
    }
    Ok(out)
}

pub fn non_zero_invocation_id_hex(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(hex::encode(bytes))
}

/// Pure, deterministic evaluator over a single captured job graph snapshot +
/// a second revalidation snapshot (`M2_SPEC.md` §6.4).
pub fn evaluate_held_snapshots(
    waited_job_ids: &BTreeSet<u32>,
    pre_activation_running: &[PreActivationRunningJob],
    snap1_jobs: &BTreeMap<u32, SystemdJob>,
    snap1_before: &BTreeMap<u32, Vec<u32>>,
    snap1_invocations: &BTreeMap<u32, String>,
    snap2_jobs: &BTreeMap<u32, SystemdJob>,
    snap2_invocations: &BTreeMap<u32, String>,
) -> HeldCheck {
    if waited_job_ids.is_empty() {
        return HeldCheck::NotHeld {
            reason: "no waited jobs remaining".into(),
        };
    }
    let pre_map: BTreeMap<u32, &PreActivationRunningJob> = pre_activation_running
        .iter()
        .filter(|j| j.kind == "start" && !j.invocation_id_hex.is_empty())
        .map(|j| (j.job_id, j))
        .collect();

    let mut terminal_blockers = BTreeSet::new();
    for &root_id in waited_job_ids {
        let mut path = BTreeSet::new();
        if let Err(reason) = verify_waiting_start_subtree(
            root_id,
            &pre_map,
            snap1_jobs,
            snap1_before,
            snap1_invocations,
            &mut path,
            &mut terminal_blockers,
        ) {
            return HeldCheck::NotHeld { reason };
        }
    }
    if terminal_blockers.is_empty() {
        return HeldCheck::NotHeld {
            reason: "held graph terminated without any pre-activation running start blocker".into(),
        };
    }

    // Double-snapshot revalidation: every waited job must remain in the exact
    // same waiting start state, and every referenced terminal blocker must
    // still be a running start job with unchanged non-zero InvocationID.
    for &wid in waited_job_ids {
        let Some(j1) = snap1_jobs.get(&wid) else {
            return HeldCheck::NotHeld {
                reason: format!("waited job {wid} missing from snapshot 1"),
            };
        };
        let Some(j2) = snap2_jobs.get(&wid) else {
            return HeldCheck::NotHeld {
                reason: format!("waited job {wid} disappeared in snapshot 2"),
            };
        };
        if j2.state != j1.state || j2.kind != j1.kind || j2.unit != j1.unit {
            return HeldCheck::NotHeld {
                reason: format!(
                    "waited job {wid} changed between snapshots ({}/{} -> {}/{})",
                    j1.state, j1.kind, j2.state, j2.kind
                ),
            };
        }
    }
    for &tid in &terminal_blockers {
        let Some(pre) = pre_map.get(&tid) else {
            return HeldCheck::NotHeld {
                reason: format!("terminal job {tid} missing from pre-activation snapshot"),
            };
        };
        let Some(j2) = snap2_jobs.get(&tid) else {
            return HeldCheck::NotHeld {
                reason: format!("terminal blocker job {tid} disappeared in snapshot 2"),
            };
        };
        if j2.state != "running" || j2.kind != "start" || j2.unit != pre.unit {
            return HeldCheck::NotHeld {
                reason: format!("terminal blocker job {tid} no longer running start in snapshot 2"),
            };
        }
        let inv2 = snap2_invocations.get(&tid).map(String::as_str);
        if inv2 != Some(pre.invocation_id_hex.as_str()) {
            return HeldCheck::NotHeld {
                reason: format!(
                    "terminal blocker job {tid} InvocationID changed between snapshots"
                ),
            };
        }
    }

    HeldCheck::Held {
        terminal_blockers: terminal_blockers.into_iter().collect(),
    }
}

fn verify_waiting_start_subtree(
    job_id: u32,
    pre_map: &BTreeMap<u32, &PreActivationRunningJob>,
    jobs: &BTreeMap<u32, SystemdJob>,
    before_map: &BTreeMap<u32, Vec<u32>>,
    invocations: &BTreeMap<u32, String>,
    visiting: &mut BTreeSet<u32>,
    terminal_blockers: &mut BTreeSet<u32>,
) -> std::result::Result<(), String> {
    if !visiting.insert(job_id) {
        return Err(format!("cycle detected at job {job_id} in GetBefore graph"));
    }
    let Some(job) = jobs.get(&job_id) else {
        return Err(format!("job {job_id} missing from ListJobs snapshot"));
    };
    if job.state != "waiting" || job.kind != "start" {
        return Err(format!(
            "job {job_id} ({}) is state='{}' kind='{}', expected waiting start",
            job.unit, job.state, job.kind
        ));
    }
    let Some(preds) = before_map.get(&job_id) else {
        return Err(format!("missing GetBefore edges for waiting job {job_id}"));
    };
    if preds.is_empty() {
        return Err(format!(
            "waiting job {job_id} ({}) has empty GetBefore list",
            job.unit
        ));
    }

    for &pred_id in preds {
        let Some(pred) = jobs.get(&pred_id) else {
            return Err(format!(
                "predecessor job {pred_id} of job {job_id} missing from ListJobs snapshot"
            ));
        };
        if pred.state == "running" {
            if pred.kind != "start" {
                return Err(format!(
                    "running predecessor job {pred_id} ({}) has non-start kind '{}'",
                    pred.unit, pred.kind
                ));
            }
            let Some(pre) = pre_map.get(&pred_id) else {
                return Err(format!(
                    "running predecessor job {pred_id} ({}) was NOT running pre-activation",
                    pred.unit
                ));
            };
            if pred.unit != pre.unit {
                return Err(format!(
                    "running predecessor job {pred_id} unit '{}' != pre-activation '{}'",
                    pred.unit, pre.unit
                ));
            }
            let inv = invocations.get(&pred_id).map(String::as_str);
            if inv != Some(pre.invocation_id_hex.as_str()) {
                return Err(format!(
                    "running predecessor job {pred_id} InvocationID mismatch"
                ));
            }
            terminal_blockers.insert(pred_id);
        } else {
            // Intermediate vertex MUST also be a waiting `start` job and recurse!
            verify_waiting_start_subtree(
                pred_id,
                pre_map,
                jobs,
                before_map,
                invocations,
                visiting,
                terminal_blockers,
            )?;
        }
    }

    visiting.remove(&job_id);
    Ok(())
}

/// Evaluates the live systemd job graph against `pre_activation_running` with
/// double-snapshot revalidation (`M2_SPEC.md` §6.4). Any D-Bus error fails
/// closed as `NotHeld`.
pub fn check_live_held(
    client: &mut SystemdClient,
    waited_job_ids: &BTreeSet<u32>,
    pre_activation_running: &[PreActivationRunningJob],
) -> HeldCheck {
    let Ok(list1) = client.list_jobs() else {
        return HeldCheck::NotHeld {
            reason: "ListJobs snapshot 1 failed".into(),
        };
    };
    let snap1_jobs: BTreeMap<u32, SystemdJob> = list1.into_iter().map(|j| (j.id, j)).collect();
    let mut snap1_before: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut snap1_invocations: BTreeMap<u32, String> = BTreeMap::new();

    // Collect GetBefore edges and InvocationIDs reachable from waited_job_ids.
    let mut stack: Vec<u32> = waited_job_ids.iter().copied().collect();
    let mut expanded = BTreeSet::new();
    while let Some(jid) = stack.pop() {
        if !expanded.insert(jid) {
            continue;
        }
        let Some(job) = snap1_jobs.get(&jid) else {
            return HeldCheck::NotHeld {
                reason: format!("waited/reachable job {jid} missing from live ListJobs"),
            };
        };
        if job.state == "running" {
            let Ok(props) = client.get_unit_properties_resilient(&job.unit_path.as_ref()) else {
                return HeldCheck::NotHeld {
                    reason: format!("reading InvocationID for running job {jid} failed"),
                };
            };
            if let Some(hex_id) = non_zero_invocation_id_hex(&props.invocation_id) {
                snap1_invocations.insert(jid, hex_id);
            }
            continue;
        }
        if job.state != "waiting" || job.kind != "start" {
            return HeldCheck::NotHeld {
                reason: format!("job {jid} has state='{}' kind='{}'", job.state, job.kind),
            };
        }
        let Ok(before_jobs) = client.get_job_before(&job.job_path.as_ref()) else {
            return HeldCheck::NotHeld {
                reason: format!("Job.GetBefore({jid}) failed"),
            };
        };
        let mut pred_ids = Vec::with_capacity(before_jobs.len());
        for bj in before_jobs {
            pred_ids.push(bj.id);
            if !expanded.contains(&bj.id) {
                stack.push(bj.id);
            }
        }
        snap1_before.insert(jid, pred_ids);
    }

    // Second ListJobs snapshot for revalidation.
    let Ok(list2) = client.list_jobs() else {
        return HeldCheck::NotHeld {
            reason: "ListJobs snapshot 2 failed".into(),
        };
    };
    let snap2_jobs: BTreeMap<u32, SystemdJob> = list2.into_iter().map(|j| (j.id, j)).collect();
    let mut snap2_invocations: BTreeMap<u32, String> = BTreeMap::new();
    for (&jid, job) in &snap2_jobs {
        if snap1_invocations.contains_key(&jid)
            && job.state == "running"
            && let Ok(props) = client.get_unit_properties_resilient(&job.unit_path.as_ref())
            && let Some(hex_id) = non_zero_invocation_id_hex(&props.invocation_id)
        {
            snap2_invocations.insert(jid, hex_id);
        }
    }

    evaluate_held_snapshots(
        waited_job_ids,
        pre_activation_running,
        &snap1_jobs,
        &snap1_before,
        &snap1_invocations,
        &snap2_jobs,
        &snap2_invocations,
    )
}

/// Waits for `waited_jobs` (`job_id -> WaitedJob { unit, kind }`) until every
/// job finishes, or (when `whole_barrier == false`) all remaining jobs satisfy
/// the strict recursive `held` predicate, or `deadline_mono_ms` expires.
///
/// Consumes correlated `JobRemoved` signals BEFORE checking `ListJobs` (`S1`),
/// verifies full `(id, job_path, unit)` identity (`S3`), reconciles genuinely
/// lost job outcomes against live unit state (never blindly recording `"done"`
/// on a fast-failing oneshot!), and reconnects over `/run/systemd/private` p2p
/// on broker disconnect (`M2_SPEC.md` §6.4).
pub fn wait_for_jobs(
    client: &mut SystemdClient,
    waited_jobs: &BTreeMap<u32, WaitedJob>,
    whole_barrier: bool,
    pre_activation_running: &[PreActivationRunningJob],
    deadline_mono_ms: u64,
    require_done_result: bool,
) -> Result<JobWaitOutcome> {
    let mut pending: BTreeSet<u32> = waited_jobs.keys().copied().collect();
    let mut completed: BTreeMap<u32, String> = BTreeMap::new();

    if pending.is_empty() {
        return Ok(JobWaitOutcome {
            completed,
            held_jobs: BTreeSet::new(),
            terminal_blockers: Vec::new(),
        });
    }

    // Drain queued JobRemoved signals FIRST before inspecting ListJobs so fast-failing
    // jobs never have their `failed`/`dependency`/`canceled` outcome masked (S1).
    let _ = drain_buffered_job_removed(client, waited_jobs, &mut pending, &mut completed);
    reconcile_missing_jobs_from_list(client, waited_jobs, &mut pending, &mut completed)?;
    if pending.is_empty() {
        if require_done_result {
            verify_completed_results(&completed, waited_jobs)?;
        }
        return Ok(JobWaitOutcome {
            completed,
            held_jobs: BTreeSet::new(),
            terminal_blockers: Vec::new(),
        });
    }

    loop {
        if !whole_barrier
            && !pre_activation_running.is_empty()
            && let HeldCheck::Held { terminal_blockers } =
                check_live_held(client, &pending, pre_activation_running)
        {
            if require_done_result {
                verify_completed_results(&completed, waited_jobs)?;
            }
            return Ok(JobWaitOutcome {
                completed,
                held_jobs: pending,
                terminal_blockers,
            });
        }

        let now = monotonic_now_ms()?;
        if now >= deadline_mono_ms
            || client
                .deadline()
                .is_some_and(|client_dl| Instant::now() >= client_dl)
        {
            let names: Vec<String> = pending
                .iter()
                .map(|id| {
                    let u = waited_jobs.get(id).map_or("?", |w| w.unit.as_str());
                    format!("{id}:{u}")
                })
                .collect();
            bail!("timed out waiting for systemd jobs {:?}", names);
        }
        let rem_ms = (deadline_mono_ms - now).min(250);
        match client.next_job_removed(Duration::from_millis(rem_ms)) {
            Ok(Some(ev)) => {
                record_matching_job_removed(&ev, waited_jobs, &mut pending, &mut completed);
            }
            Ok(None) => handle_job_wait_poll_timeout(
                client,
                waited_jobs,
                &mut pending,
                &mut completed,
                deadline_mono_ms,
            )?,
            Err(_) => {
                let wait_dl = Instant::now()
                    + Duration::from_millis(
                        deadline_mono_ms
                            .saturating_sub(monotonic_now_ms().unwrap_or(deadline_mono_ms)),
                    );
                client
                    .reconnect_private_resubscribe_until(wait_dl)
                    .context("reconnecting systemd D-Bus during job wait")?;
                let _ = reconcile_missing_jobs_from_list(
                    client,
                    waited_jobs,
                    &mut pending,
                    &mut completed,
                );
            }
        }

        if pending.is_empty() {
            if require_done_result {
                verify_completed_results(&completed, waited_jobs)?;
            }
            return Ok(JobWaitOutcome {
                completed,
                held_jobs: BTreeSet::new(),
                terminal_blockers: Vec::new(),
            });
        }
    }
}

fn handle_job_wait_poll_timeout(
    client: &mut SystemdClient,
    waited_jobs: &BTreeMap<u32, WaitedJob>,
    pending: &mut BTreeSet<u32>,
    completed: &mut BTreeMap<u32, String>,
    deadline_mono_ms: u64,
) -> Result<()> {
    let _ = drain_buffered_job_removed(client, waited_jobs, pending, completed);
    if pending.is_empty() {
        return Ok(());
    }
    if let Err(err) = reconcile_missing_jobs_from_list(client, waited_jobs, pending, completed) {
        let msg = format!("{err:#}").to_ascii_lowercase();
        if msg.contains("reloading") || msg.contains("busy") {
            std::thread::sleep(Duration::from_millis(100));
        } else {
            let rem = Duration::from_millis(
                deadline_mono_ms.saturating_sub(monotonic_now_ms().unwrap_or(deadline_mono_ms)),
            );
            if client
                .reconnect_private_resubscribe_until(Instant::now() + rem)
                .is_ok()
            {
                let _ = reconcile_missing_jobs_from_list(client, waited_jobs, pending, completed);
            } else {
                return Err(err);
            }
        }
    }
    Ok(())
}

fn record_matching_job_removed(
    ev: &JobRemovedEvent,
    waited_jobs: &BTreeMap<u32, WaitedJob>,
    pending: &mut BTreeSet<u32>,
    completed: &mut BTreeMap<u32, String>,
) {
    let Some(expected) = waited_jobs.get(&ev.id) else {
        return;
    };
    if ev.unit != expected.unit || ev.job_path != format!("/org/freedesktop/systemd1/job/{}", ev.id)
    {
        return;
    }
    if pending.remove(&ev.id) {
        completed.insert(ev.id, ev.result.clone());
    }
}

fn drain_buffered_job_removed(
    client: &mut SystemdClient,
    waited_jobs: &BTreeMap<u32, WaitedJob>,
    pending: &mut BTreeSet<u32>,
    completed: &mut BTreeMap<u32, String>,
) -> Result<()> {
    while !pending.is_empty() {
        match client.try_next_job_removed_nonblocking()? {
            Some(ev) => record_matching_job_removed(&ev, waited_jobs, pending, completed),
            None => break,
        }
    }
    Ok(())
}

fn reconcile_missing_jobs_from_list(
    client: &mut SystemdClient,
    waited_jobs: &BTreeMap<u32, WaitedJob>,
    pending: &mut BTreeSet<u32>,
    completed: &mut BTreeMap<u32, String>,
) -> Result<()> {
    let live_ids: BTreeSet<u32> = client.list_jobs()?.into_iter().map(|j| j.id).collect();
    // Drain any signals that arrived right as the job left ListJobs before
    // falling back to live unit state inspection (S1).
    let _ = drain_buffered_job_removed(client, waited_jobs, pending, completed);
    let gone: Vec<u32> = pending
        .iter()
        .copied()
        .filter(|id| !live_ids.contains(id))
        .collect();
    for id in gone {
        pending.remove(&id);
        let outcome = match waited_jobs.get(&id) {
            Some(wj) => infer_lost_job_outcome(client, wj),
            None => "unknown".to_string(),
        };
        completed.entry(id).or_insert(outcome);
    }
    Ok(())
}

pub(crate) fn verify_reconciled_unit_outcome(
    client: &mut SystemdClient,
    wj: &WaitedJob,
) -> Result<()> {
    let outcome = infer_lost_job_outcome(client, wj);
    if outcome != "done" {
        bail!(
            "reconciled systemd {} for unit '{}' ended with outcome '{outcome}'",
            wj.kind,
            wj.unit
        );
    }
    Ok(())
}

fn infer_lost_job_outcome(client: &mut SystemdClient, wj: &WaitedJob) -> String {
    let Ok(unit_opt) = client.get_unit_if_loaded(&wj.unit) else {
        return "failed".to_string();
    };
    let Some(path) = unit_opt else {
        return if wj.kind == "stop" {
            "done".to_string()
        } else {
            "failed".to_string()
        };
    };
    let Ok(up) = client.get_unit_properties_resilient(&path.as_ref()) else {
        return "failed".to_string();
    };
    let svc = if wj.unit.ends_with(".service") {
        client.get_service_properties_resilient(&path.as_ref()).ok()
    } else {
        None
    };
    classify_reconciled_unit_outcome(
        &wj.kind,
        &up.active_state,
        &up.sub_state,
        wj.before_invocation_id.as_deref(),
        &up.invocation_id,
        svc.as_ref().map(|s| s.service_type.as_str()),
        svc.as_ref().map(|s| s.result.as_str()),
    )
    .to_string()
}

/// Pure classifier for reconciling a job whose `JobRemoved` signal was lost
/// (e.g. across a broker disconnect) against live PID 1 unit properties (`S1`).
/// For `start`/`restart`, requires positive evidence of a NEW non-zero
/// `InvocationID` differing from `before_invocation_id`, rejecting canceled
/// restarts (old invocation still `active`) and canceled/dependency-failed
/// starts (old oneshot still `inactive` with prior `Result=success`).
pub(crate) fn classify_reconciled_unit_outcome(
    kind: &str,
    active_state: &str,
    sub_state: &str,
    before_invocation_id: Option<&[u8]>,
    after_invocation_id: &[u8],
    service_type: Option<&str>,
    service_result: Option<&str>,
) -> &'static str {
    if kind == "stop" {
        return if active_state == "inactive" || active_state == "failed" {
            "done"
        } else {
            "failed"
        };
    }
    // Positive proof that a new invocation actually ran (S1).
    let after_non_zero =
        !after_invocation_id.is_empty() && !after_invocation_id.iter().all(|&b| b == 0);
    if !after_non_zero || before_invocation_id == Some(after_invocation_id) {
        return "failed";
    }
    if active_state == "failed" || sub_state == "failed" {
        return "failed";
    }
    if active_state == "active" {
        return "done";
    }
    // A `Type=oneshot` without `RemainAfterExit=yes` transitions cleanly back
    // to `inactive` when it finishes; accept ONLY with a new invocation AND
    // `Service.Result == "success"`.
    if active_state == "inactive"
        && service_type == Some("oneshot")
        && service_result == Some("success")
    {
        return "done";
    }
    "failed"
}

fn verify_completed_results(
    completed: &BTreeMap<u32, String>,
    waited_jobs: &BTreeMap<u32, WaitedJob>,
) -> Result<()> {
    for (&jid, result) in completed {
        if result != "done" {
            let unit = waited_jobs.get(&jid).map_or("?", |w| w.unit.as_str());
            bail!("systemd job {jid} for unit '{unit}' ended with result '{result}'");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::OwnedObjectPath;

    fn mk_job(id: u32, unit: &str, kind: &str, state: &str) -> SystemdJob {
        SystemdJob {
            id,
            unit: unit.to_string(),
            kind: kind.to_string(),
            state: state.to_string(),
            job_path: OwnedObjectPath::try_from(format!("/org/freedesktop/systemd1/job/{id}"))
                .unwrap(),
            unit_path: OwnedObjectPath::try_from(format!("/org/freedesktop/systemd1/unit/u_{id}"))
                .unwrap(),
        }
    }

    fn pre_job(id: u32, unit: &str, inv: &str) -> PreActivationRunningJob {
        PreActivationRunningJob {
            job_id: id,
            unit: unit.to_string(),
            kind: "start".to_string(),
            invocation_id_hex: inv.to_string(),
        }
    }

    #[test]
    fn held_accepts_direct_and_multi_hop_waiting_start_behind_pre_activation_blocker() {
        let pre = vec![pre_job(
            10,
            "blocker.service",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )];
        let mut jobs = BTreeMap::new();
        jobs.insert(10, mk_job(10, "blocker.service", "start", "running"));
        jobs.insert(20, mk_job(20, "mid.service", "start", "waiting"));
        jobs.insert(30, mk_job(30, "dep.service", "start", "waiting"));

        let mut before = BTreeMap::new();
        before.insert(20, vec![10]);
        before.insert(30, vec![20]);

        let invs = BTreeMap::from([(10, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string())]);
        let waited = BTreeSet::from([30]);

        assert_eq!(
            evaluate_held_snapshots(&waited, &pre, &jobs, &before, &invs, &jobs, &invs),
            HeldCheck::Held {
                terminal_blockers: vec![10]
            }
        );
    }

    #[test]
    fn held_rejects_non_start_empty_cycle_and_missing_vertices() {
        let inv_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let pre = vec![pre_job(10, "blocker.service", inv_hex)];
        let base_jobs = BTreeMap::from([
            (10, mk_job(10, "blocker.service", "start", "running")),
            (20, mk_job(20, "mid.service", "start", "waiting")),
            (30, mk_job(30, "dep.service", "start", "waiting")),
        ]);
        let base_before = BTreeMap::from([(20, vec![10]), (30, vec![20])]);
        let base_invs = BTreeMap::from([(10, inv_hex.to_string())]);
        let waited = BTreeSet::from([30]);

        let mut mid_stop = base_jobs.clone();
        mid_stop.get_mut(&20).unwrap().kind = "stop".into();
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &mid_stop,
                &base_before,
                &base_invs,
                &mid_stop,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));

        let mut root_restart = base_jobs.clone();
        root_restart.get_mut(&30).unwrap().kind = "restart".into();
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &root_restart,
                &base_before,
                &base_invs,
                &root_restart,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));

        let mut empty_before = base_before.clone();
        empty_before.insert(20, vec![]);
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &base_jobs,
                &empty_before,
                &base_invs,
                &base_jobs,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));

        let cycle_before = BTreeMap::from([(20, vec![30]), (30, vec![20])]);
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &base_jobs,
                &cycle_before,
                &base_invs,
                &base_jobs,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));

        let missing_before = BTreeMap::from([(30, vec![999])]);
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &base_jobs,
                &missing_before,
                &base_invs,
                &base_jobs,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));
    }

    #[test]
    fn held_rejects_new_running_blocker_and_snapshot_drift() {
        let inv_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let pre = vec![pre_job(10, "blocker.service", inv_hex)];
        let base_jobs = BTreeMap::from([
            (10, mk_job(10, "blocker.service", "start", "running")),
            (20, mk_job(20, "mid.service", "start", "waiting")),
            (30, mk_job(30, "dep.service", "start", "waiting")),
        ]);
        let base_before = BTreeMap::from([(20, vec![10]), (30, vec![20])]);
        let base_invs = BTreeMap::from([(10, inv_hex.to_string())]);
        let waited = BTreeSet::from([30]);

        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &[],
                &base_jobs,
                &base_before,
                &base_invs,
                &base_jobs,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));

        let invs2 = BTreeMap::from([(10, "cccccccccccccccccccccccccccccccc".to_string())]);
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &base_jobs,
                &base_before,
                &base_invs,
                &base_jobs,
                &invs2
            ),
            HeldCheck::NotHeld { .. }
        ));

        let mut jobs2 = base_jobs.clone();
        jobs2.get_mut(&30).unwrap().state = "running".into();
        assert!(matches!(
            evaluate_held_snapshots(
                &waited,
                &pre,
                &base_jobs,
                &base_before,
                &base_invs,
                &jobs2,
                &base_invs
            ),
            HeldCheck::NotHeld { .. }
        ));
    }

    #[test]
    fn fast_failing_oneshot_and_mismatched_unit_signal_are_rejected() {
        let old_inv = [0x11u8; 16];
        let new_inv = [0x22u8; 16];
        let zero_inv = [0u8; 16];

        // S1: Fast-failing oneshot absent from ListJobs must never be masked as "done".
        assert_eq!(
            classify_reconciled_unit_outcome(
                "start",
                "failed",
                "failed",
                Some(&old_inv),
                &new_inv,
                Some("oneshot"),
                Some("exit-code")
            ),
            "failed"
        );
        assert_eq!(
            classify_reconciled_unit_outcome(
                "start",
                "inactive",
                "dead",
                Some(&old_inv),
                &new_inv,
                Some("oneshot"),
                Some("exit-code")
            ),
            "failed"
        );
        // S1: Canceled/dependency-failed start leaving previous Result=success with UNCHANGED InvocationID MUST fail!
        assert_eq!(
            classify_reconciled_unit_outcome(
                "start",
                "inactive",
                "dead",
                Some(&old_inv),
                &old_inv,
                Some("oneshot"),
                Some("success")
            ),
            "failed"
        );
        // S1: Canceled restart leaving old invocation active with UNCHANGED InvocationID MUST fail!
        assert_eq!(
            classify_reconciled_unit_outcome(
                "restart",
                "active",
                "running",
                Some(&old_inv),
                &old_inv,
                Some("simple"),
                Some("success")
            ),
            "failed"
        );
        // Zero/missing InvocationID on start/restart MUST fail closed.
        assert_eq!(
            classify_reconciled_unit_outcome(
                "start",
                "active",
                "running",
                None,
                &zero_inv,
                Some("simple"),
                Some("success")
            ),
            "failed"
        );
        // Genuine new invocation succeeding -> "done".
        assert_eq!(
            classify_reconciled_unit_outcome(
                "start",
                "inactive",
                "dead",
                Some(&old_inv),
                &new_inv,
                Some("oneshot"),
                Some("success")
            ),
            "done"
        );
        assert_eq!(
            classify_reconciled_unit_outcome(
                "restart",
                "active",
                "running",
                Some(&old_inv),
                &new_inv,
                Some("simple"),
                Some("success")
            ),
            "done"
        );
        assert_eq!(
            classify_reconciled_unit_outcome(
                "start",
                "inactive",
                "dead",
                Some(&old_inv),
                &new_inv,
                Some("simple"),
                Some("success")
            ),
            "failed"
        );
    }

    #[test]
    fn mismatched_unit_signal_is_ignored_and_failed_signal_is_rejected() {
        // S3: Mismatched unit name or job path on matching numeric ID must be ignored.
        let waited = BTreeMap::from([(42, WaitedJob::new("oneshot-fail.service", "start"))]);
        let mut pending = BTreeSet::from([42]);
        let mut completed = BTreeMap::new();
        let spoof = JobRemovedEvent {
            id: 42,
            job_path: "/org/freedesktop/systemd1/job/42".into(),
            unit: "other.service".into(),
            result: "done".into(),
        };
        record_matching_job_removed(&spoof, &waited, &mut pending, &mut completed);
        assert!(pending.contains(&42));
        assert!(completed.is_empty());

        let real_fail = JobRemovedEvent {
            id: 42,
            job_path: "/org/freedesktop/systemd1/job/42".into(),
            unit: "oneshot-fail.service".into(),
            result: "failed".into(),
        };
        record_matching_job_removed(&real_fail, &waited, &mut pending, &mut completed);
        assert!(pending.is_empty());
        assert!(verify_completed_results(&completed, &waited).is_err());
    }
}
