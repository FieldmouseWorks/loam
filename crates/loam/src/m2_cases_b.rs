//! Host KVM runners and strict evaluators for Milestone 2 exit criteria
//! `M2-E5`, `M2-E6`, `M2-E7`, and `M2-E8` (`docs/M2_SPEC.md` §7.2).

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use loam_core::manifests::{BOOT_VERIFY_SCHEMA, BootVerifyResult};
use serde::Deserialize;

use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::m2_e7_checks::{E7A_EXPECTED_ERRS, verify_m2_e7a_compiler_and_generator_guards};
use crate::m2_e7e_crash::verify_m2_e7e_etc_reconciler_exhaustive;
use crate::m2_seeds::{M2_WRONG_BOOT_ID, PreparedM2Suite};
use crate::m2_suite::{M2CaseOutcome, run_m2_guest_with_timeout};
use crate::tier3_probe::{Tier3InitRejectionReport, evaluate_tier3_rejection};

const DEFAULT_BOOT_TIMEOUT: Duration = Duration::from_secs(90);
const LONG_FAULT_TIMEOUT: Duration = Duration::from_secs(150);

#[derive(Debug, Deserialize)]
struct E5Report {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    act_a_ms: Option<u64>,
    #[serde(default)]
    dep_before: Option<String>,
    #[serde(default)]
    dep_queued: bool,
    #[serde(default)]
    dep_while_held: Option<String>,
    #[serde(default)]
    dep_after: Option<String>,
    #[serde(default)]
    e5b_rc: Option<i32>,
    #[serde(default)]
    e5b_act_killed_sig9: bool,
    #[serde(default)]
    e5b_unrecorded_log: bool,
    #[serde(default)]
    e5b_state_omits_cand_only: bool,
    #[serde(default)]
    e5b_cand_only_job_absent: bool,
    #[serde(default)]
    e5b_blocker_done: bool,
    #[serde(default)]
    cand_exec_ran: bool,
    #[serde(default)]
    cand_exec_state: Option<String>,
    #[serde(default)]
    cand_only_never_ran: bool,
    #[serde(default)]
    e5c_rc: Option<i32>,
    #[serde(default)]
    e5c_new_blocker_started: bool,
    #[serde(default)]
    e5c_timeout_log: bool,
    #[serde(default)]
    e5c_new_blocker_state: Option<String>,
    #[serde(default)]
    e5c_new_dep_state: Option<String>,
    #[serde(default)]
    e5d_rcs: BTreeMap<String, i32>,
    #[serde(default)]
    worker_preserved: bool,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E6Report {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    bg_iters: u64,
    #[serde(default)]
    bg_fails: u64,
    #[serde(default)]
    bg_conn_refused: u64,
    #[serde(default)]
    ino_0: Option<String>,
    #[serde(default)]
    ino_1: Option<String>,
    #[serde(default)]
    ino_stable: Option<String>,
    #[serde(default)]
    ino_add: Option<String>,
    #[serde(default)]
    ino_edit: Option<String>,
    #[serde(default)]
    ino_after_rollback: Option<String>,
    #[serde(default)]
    reexec_u1: Option<u64>,
    #[serde(default)]
    reexec_u2: Option<u64>,
    #[serde(default)]
    reexec_b: Option<u64>,
    #[serde(default)]
    reexec_add: Option<u64>,
    #[serde(default)]
    reexec_edit: Option<u64>,
    #[serde(default)]
    reexec_crash_fwd: Option<u64>,
    #[serde(default)]
    reexec_crash_rev: Option<u64>,
    #[serde(default)]
    mgr_timeout_add: Option<String>,
    #[serde(default)]
    mgr_timeout_edit: Option<String>,
    #[serde(default)]
    mgr_timeout_rollback: Option<String>,
    #[serde(default)]
    managed_has_userconf: bool,
    #[serde(default)]
    e6c_rc: Option<i32>,
    #[serde(default)]
    baseline_restored: bool,
    #[serde(default)]
    conf_after_rollback: Option<String>,
    #[serde(default)]
    e6d_ms: Option<u64>,
    #[serde(default)]
    e6d_scan_synced: bool,
    #[serde(default)]
    e6d_race_rc: Option<i32>,
    #[serde(default)]
    e6d_race_during: u64,
    #[serde(default)]
    user_pid_preserved: bool,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E7aGenCaseResult {
    sw_rc: i32,
    gen_rc: i32,
    has_marker: bool,
    err: String,
}

#[derive(Debug, Deserialize)]
struct E7LiveReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    sysusers_load: Option<String>,
    #[serde(default)]
    rc_etc_unit: Option<i32>,
    #[serde(default)]
    rc_gen_late: Option<i32>,
    #[serde(default)]
    rc_hier_dropin: Option<i32>,
    #[serde(default)]
    rc_rogue_gen: Option<i32>,
    #[serde(default)]
    rc_partial_gen: Option<i32>,
    #[serde(default)]
    e7a_gen_ctrl_ok: bool,
    #[serde(default)]
    e7a_gen_cases: BTreeMap<String, E7aGenCaseResult>,
    #[serde(default)]
    bundle_active: BTreeMap<String, String>,
    #[serde(default)]
    stamp_created: bool,
    #[serde(default)]
    stamp_removed: bool,
    #[serde(default)]
    bundle_after: BTreeMap<String, String>,
    #[serde(default)]
    bundle_svc_result: Option<String>,
    #[serde(default)]
    bundle_sources_at_stop: Option<String>,
    #[serde(default)]
    rc_etc_unmanaged: Option<i32>,
    #[serde(default)]
    unmanaged_intact: bool,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E7cBootReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    boot_verify_state: Option<String>,
    #[serde(default)]
    multi_user_state: Option<String>,
    #[serde(default)]
    sysusers_load: Option<String>,
    #[serde(default)]
    etc_unmodified: bool,
    #[serde(default)]
    boot_verify: Option<BootVerifyResult>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E8LiveReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    rc_abi_internal: Option<i32>,
    #[serde(default)]
    rc_abi_running: Option<i32>,
    #[serde(default)]
    rc_boot_crit: Option<i32>,
    #[serde(default)]
    rc_paired_base: Option<i32>,
    #[serde(default)]
    rc_i7_rollback: Option<i32>,
    #[serde(default)]
    rc_i7_observed: Option<i32>,
    #[serde(default)]
    rc_bad_sig: Option<i32>,
    #[serde(default)]
    rc_retired_replay: Option<i32>,
    #[serde(default)]
    rc_below_epoch: Option<i32>,
    #[serde(default)]
    rc_sub_mount: Option<i32>,
    #[serde(default)]
    rc_conf_wrong_tx: Option<i32>,
    #[serde(default)]
    rc_conf_rev_drift: Option<i32>,
    #[serde(default)]
    rc_conf_forged_kboot: Option<i32>,
    #[serde(default)]
    rc_conf_expired: Option<i32>,
    #[serde(default)]
    confirm_auth_unchanged: bool,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

pub(crate) fn run_m2_e5(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let rep: E5Report = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e5,
        &format!("loam.boot={} loam.m2_probe=e5", prep.seed_a.boot_id),
        tmpdir,
        LONG_FAULT_TIMEOUT,
    )?;
    Ok(evaluate_m2_e5_outcomes(&rep))
}

fn e5_outcome(id: &str, passed: bool, detail: String) -> M2CaseOutcome {
    M2CaseOutcome {
        criterion: "M2-E5".into(),
        id: id.into(),
        passed,
        detail,
    }
}

fn evaluate_m2_e5_outcomes(rep: &E5Report) -> Vec<M2CaseOutcome> {
    let e5a_ok = rep.ok
        && rep.kernel_release == EXPECTED_KERNEL_RELEASE
        && rep.act_a_ms.is_some_and(|ms| ms < 5_000)
        && rep.dep_before.as_deref() == Some("gen-a")
        && rep.dep_queued
        && rep.dep_while_held.as_deref() == Some("gen-a")
        && rep.dep_after.as_deref() == Some("gen-e5a");
    let e5b_ok = rep.ok
        && rep.e5b_rc == Some(5)
        && rep.e5b_act_killed_sig9
        && rep.e5b_unrecorded_log
        && rep.e5b_state_omits_cand_only
        && rep.e5b_cand_only_job_absent
        && rep.e5b_blocker_done
        && rep.cand_exec_ran
        && matches!(rep.cand_exec_state.as_deref(), Some("inactive" | "failed"))
        && rep.cand_only_never_ran;
    let e5c_ok = rep.ok
        && rep.e5c_rc == Some(5)
        && rep.e5c_new_blocker_started
        && rep.e5c_timeout_log
        && matches!(
            rep.e5c_new_blocker_state.as_deref(),
            Some("inactive" | "failed")
        )
        && matches!(
            rep.e5c_new_dep_state.as_deref(),
            Some("inactive" | "failed")
        );
    let expected_e5d = [
        ("partof", 6),
        ("bindsto", 6),
        ("requires", 6),
        ("conflicts", 6),
        ("reverse", 6),
        ("alias", 6),
        ("remove", 6),
        ("flip", 6),
    ];
    let e5d_ok = rep.ok
        && rep.worker_preserved
        && expected_e5d
            .iter()
            .all(|(k, exp)| rep.e5d_rcs.get(*k) == Some(exp));

    vec![
        e5_outcome(
            "m2-e5a-held-dependent-switch-and-release",
            e5a_ok,
            format!(
                "ok={} act_ms={:?} dep={:?}->held:{:?}(queued={})->{:?} step={:?} err={:?}",
                rep.ok,
                rep.act_a_ms,
                rep.dep_before,
                rep.dep_while_held,
                rep.dep_queued,
                rep.dep_after,
                rep.failed_step,
                rep.error
            ),
        ),
        e5_outcome(
            "m2-e5b-unrecorded-job-cancel-after-writer-sigkill",
            e5b_ok,
            format!(
                "rc={:?} killed_sig9={} unrec_log={} state_omits={} job_absent={} blocker_done={} cand_exec=({},{:?}) never_ran={}",
                rep.e5b_rc,
                rep.e5b_act_killed_sig9,
                rep.e5b_unrecorded_log,
                rep.e5b_state_omits_cand_only,
                rep.e5b_cand_only_job_absent,
                rep.e5b_blocker_done,
                rep.cand_exec_ran,
                rep.cand_exec_state,
                rep.cand_only_never_ran
            ),
        ),
        e5_outcome(
            "m2-e5c-new-blocker-not-held-negative-control",
            e5c_ok,
            format!(
                "rc={:?} started={} timeout_log={} states=({:?},{:?})",
                rep.e5c_rc,
                rep.e5c_new_blocker_started,
                rep.e5c_timeout_log,
                rep.e5c_new_blocker_state,
                rep.e5c_new_dep_state
            ),
        ),
        e5_outcome(
            "m2-e5d-transitive-never-restart-live-guards",
            e5d_ok,
            format!(
                "worker_preserved={} rcs={:?}",
                rep.worker_preserved, rep.e5d_rcs
            ),
        ),
    ]
}

pub(crate) fn run_m2_e6(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let rep: E6Report = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e6,
        &format!("loam.boot={} loam.m2_probe=e6", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    Ok(evaluate_m2_e6_outcomes(&rep))
}

fn e6_outcome(id: &str, passed: bool, detail: String) -> M2CaseOutcome {
    M2CaseOutcome {
        criterion: "M2-E6".into(),
        id: id.into(),
        passed,
        detail,
    }
}

fn evaluate_m2_e6_outcomes(rep: &E6Report) -> Vec<M2CaseOutcome> {
    let continuity_ok = rep.ok
        && rep.kernel_release == EXPECTED_KERNEL_RELEASE
        && rep.bg_iters >= 5
        && rep.bg_fails == 0
        && rep.bg_conn_refused == 0
        && rep.ino_0.is_some()
        && rep.ino_1.is_some()
        && rep.ino_0 != rep.ino_1
        && rep.ino_1 == rep.ino_stable
        && rep.reexec_u1 == Some(1)
        && rep.reexec_u2 == Some(0)
        && rep.reexec_b == Some(0)
        && rep.user_pid_preserved;
    let dropin_ok = rep.ok
        && rep.managed_has_userconf
        && rep.ino_add.is_some()
        && rep.ino_edit.is_some()
        && rep.ino_add != rep.ino_stable
        && rep.ino_edit != rep.ino_add
        && rep.reexec_add == Some(1)
        && rep.reexec_edit == Some(1)
        && rep.mgr_timeout_add.as_deref() == Some("15s")
        && rep.mgr_timeout_edit.as_deref() == Some("25s");
    let crash_rollback_ok = rep.ok
        && rep.e6c_rc == Some(5)
        && rep.baseline_restored
        && rep.ino_after_rollback.is_some()
        && rep.ino_after_rollback != rep.ino_edit
        && rep.reexec_crash_fwd == Some(1)
        && rep.reexec_crash_rev == Some(1)
        && rep.mgr_timeout_rollback.as_deref() == Some("25s")
        && rep.conf_after_rollback.as_deref() == Some("DefaultTimeoutStopSec=25s");
    let adversarial_ok = rep.ok
        && rep.e6d_ms.is_some_and(|ms| ms < 15_000)
        && rep.e6d_scan_synced
        && rep.e6d_race_rc == Some(0)
        && rep.e6d_race_during >= 1
        && rep.user_pid_preserved;

    vec![
        e6_outcome(
            "m2-e6-pam-user-manager-and-bg-continuity",
            continuity_ok,
            format!(
                "ok={} bg_iters={} fails={} conn_ref={} reexecs=({:?},{:?},{:?}) inos=({:?},{:?},{:?}) pid_ok={} step={:?} err={:?}",
                rep.ok,
                rep.bg_iters,
                rep.bg_fails,
                rep.bg_conn_refused,
                rep.reexec_u1,
                rep.reexec_u2,
                rep.reexec_b,
                rep.ino_0,
                rep.ino_1,
                rep.ino_stable,
                rep.user_pid_preserved,
                rep.failed_step,
                rep.error
            ),
        ),
        e6_outcome(
            "m2-e6ab-user-conf-add-and-content-edit-reexec",
            dropin_ok,
            format!(
                "managed={} reexecs=({:?},{:?}) timeouts=({:?},{:?}) inos=({:?},{:?})",
                rep.managed_has_userconf,
                rep.reexec_add,
                rep.reexec_edit,
                rep.mgr_timeout_add,
                rep.mgr_timeout_edit,
                rep.ino_add,
                rep.ino_edit
            ),
        ),
        e6_outcome(
            "m2-e6c-crash-after-baseline-unlink-rollback-reexecs",
            crash_rollback_ok,
            format!(
                "rc={:?} baseline={} reexecs=(fwd={:?},rev={:?}) mgr_timeout={:?} conf={:?}",
                rep.e6c_rc,
                rep.baseline_restored,
                rep.reexec_crash_fwd,
                rep.reexec_crash_rev,
                rep.mgr_timeout_rollback,
                rep.conf_after_rollback
            ),
        ),
        e6_outcome(
            "m2-e6d-fifo-devzero-and-midscan-race-safe",
            adversarial_ok,
            format!(
                "e6d_ms={:?} synced={} race=(rc={:?},during={}) pid_ok={}",
                rep.e6d_ms,
                rep.e6d_scan_synced,
                rep.e6d_race_rc,
                rep.e6d_race_during,
                rep.user_pid_preserved
            ),
        ),
    ]
}

pub(crate) fn run_m2_e7(
    prep: &PreparedM2Suite,
    store_ro: &File,
    manifest_path: &Path,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let e7a_host = verify_m2_e7a_compiler_and_generator_guards(manifest_path)?;
    let e7e_host = verify_m2_e7e_etc_reconciler_exhaustive(&prep.run_dir)?;
    let live: E7LiveReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e7_live,
        &format!("loam.boot={} loam.m2_probe=e7_live", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let e7c_boot: E7cBootReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e7c_boot,
        &format!(
            "loam.boot={} loam.m2_probe=e7c_boot loam.m2_fault_partial_gen=1",
            prep.seed_a.boot_id
        ),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    Ok(evaluate_m2_e7_outcomes(
        e7a_host, e7e_host, &live, &e7c_boot,
    ))
}

fn evaluate_e7a_gen_outcome(live: &E7LiveReport) -> M2CaseOutcome {
    let mut failed = Vec::new();
    if !live.e7a_gen_ctrl_ok {
        failed.push("positive_control");
    }
    for &(name, want_substr) in E7A_EXPECTED_ERRS {
        let ok = live.e7a_gen_cases.get(name).is_some_and(|r| {
            r.sw_rc == 8 && r.gen_rc != 0 && !r.has_marker && r.err.contains(want_substr)
        });
        if !ok {
            failed.push(name);
        }
    }
    M2CaseOutcome {
        criterion: "M2-E7".into(),
        id: "m2-e7a-live-loam-generator-matrix".into(),
        passed: live.ok && failed.is_empty(),
        detail: format!(
            "ctrl_ok={} {}/{} rejected with exact reason; failed={failed:?}",
            live.e7a_gen_ctrl_ok,
            E7A_EXPECTED_ERRS.len().saturating_sub(failed.len()),
            E7A_EXPECTED_ERRS.len()
        ),
    }
}

fn evaluate_m2_e7_outcomes(
    e7a_host: M2CaseOutcome,
    e7e_host: M2CaseOutcome,
    live: &E7LiveReport,
    e7c_boot: &E7cBootReport,
) -> Vec<M2CaseOutcome> {
    let e7a_gen = evaluate_e7a_gen_outcome(live);

    let e7bf_ok = live.ok
        && live.kernel_release == EXPECTED_KERNEL_RELEASE
        && live.sysusers_load.as_deref() == Some("masked")
        && live.rc_etc_unit == Some(8)
        && live.rc_gen_late == Some(8)
        && live.rc_hier_dropin == Some(8)
        && live.rc_rogue_gen == Some(8);
    // S16: Require clean `inactive` (NOT `failed`) on all 4 units, `Result=success`
    // on m2-bundle.service, and all 3 activation sources already inactive when
    // m2-bundle.service's ExecStop ran.
    let e7d_ok = live.ok
        && ["socket", "timer", "path", "service"]
            .iter()
            .all(|k| live.bundle_active.get(*k).map(String::as_str) == Some("active"))
        && live.stamp_created
        && live.stamp_removed
        && ["socket", "timer", "path", "service"]
            .iter()
            .all(|k| live.bundle_after.get(*k).map(String::as_str) == Some("inactive"))
        && live.bundle_svc_result.as_deref() == Some("success")
        && live.bundle_sources_at_stop.as_deref() == Some("inactive inactive inactive");
    let e7e_live_ok = live.ok && live.rc_etc_unmanaged == Some(8) && live.unmanaged_intact;
    let e7c_ok = live.ok
        && live.rc_partial_gen == Some(8)
        && e7c_boot.ok
        && e7c_boot.kernel_release == EXPECTED_KERNEL_RELEASE
        && e7c_boot.boot_verify_state.as_deref() == Some("failed")
        && e7c_boot.multi_user_state.as_deref() != Some("active")
        && e7c_boot.sysusers_load.as_deref() == Some("masked")
        && e7c_boot.etc_unmodified
        && e7c_boot.boot_verify.as_ref().is_some_and(|bv| {
            bv.schema == BOOT_VERIFY_SCHEMA
                && !bv.ok
                && bv
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains(".loam-generator-complete.json"))
        });

    vec![
        e7a_host,
        e7a_gen,
        M2CaseOutcome {
            criterion: "M2-E7".into(),
            id: "m2-e7bf-live-overrides-rejected-and-sysusers-masked".into(),
            passed: e7bf_ok,
            detail: format!(
                "ok={} sysusers={:?} rcs=({:?},{:?},{:?},{:?}) step={:?} err={:?}",
                live.ok,
                live.sysusers_load,
                live.rc_etc_unit,
                live.rc_gen_late,
                live.rc_hier_dropin,
                live.rc_rogue_gen,
                live.failed_step,
                live.error
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E7".into(),
            id: "m2-e7c-partial-generator-fails-live-and-blocks-boot".into(),
            passed: e7c_ok,
            detail: format!(
                "live_rc={:?} boot_ok={} bv_state={:?} mu_state={:?} etc_unmod={} bv_ok={:?} step={:?} err={:?}",
                live.rc_partial_gen,
                e7c_boot.ok,
                e7c_boot.boot_verify_state,
                e7c_boot.multi_user_state,
                e7c_boot.etc_unmodified,
                e7c_boot.boot_verify.as_ref().map(|b| b.ok),
                e7c_boot.failed_step,
                e7c_boot.error
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E7".into(),
            id: "m2-e7d-socket-timer-path-service-quiesce-and-stamp-cleanup".into(),
            passed: e7d_ok,
            detail: format!(
                "active={:?} stamp=({},{}) after={:?} svc_result={:?} sources_at_stop={:?}",
                live.bundle_active,
                live.stamp_created,
                live.stamp_removed,
                live.bundle_after,
                live.bundle_svc_result,
                live.bundle_sources_at_stop
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E7".into(),
            id: "m2-e7e-live-etc-unmanaged-refusal".into(),
            passed: e7e_live_ok,
            detail: format!(
                "rc={:?} intact={}",
                live.rc_etc_unmanaged, live.unmanaged_intact
            ),
        },
        e7e_host,
    ]
}

pub(crate) fn run_m2_e8(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let live: E8LiveReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e8_live,
        &format!(
            "loam.boot={} loam.m2_probe=e8_live",
            prep.seed_e8_wide_a.boot_id
        ),
        tmpdir,
        LONG_FAULT_TIMEOUT,
    )?;
    let wrong_bid: Tier3InitRejectionReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e8_wrong_boot_id,
        &format!("loam.boot={M2_WRONG_BOOT_ID}"),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let boot_i7_conf: Tier3InitRejectionReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e8_boot_i7_confirmed,
        &format!("loam.boot={}", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let boot_i7_trial: Tier3InitRejectionReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e8_boot_i7_trial,
        &format!("loam.boot={}", prep.seed_i7_rollback.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    // S1: Production initrd (lacking /etc/loam/m2/fault-suite-enabled) MUST
    // reject both `loam.m2_probe=e8_live` and `loam.m2_fault_partial_gen=1`
    // in parse_cmdline before mounting /persist!
    let prod_probe_rej: Tier3InitRejectionReport = run_m2_guest_with_timeout(
        &prep.prod_tier3_assets,
        store_ro,
        &prep.disks.e8_prod_probe_reject,
        &format!(
            "loam.boot={} loam.m2_probe=e8_live",
            prep.seed_prod_a.boot_id
        ),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let prod_fault_rej: Tier3InitRejectionReport = run_m2_guest_with_timeout(
        &prep.prod_tier3_assets,
        store_ro,
        &prep.disks.e8_prod_probe_reject,
        &format!(
            "loam.boot={} loam.m2_fault_partial_gen=1",
            prep.seed_prod_a.boot_id
        ),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    Ok(evaluate_m2_e8_outcomes(
        &live,
        &wrong_bid,
        &boot_i7_conf,
        &boot_i7_trial,
        &prod_probe_rej,
        &prod_fault_rej,
    ))
}

fn e8_outcome(id: &str, passed: bool, detail: String) -> M2CaseOutcome {
    M2CaseOutcome {
        criterion: "M2-E8".into(),
        id: id.into(),
        passed,
        detail,
    }
}

fn evaluate_m2_e8_outcomes(
    live: &E8LiveReport,
    wrong_bid: &Tier3InitRejectionReport,
    boot_i7_conf: &Tier3InitRejectionReport,
    boot_i7_trial: &Tier3InitRejectionReport,
    prod_probe_rej: &Tier3InitRejectionReport,
    prod_fault_rej: &Tier3InitRejectionReport,
) -> Vec<M2CaseOutcome> {
    let e8ab_ok = live.ok
        && live.kernel_release == EXPECTED_KERNEL_RELEASE
        && live.rc_abi_internal == Some(8)
        && live.rc_abi_running == Some(8)
        && live.rc_boot_crit == Some(6)
        && live.rc_paired_base == Some(6);
    let e8cd_ok = live.ok
        && live.rc_i7_rollback == Some(7)
        && live.rc_i7_observed == Some(7)
        && evaluate_tier3_rejection(
            boot_i7_conf,
            "verify_state_contracts",
            "state_contract_violation",
        )
        && evaluate_tier3_rejection(
            boot_i7_trial,
            "verify_state_contracts",
            "state_contract_violation",
        )
        && evaluate_tier3_rejection(wrong_bid, "verify_boot_id", "boot_id_mismatch");
    let e8ef_ok = live.ok
        && live.rc_bad_sig == Some(8)
        && live.rc_retired_replay == Some(3)
        && live.rc_below_epoch == Some(3)
        && live.rc_sub_mount == Some(8);
    let e8g_ok = live.ok
        && live.rc_conf_wrong_tx == Some(4)
        && live.rc_conf_rev_drift == Some(8)
        && live.rc_conf_forged_kboot == Some(4)
        && live.rc_conf_expired == Some(8)
        && live.confirm_auth_unchanged;
    let e8h_ok = evaluate_tier3_rejection(
        prod_probe_rej,
        "parse_cmdline",
        "probe_not_authorized_in_initrd",
    ) && evaluate_tier3_rejection(
        prod_fault_rej,
        "parse_cmdline",
        "probe_not_authorized_in_initrd",
    );

    vec![
        e8_outcome(
            "m2-e8ab-abi-and-boot-id-rejections",
            e8ab_ok,
            format!(
                "ok={} abi=({:?},{:?}) boot_id=({:?},{:?}) step={:?} err={:?}",
                live.ok,
                live.rc_abi_internal,
                live.rc_abi_running,
                live.rc_boot_crit,
                live.rc_paired_base,
                live.failed_step,
                live.error
            ),
        ),
        e8_outcome(
            "m2-e8cd-live-and-boot-i7-plus-wrong-boot-id",
            e8cd_ok,
            format!(
                "live_i7=({:?},{:?}) boot_conf={:?} boot_trial={:?} wrong_bid={:?}",
                live.rc_i7_rollback,
                live.rc_i7_observed,
                boot_i7_conf.error_kind,
                boot_i7_trial.error_kind,
                wrong_bid.error_kind
            ),
        ),
        e8_outcome(
            "m2-e8ef-replay-epoch-badsig-and-mnt-id-substitution",
            e8ef_ok,
            format!(
                "bad_sig={:?} retired={:?} epoch={:?} sub_mount={:?}",
                live.rc_bad_sig, live.rc_retired_replay, live.rc_below_epoch, live.rc_sub_mount
            ),
        ),
        e8_outcome(
            "m2-e8g-confirm-guards-preserve-authorized",
            e8g_ok,
            format!(
                "wrong_tx={:?} rev={:?} kboot={:?} exp={:?} auth_unchanged={}",
                live.rc_conf_wrong_tx,
                live.rc_conf_rev_drift,
                live.rc_conf_forged_kboot,
                live.rc_conf_expired,
                live.confirm_auth_unchanged
            ),
        ),
        e8_outcome(
            "m2-e8h-prod-initrd-rejects-m2-probes",
            e8h_ok,
            format!(
                "probe_rej=({:?},{:?}) fault_rej=({:?},{:?})",
                prod_probe_rej.failed_phase,
                prod_probe_rej.error_kind,
                prod_fault_rej.failed_phase,
                prod_fault_rej.error_kind
            ),
        ),
    ]
}
