//! Host KVM runners and strict evaluators for Milestone 2 exit criteria
//! `M2-E1`, `M2-E2`, `M2-E3`, and `M2-E4` (`docs/M2_SPEC.md` §7.2).

use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use loam_core::boot_auth::AuthorizedDeployments;
use loam_core::etc_reconcile::ManagedEtcInventory;
use loam_core::manifests::{
    BOOT_VERIFY_SCHEMA, BootContext, BootMode, BootSelection, BootVerifyResult,
};
use loam_core::seed::{UnsignedSeedManifest, sha256_hex, sign_seed};
use serde::Deserialize;

use crate::build::{BuildOptions, run_loam_build};
use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::classify::TransitionClass;
use crate::m2_boot::{M2BootProbeReport, validate_happy_boot_probe};
use crate::m2_seeds::{M2_E1_APPS_C_REV, M2_GEN_B_MSG, M2_TRIAL_ID, PreparedM2Suite};
use crate::m2_suite::{M2CaseOutcome, run_m2_guest_with_timeout, run_m2_reboot_trigger_guest};
use crate::scratch::{ensure_confined_dir, write_atomic_scratch_file};
use crate::tier3::KEY_ID;
use crate::tier3_probe::{Tier3InitRejectionReport, evaluate_tier3_rejection};

const DEFAULT_BOOT_TIMEOUT: Duration = Duration::from_secs(90);
const LONG_FAULT_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Deserialize)]
struct E1GuestReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    pid1_comm: Option<String>,
    #[serde(default)]
    kernel_boot_id: Option<String>,
    #[serde(default)]
    act_b_ms: Option<u64>,
    #[serde(default)]
    act_c_ms: Option<u64>,
    #[serde(default)]
    custom_a: Option<String>,
    #[serde(default)]
    custom_b: Option<String>,
    #[serde(default)]
    custom_b_link: Option<String>,
    #[serde(default)]
    custom_b_stat: Option<String>,
    #[serde(default)]
    managed_etc_b: Option<ManagedEtcInventory>,
    #[serde(default)]
    worker_pid_0: Option<u32>,
    #[serde(default)]
    worker_pid_1: Option<u32>,
    #[serde(default)]
    worker_pid_2: Option<u32>,
    #[serde(default)]
    worker_pid_3: Option<u32>,
    #[serde(default)]
    worker_inv_0: Option<String>,
    #[serde(default)]
    worker_inv_1: Option<String>,
    #[serde(default)]
    worker_inv_2: Option<String>,
    #[serde(default)]
    worker_inv_3: Option<String>,
    #[serde(default)]
    probe_pid_0: Option<u32>,
    #[serde(default)]
    probe_pid_c: Option<u32>,
    #[serde(default)]
    probe_exe_c: Option<String>,
    #[serde(default)]
    raw_b: Option<serde_json::Value>,
    #[serde(default)]
    raw_c: Option<serde_json::Value>,
    #[serde(default)]
    ev_status: Option<String>,
    #[serde(default)]
    current_target: Option<String>,
    #[serde(default)]
    authorized: Option<AuthorizedDeployments>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E2CoreReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    wrong_abort_rc: Option<i32>,
    #[serde(default)]
    c1_rc: Option<i32>,
    #[serde(default)]
    c2_rc: Option<i32>,
    #[serde(default)]
    e2d_state_unchanged: bool,
    #[serde(default)]
    e2d_auth_unchanged: bool,
    #[serde(default)]
    worker_preserved: bool,
    #[serde(default)]
    tx_d: Option<String>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E2PrePubReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    rc1: Option<i32>,
    #[serde(default)]
    rc2: Option<i32>,
    #[serde(default)]
    rc3: Option<i32>,
    #[serde(default)]
    rc4: Option<i32>,
    #[serde(default)]
    owner_rc: Option<i32>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E2HardResetReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    kernel_boot_id: Option<String>,
    #[serde(default)]
    tx_id: Option<String>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E2TrialReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    kernel_boot_id: Option<String>,
    #[serde(default)]
    live_switch_rc: Option<i32>,
    #[serde(default)]
    boot_context: Option<BootContext>,
    #[serde(default)]
    authorized: Option<AuthorizedDeployments>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E3Report {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    overlap_rc: Option<i32>,
    #[serde(default)]
    e3a_rc: Option<i32>,
    #[serde(default)]
    e3a_ms: Option<u64>,
    #[serde(default)]
    e3a_cgroup_clean: bool,
    #[serde(default)]
    e3b_rc: Option<i32>,
    #[serde(default)]
    e3b_ms: Option<u64>,
    #[serde(default)]
    e3b_old_active: Option<String>,
    #[serde(default)]
    e3b_old_restarted: bool,
    #[serde(default)]
    e3b_hung_started: bool,
    #[serde(default)]
    e3b_timeout_log: bool,
    #[serde(default)]
    e3b_hung_state: Option<String>,
    #[serde(default)]
    e3d_rc: Option<i32>,
    #[serde(default)]
    dbus_broker_state: Option<String>,
    #[serde(default)]
    dbus_socket_state: Option<String>,
    #[serde(default)]
    broker_no_reactivate: bool,
    #[serde(default)]
    broker_killed_sig9: bool,
    #[serde(default)]
    act_broker_killed: bool,
    #[serde(default)]
    rev_p2p: bool,
    #[serde(default)]
    act_p2p: bool,
    #[serde(default)]
    no_dbus_masks: bool,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct E4Boot1Meta {
    mode: String,
    kernel_boot_id: String,
    tx_id: String,
    #[serde(default)]
    t0_mono_ms: u64,
    #[serde(default)]
    revert_deadline_mono_ms: u64,
    #[serde(default)]
    escalation_deadline_mono_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct E4TraceRecord {
    event: String,
    source: String,
    tx_id: String,
    kernel_boot_id: String,
    #[serde(default)]
    mono_ms: u64,
}

#[derive(Debug, Deserialize)]
struct E4VerifyReport {
    ok: bool,
    kernel_release: String,
    #[serde(default)]
    pid1_comm: Option<String>,
    #[serde(default)]
    current_target: Option<String>,
    #[serde(default)]
    probe_message: Option<String>,
    #[serde(default)]
    boot_context: Option<BootContext>,
    #[serde(default)]
    boot_verify: Option<BootVerifyResult>,
    #[serde(default)]
    authorized: Option<AuthorizedDeployments>,
    #[serde(default)]
    boot1_meta: Option<E4Boot1Meta>,
    #[serde(default)]
    trace: Vec<E4TraceRecord>,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Runs the host-side `M2-E1c` evidence-only `no-deploy` verification across
/// BOTH `plan_against_seed` and real `run_loam_build` BEFORE `seed-store.ext4`
/// is opened read-only by Tier 3 KVM guests.
/// Runs the host-side `M2-E1c` evidence-only `no-deploy` verification (`S7`):
/// signs a genuinely distinct evidence-only baseline Seed (`built_at` +
/// `host_git_rev` changed, identical products & `policy_epoch`, valid Ed25519
/// signature), runs BOTH the real `loam plan` CLI AND real `run_loam_build`
/// against that distinct baseline, and asserts differing Seed hashes,
/// identical products + epoch, `no-deploy`, zero rebuilds, and exit 0.
pub(crate) fn verify_m2_e1c_host_plan_and_build(
    prep: &PreparedM2Suite,
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M2CaseOutcome> {
    let out1 = ensure_confined_dir(&prep.run_dir.join("e1c-build-1"))?;
    let out2 = ensure_confined_dir(&prep.run_dir.join("e1c-build-2"))?;
    let pk_path = prep.run_dir.join("e1c-host.pub");
    write_atomic_scratch_file(&pk_path, &prep.pk)?;

    let b1 = run_loam_build(&BuildOptions {
        manifest_path: manifest_path.to_path_buf(),
        lock_path: lock_path.to_path_buf(),
        scratch_dir: scratch_dir.to_path_buf(),
        out_dir: Some(out1.clone()),
        against_seed: None,
        against_pubkey: None,
        against_manifest: None,
    })?;
    let b1_seed_bytes = fs::read(out1.join("seed.json"))?;
    let b1_seed: loam_core::seed::SeedManifest = serde_json::from_slice(&b1_seed_bytes)?;

    // Sign a genuinely distinct evidence-only baseline Seed (`S7`).
    let mut ev_evidence = b1_seed.evidence.clone();
    ev_evidence.host_git_rev = Some("m2-e1c-evidence-only-baseline".into());
    ev_evidence.built_at = "2025-01-01T00:00:00Z".into();
    let (ev_seed, ev_bytes, ev_sha) = sign_seed(
        UnsignedSeedManifest {
            format: b1_seed.format,
            host: b1_seed.host.clone(),
            target: b1_seed.target.clone(),
            policy_epoch: b1_seed.policy_epoch,
            products: b1_seed.products.clone(),
            evidence: ev_evidence,
        },
        &prep.sk,
        KEY_ID,
    )?;
    let ev_baseline_path = prep.run_dir.join("e1c-ev-baseline.json");
    write_atomic_scratch_file(&ev_baseline_path, &ev_bytes)?;

    // Run REAL `loam plan` CLI against the genuinely distinct signed evidence-only baseline!
    let exe = std::env::current_exe().context("locating loam executable for M2-E1c plan CLI")?;
    let plan_out = Command::new(&exe)
        .arg("plan")
        .arg(manifest_path)
        .arg("--against")
        .arg(&ev_baseline_path)
        .arg("--pubkey")
        .arg(&pk_path)
        .arg("--candidate-seed")
        .arg(out1.join("seed.json"))
        .arg("--candidate-attestation")
        .arg(out1.join("build-attestation.json"))
        .arg("--lock")
        .arg(lock_path)
        .arg("--json")
        .output()
        .context("spawning loam plan CLI for M2-E1c")?;
    let plan_json: Option<serde_json::Value> = serde_json::from_slice(&plan_out.stdout).ok();
    let plan_class = plan_json
        .as_ref()
        .and_then(|v| v.get("classification"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("parse-error")
        .to_string();
    let plan_ok = plan_out.status.success() && plan_class == "no-deploy";

    // Run REAL `loam build --against <ev-baseline.json>`!
    let b2 = run_loam_build(&BuildOptions {
        manifest_path: manifest_path.to_path_buf(),
        lock_path: lock_path.to_path_buf(),
        scratch_dir: scratch_dir.to_path_buf(),
        out_dir: Some(out2.clone()),
        against_seed: Some(ev_baseline_path),
        against_pubkey: Some(pk_path),
        against_manifest: None,
    })?;
    let b2_seed: loam_core::seed::SeedManifest =
        serde_json::from_slice(&fs::read(out2.join("seed.json"))?)?;

    let passed = b1.ok
        && b2.ok
        && plan_ok
        && ev_sha != b1.seed_sha256
        && ev_sha != b2.seed_sha256
        && ev_seed.deployment_relevant_eq(&b1_seed)
        && ev_seed.deployment_relevant_eq(&b2_seed)
        && ev_seed.policy_epoch == b1_seed.policy_epoch
        && ev_seed.policy_epoch == b2_seed.policy_epoch
        && b2.classification == TransitionClass::NoDeploy
        && b2.cache_rebuilt_products.is_empty()
        && b2.transition_rebuilt_products.is_empty();
    Ok(M2CaseOutcome {
        criterion: "M2-E1".into(),
        id: "m2-e1c-host-plan-build-no-deploy".into(),
        passed,
        detail: format!(
            "plan_ok={plan_ok} plan_class={plan_class} build_class={:?} distinct_hashes=({},{}) cache_rebuilt={:?} trans_rebuilt={:?}",
            b2.classification,
            ev_sha != b1.seed_sha256,
            ev_sha != b2.seed_sha256,
            b2.cache_rebuilt_products,
            b2.transition_rebuilt_products
        ),
    })
}

pub(crate) fn run_m2_e1(
    prep: &PreparedM2Suite,
    store_ro: &File,
    host_e1c: M2CaseOutcome,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let rep1: E1GuestReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e1,
        &format!("loam.boot={} loam.m2_probe=e1", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let (e1a_ok, e1b_ok, worker_continuous) = evaluate_e1_boot1(&rep1, prep);

    let rep2: M2BootProbeReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e1,
        &format!("loam.boot={} loam.m2_boot_probe=1", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let boot2_kboot = rep2
        .boot_context
        .as_ref()
        .map(|c| c.kernel_boot_id.as_str());
    let e1d_ok = validate_happy_boot_probe(
        &rep2,
        &prep.seed_c,
        BootSelection::Confirmed,
        None,
        3,
        M2_GEN_B_MSG,
    ) && rep1.kernel_boot_id.is_some()
        && boot2_kboot.is_some()
        && rep1.kernel_boot_id.as_deref() != boot2_kboot;

    Ok(vec![
        M2CaseOutcome {
            criterion: "M2-E1".into(),
            id: "m2-e1a-live-config-switch-and-worker-continuity".into(),
            passed: e1a_ok,
            detail: format!(
                "ok={} act_b_ms={:?} custom={:?}->{:?} custom_stat={:?} inv_seed={:?} worker_cont={} step={:?} err={:?}",
                rep1.ok,
                rep1.act_b_ms,
                rep1.custom_a,
                rep1.custom_b,
                rep1.custom_b_stat,
                rep1.managed_etc_b
                    .as_ref()
                    .and_then(|inv| inv.entries.get("loam/custom.conf"))
                    .map(|r| r.generation_seed.as_str()),
                worker_continuous,
                rep1.failed_step,
                rep1.error
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E1".into(),
            id: "m2-e1b-live-apps-only-switch-and-ev-no-deploy".into(),
            passed: e1b_ok,
            detail: format!(
                "act_c_ms={:?} exe={:?} ev_status={:?} worker_cont={}",
                rep1.act_c_ms, rep1.probe_exe_c, rep1.ev_status, worker_continuous
            ),
        },
        host_e1c,
        M2CaseOutcome {
            criterion: "M2-E1".into(),
            id: "m2-e1d-genuine-reboot-persists-gen-c".into(),
            passed: e1d_ok,
            detail: format!(
                "ok={} distinct_kboot={} booted_seed={} rev={:?} step={:?} err={:?}",
                rep2.ok,
                rep1.kernel_boot_id.as_deref() != boot2_kboot,
                rep2.boot_context
                    .as_ref()
                    .map_or("", |c| c.booted_seed_sha256.as_str()),
                rep2.authorized.as_ref().map(|a| a.revision),
                rep2.failed_step,
                rep2.error
            ),
        },
    ])
}

fn evaluate_e1_boot1(rep1: &E1GuestReport, prep: &PreparedM2Suite) -> (bool, bool, bool) {
    let worker_continuous = rep1.worker_pid_0.is_some_and(|p| p > 0)
        && rep1.worker_pid_0 == rep1.worker_pid_1
        && rep1.worker_pid_1 == rep1.worker_pid_2
        && rep1.worker_pid_2 == rep1.worker_pid_3
        && rep1.worker_inv_0.as_deref().is_some_and(|s| !s.is_empty())
        && rep1.worker_inv_0 == rep1.worker_inv_1
        && rep1.worker_inv_1 == rep1.worker_inv_2
        && rep1.worker_inv_2 == rep1.worker_inv_3;

    let probe_binary = prep
        .seed_c
        .manifest
        .products
        .apps
        .entries
        .get("m1-probe")
        .map_or("m1-probe/bin/m1-probe-svc", |e| e.binary.as_str());
    let expected_exe_c = format!("/opt/loam/apps/{}/{probe_binary}", prep.apps_c_hex);
    let expected_custom_b_sha = sha256_hex(b"custom-conf-gen-b\n");
    // S19: Verify Gen B's managed-etc.json entry records Gen B's generation_seed,
    // config_sha256, target_symlink, AND exact live symlink (st_dev, st_ino).
    let managed_etc_b_ok = rep1
        .managed_etc_b
        .as_ref()
        .and_then(|inv| inv.entries.get("loam/custom.conf"))
        .is_some_and(|rec| {
            rec.generation_seed == prep.seed_b.sha256
                && rec.config_sha256 == expected_custom_b_sha
                && rec.target_symlink == "/run/loam/current/config/etc/loam/custom.conf"
                && rep1.custom_b_stat.as_deref()
                    == Some(format!("{}:{}", rec.st_dev, rec.st_ino).as_str())
        });
    let e1a_ok = rep1.ok
        && rep1.kernel_release == EXPECTED_KERNEL_RELEASE
        && rep1.pid1_comm.as_deref() == Some("systemd")
        && rep1.act_b_ms.is_some_and(|ms| ms < 5_000)
        && rep1.custom_a.as_deref() == Some("custom-conf-gen-a")
        && rep1.custom_b.as_deref() == Some("custom-conf-gen-b")
        && rep1.custom_b_link.as_deref() == Some("/run/loam/current/config/etc/loam/custom.conf")
        && managed_etc_b_ok
        && rep1
            .raw_b
            .as_ref()
            .and_then(|v| v.get("message"))
            .and_then(serde_json::Value::as_str)
            == Some(M2_GEN_B_MSG)
        && worker_continuous;

    let e1b_ok = rep1.ok
        && rep1.act_c_ms.is_some_and(|ms| ms < 5_000)
        && rep1.probe_pid_0.is_some()
        && rep1.probe_pid_c.is_some()
        && rep1.probe_pid_0 != rep1.probe_pid_c
        && rep1.probe_exe_c.as_deref() == Some(expected_exe_c.as_str())
        && rep1
            .raw_c
            .as_ref()
            .and_then(|v| v.get("revision"))
            .and_then(serde_json::Value::as_str)
            == Some(M2_E1_APPS_C_REV)
        && rep1.ev_status.as_deref() == Some("no-deploy")
        && rep1.current_target.as_deref()
            == Some(format!("/run/loam/generations/{}", prep.seed_c.sha256).as_str())
        && rep1.authorized.as_ref().is_some_and(|a| {
            a.revision == 3
                && a.deployments
                    .get(&prep.seed_a.boot_id)
                    .is_some_and(|s| s.current_confirmed == prep.seed_c.sha256)
        })
        && worker_continuous;
    (e1a_ok, e1b_ok, worker_continuous)
}

pub(crate) fn run_m2_e2(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let mut out = run_m2_e2_core_and_prepub(prep, store_ro, tmpdir)?;
    out.extend(run_m2_e2_hard_reset_and_trial(prep, store_ro, tmpdir)?);
    Ok(out)
}

fn run_m2_e2_core_and_prepub(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let core: E2CoreReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e2_core,
        &format!("loam.boot={} loam.m2_probe=e2_core", prep.seed_a.boot_id),
        tmpdir,
        LONG_FAULT_TIMEOUT,
    )?;
    let core_ok = core.ok
        && core.kernel_release == EXPECTED_KERNEL_RELEASE
        && core.wrong_abort_rc == Some(4)
        && core.c1_rc == Some(137)
        && core.c2_rc == Some(137)
        && core.e2d_state_unchanged
        && core.e2d_auth_unchanged
        && core.worker_preserved
        && core.tx_d.is_some();

    let prepub: E2PrePubReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e2_prepub,
        &format!("loam.boot={} loam.m2_probe=e2_prepub", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let prepub_ok = prepub.ok
        && prepub.kernel_release == EXPECTED_KERNEL_RELEASE
        && prepub.rc1 == Some(137)
        && prepub.rc2 == Some(137)
        && prepub.rc3 == Some(137)
        && prepub.rc4 == Some(137)
        && prepub.owner_rc == Some(1);

    Ok(vec![
        M2CaseOutcome {
            criterion: "M2-E2".into(),
            id: "m2-e2abcd-timeout-abort-commit-crash-and-stale-callbacks".into(),
            passed: core_ok,
            detail: format!(
                "ok={} wrong_abort={:?} c1={:?} c2={:?} worker={} step={:?} err={:?}",
                core.ok,
                core.wrong_abort_rc,
                core.c1_rc,
                core.c2_rc,
                core.worker_preserved,
                core.failed_step,
                core.error
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E2".into(),
            id: "m2-e2e-prepub-crashes-retiring-takeover-and-delayed-owner".into(),
            passed: prepub_ok,
            detail: format!(
                "ok={} rcs=({:?},{:?},{:?},{:?},{:?}) step={:?} err={:?}",
                prepub.ok,
                prepub.rc1,
                prepub.rc2,
                prepub.rc3,
                prepub.rc4,
                prepub.owner_rc,
                prepub.failed_step,
                prepub.error
            ),
        },
    ])
}

fn run_m2_e2_hard_reset_and_trial(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let hr1: E2HardResetReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e2_hard_reset,
        &format!(
            "loam.boot={} loam.m2_probe=e2_hard_reset",
            prep.seed_a.boot_id
        ),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let hr2: M2BootProbeReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e2_hard_reset,
        &format!("loam.boot={} loam.m2_boot_probe=1", prep.seed_a.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let hr_ok = hr1.ok
        && hr1.kernel_release == EXPECTED_KERNEL_RELEASE
        && hr1.tx_id.is_some()
        && validate_happy_boot_probe(
            &hr2,
            &prep.seed_a,
            BootSelection::Confirmed,
            None,
            1,
            &prep.expected_msg_a,
        )
        && hr1.kernel_boot_id.as_deref()
            != hr2.boot_context.as_ref().map(|c| c.kernel_boot_id.as_str());

    let tr1: E2TrialReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e2_trial,
        &format!(
            "loam.boot={} loam.m2_probe=e2_trial",
            prep.seed_trial_b.boot_id
        ),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let tr2: Tier3InitRejectionReport = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e2_trial,
        &format!("loam.boot={}", prep.seed_trial_b.boot_id),
        tmpdir,
        DEFAULT_BOOT_TIMEOUT,
    )?;
    let trial_ok = tr1.ok
        && tr1.kernel_release == EXPECTED_KERNEL_RELEASE
        && tr1.kernel_boot_id.is_some()
        && tr1.live_switch_rc == Some(8)
        && tr1.boot_context.as_ref().is_some_and(|c| {
            c.boot_selection == BootSelection::PendingTrial
                && c.consumed_trial_id.as_deref() == Some(M2_TRIAL_ID)
        })
        && tr1
            .authorized
            .as_ref()
            .is_some_and(|a| a.pending_trial.is_none() && a.revision == 2)
        && evaluate_tier3_rejection(&tr2, "resolve_boot_id", "boot_id_not_authorized");

    Ok(vec![
        M2CaseOutcome {
            criterion: "M2-E2".into(),
            id: "m2-e2f-hard-reset-during-pending-boots-gen-a".into(),
            passed: hr_ok,
            detail: format!(
                "boot1_ok={} step={:?} err={:?} boot2_ok={} boot2_seed={}",
                hr1.ok,
                hr1.failed_step,
                hr1.error,
                hr2.ok,
                hr2.boot_context
                    .as_ref()
                    .map_or("", |c| c.booted_seed_sha256.as_str())
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E2".into(),
            id: "m2-e2g-pending-trial-single-use-and-live-refused".into(),
            passed: trial_ok,
            detail: format!(
                "boot1_ok={} live_rc={:?} reentry=({:?},{:?}) step={:?} err={:?}",
                tr1.ok,
                tr1.live_switch_rc,
                tr2.failed_phase,
                tr2.error_kind,
                tr1.failed_step,
                tr1.error
            ),
        },
    ])
}

pub(crate) fn run_m2_e3(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let rep: E3Report = run_m2_guest_with_timeout(
        &prep.tier3_assets,
        store_ro,
        &prep.disks.e3,
        &format!("loam.boot={} loam.m2_probe=e3", prep.seed_e3b_base.boot_id),
        tmpdir,
        LONG_FAULT_TIMEOUT,
    )?;

    let e3a_ok = rep.ok
        && rep.kernel_release == EXPECTED_KERNEL_RELEASE
        && rep.e3a_rc == Some(5)
        && rep.e3a_ms.is_some_and(|ms| (25_000..40_000).contains(&ms))
        && rep.e3a_cgroup_clean;
    let e3b_ok = rep.ok
        && rep.e3b_rc == Some(5)
        && rep.e3b_ms.is_some_and(|ms| (25_000..40_000).contains(&ms))
        && rep.e3b_old_active.as_deref() == Some("active")
        && rep.e3b_old_restarted
        && rep.e3b_hung_started
        && rep.e3b_timeout_log
        && matches!(rep.e3b_hung_state.as_deref(), Some("inactive" | "failed"));
    let e3c_ok = rep.ok && rep.overlap_rc == Some(4);
    let e3d_ok = rep.ok
        && rep.e3d_rc == Some(5)
        && matches!(
            rep.dbus_broker_state.as_deref(),
            Some("failed" | "inactive")
        )
        && rep.dbus_socket_state.as_deref() == Some("inactive")
        && rep.broker_no_reactivate
        && rep.broker_killed_sig9
        && rep.act_broker_killed
        && rep.rev_p2p
        && rep.act_p2p
        && rep.no_dbus_masks;

    Ok(vec![
        M2CaseOutcome {
            criterion: "M2-E3".into(),
            id: "m2-e3a-hung-writer-killed-fenced-reverted-in-window".into(),
            passed: e3a_ok,
            detail: format!(
                "ok={} rc={:?} ms={:?} cgroup_clean={} step={:?} err={:?}",
                rep.ok, rep.e3a_rc, rep.e3a_ms, rep.e3a_cgroup_clean, rep.failed_step, rep.error
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E3".into(),
            id: "m2-e3b-hung-participant-killed-stopped-old-restored".into(),
            passed: e3b_ok,
            detail: format!(
                "rc={:?} ms={:?} old={:?} restarted={} hung_started={} timeout_log={} hung={:?}",
                rep.e3b_rc,
                rep.e3b_ms,
                rep.e3b_old_active,
                rep.e3b_old_restarted,
                rep.e3b_hung_started,
                rep.e3b_timeout_log,
                rep.e3b_hung_state
            ),
        },
        M2CaseOutcome {
            criterion: "M2-E3".into(),
            id: "m2-e3c-overlapping-switch-exit4".into(),
            passed: e3c_ok,
            detail: format!("overlap_rc={:?}", rep.overlap_rc),
        },
        M2CaseOutcome {
            criterion: "M2-E3".into(),
            id: "m2-e3d-broker-loss-p2p-recovery-unmodified-verifier".into(),
            passed: e3d_ok,
            detail: format!(
                "rc={:?} broker={:?} sock={:?} no_reactivate={} sig9={} killed_mid_job={} act_p2p={} rev_p2p={} no_masks={}",
                rep.e3d_rc,
                rep.dbus_broker_state,
                rep.dbus_socket_state,
                rep.broker_no_reactivate,
                rep.broker_killed_sig9,
                rep.act_broker_killed,
                rep.act_p2p,
                rep.rev_p2p,
                rep.no_dbus_masks
            ),
        },
    ])
}

pub(crate) fn run_m2_e4(
    prep: &PreparedM2Suite,
    store_ro: &File,
    tmpdir: &Path,
) -> Result<Vec<M2CaseOutcome>> {
    let mut out = Vec::new();
    for (id, mode, disk) in [
        (
            "m2-e4a-fence-failure-reboot-escalation",
            "fence",
            &prep.disks.e4_fence,
        ),
        (
            "m2-e4b-independent-escalation-timer-reboot",
            "timer",
            &prep.disks.e4_timer,
        ),
        (
            "m2-e4c-escalation-helper-failure-reboot-force",
            "helper",
            &prep.disks.e4_helper,
        ),
    ] {
        let trig = run_m2_reboot_trigger_guest(
            &prep.tier3_assets,
            store_ro,
            disk,
            &format!("loam.boot={} loam.m2_probe=e4_trigger", prep.seed_a.boot_id),
            tmpdir,
            Duration::from_secs(90),
        )?;
        let ver: E4VerifyReport = run_m2_guest_with_timeout(
            &prep.tier3_assets,
            store_ro,
            disk,
            &format!("loam.boot={} loam.m2_probe=e4_verify", prep.seed_a.boot_id),
            tmpdir,
            DEFAULT_BOOT_TIMEOUT,
        )?;
        let passed = evaluate_e4_escalation(prep, mode, &trig, &ver);
        let t0 = ver.boot1_meta.as_ref().map_or(0, |m| m.t0_mono_ms);
        let events: Vec<String> = ver
            .trace
            .iter()
            .map(|t| {
                format!(
                    "{}({}@+{}ms)",
                    t.event,
                    t.source,
                    t.mono_ms.saturating_sub(t0)
                )
            })
            .collect();
        out.push(M2CaseOutcome {
            criterion: "M2-E4".into(),
            id: id.into(),
            passed,
            detail: format!(
                "armed={} qmp_reset={} qmp_pwroff={} qmp={:?} trig_ms={} ver_ok={} events={:?} step={:?} err={:?}",
                trig.armed_seen,
                trig.qmp_guest_reset,
                trig.qmp_guest_poweroff,
                trig.qmp_events,
                trig.elapsed_ms,
                ver.ok,
                events,
                ver.failed_step,
                ver.error
            ),
        });
    }
    Ok(out)
}

fn evaluate_e4_escalation(
    prep: &PreparedM2Suite,
    mode: &str,
    trig: &crate::m2_suite::RebootTriggerOutcome,
    ver: &E4VerifyReport,
) -> bool {
    evaluate_e4_escalation_parts(&prep.seed_a.sha256, &prep.expected_msg_a, mode, trig, ver)
}

fn evaluate_e4_escalation_parts(
    seed_a_sha256: &str,
    expected_msg_a: &str,
    mode: &str,
    trig: &crate::m2_suite::RebootTriggerOutcome,
    ver: &E4VerifyReport,
) -> bool {
    let (Some(ctx), Some(bv), Some(auth), Some(meta)) = (
        ver.boot_context.as_ref(),
        ver.boot_verify.as_ref(),
        ver.authorized.as_ref(),
        ver.boot1_meta.as_ref(),
    ) else {
        return false;
    };
    let reboot_gen_a_ok = trig.armed_seen
        && !trig.exited_without_reboot
        && trig.qmp_connected
        && trig.qmp_guest_reset
        && !trig.qmp_guest_poweroff
        && ver.ok
        && ver.kernel_release == EXPECTED_KERNEL_RELEASE
        && ver.pid1_comm.as_deref() == Some("systemd")
        && meta.mode == mode
        && meta.t0_mono_ms > 0
        && meta.revert_deadline_mono_ms == meta.t0_mono_ms.saturating_add(20_000)
        && meta.escalation_deadline_mono_ms == meta.t0_mono_ms.saturating_add(30_000)
        && ctx.kernel_boot_id != meta.kernel_boot_id
        && ctx.boot_mode == BootMode::Boot
        && ctx.boot_selection == BootSelection::Confirmed
        && ctx.booted_seed_sha256 == seed_a_sha256
        && ver.current_target.as_deref()
            == Some(format!("/run/loam/generations/{seed_a_sha256}").as_str())
        && ver.probe_message.as_deref() == Some(expected_msg_a)
        && bv.schema == BOOT_VERIFY_SCHEMA
        && bv.ok
        && auth.revision == 1;
    if !reboot_gen_a_ok {
        return false;
    }

    let matched: Vec<&E4TraceRecord> = ver
        .trace
        .iter()
        .filter(|r| r.tx_id == meta.tx_id && r.kernel_boot_id == meta.kernel_boot_id)
        .collect();
    match mode {
        "fence" => {
            let f_pos = matched
                .iter()
                .position(|r| r.event == "fence_failed" && r.source == "fence_failure");
            let r_pos = matched
                .iter()
                .position(|r| r.event == "reboot_escalation" && r.source == "fence_failure");
            matches!((f_pos, r_pos), (Some(f), Some(r)) if f < r)
        }
        "timer" | "helper" => {
            // S10: Prove guest entered pre-lock stall right after sleep 2 (+2s)
            // and independent escalation fired tightly against the configured
            // escalation_deadline_mono_ms (= t0 + 30s).
            let want_ev = if mode == "timer" {
                "reboot_escalation"
            } else {
                "escalation_helper_failed"
            };
            let stall_pos = matched.iter().position(|r| {
                r.event == "revert_pre_lock_stall_entered" && r.source == "revert_callback"
            });
            let esc_pos = matched
                .iter()
                .position(|r| r.event == want_ev && r.source == "escalation_timer");
            let Some((sp, ep)) = stall_pos.zip(esc_pos) else {
                return false;
            };
            if sp >= ep
                || (mode == "helper" && matched.iter().any(|r| r.event == "reboot_escalation"))
            {
                return false;
            }
            let stall_delta = matched[sp].mono_ms.saturating_sub(meta.t0_mono_ms);
            let esc_mono = matched[ep].mono_ms;
            let esc_lo = meta.escalation_deadline_mono_ms.saturating_sub(500);
            let esc_hi = meta.escalation_deadline_mono_ms.saturating_add(4_000);
            (1_800..=5_000).contains(&stall_delta) && (esc_lo..=esc_hi).contains(&esc_mono)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::boot_auth::DeploymentSlots;
    use loam_core::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedManifest,
        SeedProducts, SeedSignature, StateProduct,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn dummy_trace(
        event: &str,
        source: &str,
        tx: &str,
        kboot: &str,
        mono_ms: u64,
    ) -> E4TraceRecord {
        E4TraceRecord {
            event: event.into(),
            source: source.into(),
            tx_id: tx.into(),
            kernel_boot_id: kboot.into(),
            mono_ms,
        }
    }

    fn dummy_seed(sha: &str) -> crate::m2_boot::SignedCandidate {
        let manifest = SeedManifest {
            format: 1,
            host: "m1-host".into(),
            target: "x86_64-linux-gnu".into(),
            policy_epoch: 1,
            products: SeedProducts {
                base: BaseProduct {
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    erofs_verity_digest: format!("fsverity-sha256:{}", "a".repeat(64)),
                    kernel_sha256: format!("sha256:{}", "b".repeat(64)),
                    initrd_sha256: format!("sha256:{}", "c".repeat(64)),
                    abi_id: format!("sha256:{}", "d".repeat(64)),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    erofs_verity_digest: format!("fsverity-sha256:{}", "e".repeat(64)),
                    requires_base: format!("sha256:{}", "d".repeat(64)),
                    entries: BTreeMap::new(),
                },
                config: ConfigProduct {
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    erofs_verity_digest: format!("fsverity-sha256:{}", "f".repeat(64)),
                    boot_critical_digest: format!("sha256:{}", "1".repeat(64)),
                },
                state: StateProduct {
                    digest: format!("sha256:{}", "2".repeat(64)),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: None,
                lock_sha256: format!("sha256:{}", "3".repeat(64)),
                built_at: "2026-01-01T00:00:00Z".into(),
            },
            signature: SeedSignature {
                alg: "ed25519".into(),
                key_id: "k".into(),
                sig: "A".repeat(86),
            },
        };
        crate::m2_boot::SignedCandidate {
            manifest,
            bytes: Vec::new(),
            sha256: sha.into(),
            boot_id: format!("sha256:{}", "4".repeat(64)),
        }
    }

    fn make_e4_verify_fixture(
        seed_a: &crate::m2_boot::SignedCandidate,
        mode: &str,
        k1: &str,
        boot2_kboot: &str,
        tx: &str,
        trace: Vec<E4TraceRecord>,
    ) -> E4VerifyReport {
        E4VerifyReport {
            ok: true,
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            pid1_comm: Some("systemd".into()),
            current_target: Some(format!("/run/loam/generations/{}", seed_a.sha256)),
            probe_message: Some("msg-a".into()),
            boot_context: Some(BootContext {
                schema: 1,
                boot_mode: BootMode::Boot,
                boot_selection: BootSelection::Confirmed,
                boot_id: seed_a.boot_id.clone(),
                kernel_boot_id: boot2_kboot.into(),
                booted_seed_sha256: seed_a.sha256.clone(),
                base_erofs_verity_digest: seed_a.manifest.products.base.erofs_verity_digest.clone(),
                base_abi_id: seed_a.manifest.products.base.abi_id.clone(),
                boot_critical_digest: seed_a.manifest.products.config.boot_critical_digest.clone(),
                state_digest: seed_a.manifest.products.state.digest.clone(),
                store_repo_path: "/mnt/store/repo".into(),
                persist_root: Some("/persist".into()),
                consumed_trial_id: None,
                boot_critical_masks: Vec::new(),
                trusted_initrd_probe: None,
            }),
            boot_verify: Some(BootVerifyResult {
                schema: BOOT_VERIFY_SCHEMA,
                ok: true,
                kernel_boot_id: boot2_kboot.into(),
                boot_id: seed_a.boot_id.clone(),
                booted_seed_sha256: seed_a.sha256.clone(),
                error: None,
            }),
            authorized: Some(AuthorizedDeployments {
                format: 1,
                revision: 1,
                host: "m1-host".into(),
                target: "x86_64-linux-gnu".into(),
                min_policy_epoch: 1,
                deployments: BTreeMap::from([(
                    seed_a.boot_id.clone(),
                    DeploymentSlots {
                        current_confirmed: seed_a.sha256.clone(),
                        previous_confirmed: None,
                        pinned_fallback: None,
                        confirmed_tx: None,
                    },
                )]),
                retired_seeds: BTreeSet::new(),
                pending_trial: None,
            }),
            boot1_meta: Some(E4Boot1Meta {
                mode: mode.into(),
                kernel_boot_id: k1.into(),
                tx_id: tx.into(),
                t0_mono_ms: 10_000,
                revert_deadline_mono_ms: 30_000,
                escalation_deadline_mono_ms: 40_000,
            }),
            trace,
            failed_step: None,
            error: None,
        }
    }

    #[test]
    fn e4_evaluator_enforces_qmp_reset_and_distinct_kboot() {
        let seed_a = dummy_seed(&"a".repeat(64));
        let k1 = "11111111-1111-4111-8111-111111111111";
        let k2 = "22222222-2222-4222-8222-222222222222";
        let tx = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let trig = crate::m2_suite::RebootTriggerOutcome {
            armed_seen: true,
            exited_without_reboot: false,
            qmp_connected: true,
            qmp_guest_reset: true,
            qmp_guest_poweroff: false,
            qmp_events: vec!["SHUTDOWN(guest-reset,guest=true)".into()],
            elapsed_ms: 32_000,
        };
        let ok_fence = make_e4_verify_fixture(
            &seed_a,
            "fence",
            k1,
            k2,
            tx,
            vec![
                dummy_trace("fence_failed", "fence_failure", tx, k1, 15_000),
                dummy_trace("reboot_escalation", "fence_failure", tx, k1, 15_100),
            ],
        );
        assert!(evaluate_e4_escalation_parts(
            &seed_a.sha256,
            "msg-a",
            "fence",
            &trig,
            &ok_fence
        ));
        let pwroff_trig = crate::m2_suite::RebootTriggerOutcome {
            qmp_guest_reset: false,
            qmp_guest_poweroff: true,
            ..trig
        };
        assert!(!evaluate_e4_escalation_parts(
            &seed_a.sha256,
            "msg-a",
            "fence",
            &pwroff_trig,
            &ok_fence
        ));
        let trig_reset = crate::m2_suite::RebootTriggerOutcome {
            armed_seen: true,
            exited_without_reboot: false,
            qmp_connected: true,
            qmp_guest_reset: true,
            qmp_guest_poweroff: false,
            qmp_events: vec!["SHUTDOWN(guest-reset,guest=true)".into()],
            elapsed_ms: 32_000,
        };
        let same_kboot = make_e4_verify_fixture(
            &seed_a,
            "fence",
            k1,
            k1,
            tx,
            vec![
                dummy_trace("fence_failed", "fence_failure", tx, k1, 15_000),
                dummy_trace("reboot_escalation", "fence_failure", tx, k1, 15_100),
            ],
        );
        assert!(!evaluate_e4_escalation_parts(
            &seed_a.sha256,
            "msg-a",
            "fence",
            &trig_reset,
            &same_kboot
        ));
    }

    #[test]
    fn e4_evaluator_enforces_monotonic_stall_and_escalation_window() {
        let seed_a = dummy_seed(&"a".repeat(64));
        let k1 = "11111111-1111-4111-8111-111111111111";
        let k2 = "22222222-2222-4222-8222-222222222222";
        let tx = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let trig = crate::m2_suite::RebootTriggerOutcome {
            armed_seen: true,
            exited_without_reboot: false,
            qmp_connected: true,
            qmp_guest_reset: true,
            qmp_guest_poweroff: false,
            qmp_events: vec!["SHUTDOWN(guest-reset,guest=true)".into()],
            elapsed_ms: 32_000,
        };
        let stall = dummy_trace(
            "revert_pre_lock_stall_entered",
            "revert_callback",
            tx,
            k1,
            12_300,
        );
        let stall_late = dummy_trace(
            "revert_pre_lock_stall_entered",
            "revert_callback",
            tx,
            k1,
            22_000,
        );
        let esc_ok = dummy_trace("reboot_escalation", "escalation_timer", tx, k1, 40_600);
        let esc_fast = dummy_trace("reboot_escalation", "escalation_timer", tx, k1, 13_000);
        let esc_late = dummy_trace("reboot_escalation", "escalation_timer", tx, k1, 52_000);
        let helper_ok = dummy_trace(
            "escalation_helper_failed",
            "escalation_timer",
            tx,
            k1,
            40_600,
        );

        let check = |mode: &str, trace: Vec<E4TraceRecord>| {
            let ver = make_e4_verify_fixture(&seed_a, mode, k1, k2, tx, trace);
            evaluate_e4_escalation_parts(&seed_a.sha256, "msg-a", mode, &trig, &ver)
        };
        assert!(check("timer", vec![stall.clone(), esc_ok.clone()]));
        assert!(!check("timer", vec![stall.clone(), esc_fast]));
        assert!(!check("timer", vec![stall.clone(), esc_late]));
        assert!(!check("timer", vec![stall_late, esc_ok.clone()]));
        assert!(!check("timer", vec![esc_ok.clone()]));
        assert!(check("helper", vec![stall.clone(), helper_ok.clone()]));
        assert!(!check(
            "helper",
            vec![stall.clone(), helper_ok, esc_ok.clone()]
        ));

        // Wrong configured escalation deadline must be rejected.
        let mut bad_deadline =
            make_e4_verify_fixture(&seed_a, "timer", k1, k2, tx, vec![stall, esc_ok]);
        bad_deadline
            .boot1_meta
            .as_mut()
            .unwrap()
            .escalation_deadline_mono_ms = 50_000;
        assert!(!evaluate_e4_escalation_parts(
            &seed_a.sha256,
            "msg-a",
            "timer",
            &trig,
            &bad_deadline
        ));
    }
}
