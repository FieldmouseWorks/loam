//! Milestone 2 Step 2 end-to-end KVM verification suite (`loam test --tier m2-boot`):
//! proves production `loam.boot=<boot_id>` authorization from a persistent writable
//! ext4 `/persist` disk across genuine reboots, single-use `pending_trial`
//! consumption, wrong-`boot_id` rejection (`R3-16`), unconditional boot-time `I7`
//! forward & rollback rejection (`R2-12`), read-only `/run/loam/trust`, symlink
//! `/run/loam/current`, `STATX_MNT_ID_UNIQUE` mount registry, and pre-PID-1
//! mandatory vendor masks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{
    AUTHORIZED_REL_PATH, AuthorizedDeployments, DeploymentSlots, PendingTrial, SEEDS_REL_DIR,
    compute_boot_id,
};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::{
    BOOT_VERIFY_SCHEMA, BootContext, BootMode, BootSelection, BootVerifyResult,
    VerifiedMountRegistry,
};
use loam_core::rpc::{AgentPayload, AgentRequest, decode_base64, encode_base64};
use loam_core::seed::{SeedManifest, TrustExpectation, sign_seed};
use loam_core::state_contract::{
    STATE_CONTRACTS_FORMAT, STATE_SCHEMAS_REL_PATH, StateContractsFile, StateSchemasFile,
    compute_state_digest,
};
use serde::{Deserialize, Serialize};

use crate::appliance::{
    DEFAULT_RPC_TIMEOUT, HostCounters, WarmAppliance, rendered_config_to_rpc_files,
};
use crate::build::{assemble_unsigned_seed, extract_probe_app_contract};
use crate::builder::{EXPECTED_KERNEL_RELEASE, create_unique_subdir, run_qemu_and_parse_json};
use crate::cache::{CACHE_INDEX_FILENAME, CachedConfigEntry};
use crate::initrd::{PackedSingleInitrd, pack_tier3_assets};
use crate::ir::LinkedHost;
use crate::linker::{compile_manifest_file, compile_manifest_str_in_dir, manifest_fixture_dir};
use crate::lock::verify_reader_sha256;
use crate::pinned_fd::{
    PinnedTempScratchFile, dup_inheritable, open_readonly_inode_fd, open_readwrite_inode_fd,
};
use crate::render::{RenderedConfig, RenderedFile, render_config, render_config_erofs};
use crate::resolver::WarmProductSession;
use crate::scratch::{confine_scratch_path, ensure_confined_dir, open_readonly_scratch_file};
use crate::seed_lock::SeedLock;
use crate::tier3::{KEY_ID, ensure_host_signing_key, validate_lock_satisfies_base_packages};
use crate::tier3_probe::{Tier3InitRejectionReport, evaluate_tier3_rejection};

const M2_BOOT_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct M2BootProbeReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    #[serde(default)]
    pub pid1_comm: Option<String>,
    #[serde(default)]
    pub current_target: Option<String>,
    #[serde(default)]
    pub trust_ro: bool,
    #[serde(default)]
    pub persist_rw: bool,
    #[serde(default)]
    pub sysusers_masked: bool,
    #[serde(default)]
    pub pam_user_manager_ok: bool,
    #[serde(default)]
    pub probe_message: Option<String>,
    #[serde(default)]
    pub boot_context: Option<BootContext>,
    #[serde(default)]
    pub boot_verify: Option<BootVerifyResult>,
    #[serde(default)]
    pub authorized: Option<AuthorizedDeployments>,
    #[serde(default)]
    pub mounts: Option<VerifiedMountRegistry>,
    #[serde(default)]
    pub failed_step: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct M2BootCaseOutcome {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct M2BootSuiteReport {
    pub ok: bool,
    pub work_dir: String,
    pub boot_id_a: String,
    pub seed_a_sha256: String,
    pub boot_id_b: String,
    pub seed_b_sha256: String,
    pub boot_id_c: String,
    pub seed_c_sha256: String,
    pub cases: Vec<M2BootCaseOutcome>,
}

struct SignedCandidate {
    manifest: SeedManifest,
    bytes: Vec<u8>,
    sha256: String,
    boot_id: String,
}

struct FormattedPersistDisks {
    happy: PinnedTempScratchFile,
    wrong_boot_id: PinnedTempScratchFile,
    trial: PinnedTempScratchFile,
    i7_forward: PinnedTempScratchFile,
    i7_rollback: PinnedTempScratchFile,
}

struct PreparedM2BootSuite {
    run_dir: PathBuf,
    store_disk: PathBuf,
    tier3_assets: PackedSingleInitrd,
    seed_a: SignedCandidate,
    seed_b: SignedCandidate,
    seed_c: SignedCandidate,
    persist_disks: FormattedPersistDisks,
    wrong_boot_id: String,
    trial_id_b: String,
    expected_msg: String,
}

fn compile_candidate_b(
    manifest_path: &Path,
    linked_a: &LinkedHost,
) -> Result<(LinkedHost, RenderedConfig)> {
    let raw_manifest = std::fs::read_to_string(manifest_path)?;
    let alt_machine_id = if linked_a.machine_id == "fedcba9876543210fedcba9876543210" {
        "0123456789abcdef0123456789abcdef"
    } else {
        "fedcba9876543210fedcba9876543210"
    };
    let manifest_b_src = raw_manifest.replacen(
        &format!("machine_id = \"{}\"", linked_a.machine_id),
        &format!("machine_id = \"{alt_machine_id}\""),
        1,
    );
    ensure!(
        manifest_b_src != raw_manifest,
        "failed to substitute machine_id for candidate B"
    );
    let linked_b = compile_manifest_str_in_dir(
        &manifest_path.display().to_string(),
        &manifest_b_src,
        &manifest_fixture_dir(manifest_path),
    )
    .map_err(|d| anyhow::anyhow!("compiling candidate B: {d:?}"))?;
    let rendered_b = render_config(&linked_b)?;
    Ok((linked_b, rendered_b))
}

#[allow(clippy::too_many_arguments)]
fn sign_m2_boot_candidates(
    linked_a: &LinkedHost,
    rendered_a: &RenderedConfig,
    linked_b: &LinkedHost,
    rendered_b: &RenderedConfig,
    rendered_c: &RenderedConfig,
    prod_a: &crate::resolver::ResolvedProducts,
    cfg_b: &CachedConfigEntry,
    cfg_c: &CachedConfigEntry,
    tier3_assets: &PackedSingleInitrd,
    lock_sha256: &str,
    probe_app: &str,
    app_entry: loam_core::app_ref::AppEntry,
    sk: &[u8; 32],
) -> Result<(SignedCandidate, SignedCandidate, SignedCandidate)> {
    let sign_one = |linked: &LinkedHost, rendered: &RenderedConfig, cfg: &CachedConfigEntry| {
        let unsigned = assemble_unsigned_seed(
            linked,
            rendered,
            &prod_a.base,
            &prod_a.apps,
            cfg,
            &tier3_assets.vmlinuz_sha256,
            &tier3_assets.initrd_sha256,
            lock_sha256,
            probe_app,
            app_entry.clone(),
        );
        let (manifest, bytes, sha256) = sign_seed(unsigned, sk, KEY_ID)?;
        let boot_id = compute_boot_id(&manifest)?;
        Ok::<SignedCandidate, anyhow::Error>(SignedCandidate {
            manifest,
            bytes,
            sha256,
            boot_id,
        })
    };
    let seed_a = sign_one(linked_a, rendered_a, &prod_a.config)?;
    let seed_b = sign_one(linked_b, rendered_b, cfg_b)?;
    let seed_c = sign_one(linked_a, rendered_c, cfg_c)?;
    ensure!(
        seed_a.boot_id != seed_b.boot_id,
        "expected distinct boot_id_b"
    );
    ensure!(
        seed_a.boot_id != seed_c.boot_id,
        "expected distinct boot_id_c"
    );
    Ok((seed_a, seed_b, seed_c))
}

fn prepare_m2_boot_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
) -> Result<PreparedM2BootSuite> {
    let linked_a = compile_manifest_file(manifest_path)
        .map_err(|diags| anyhow::anyhow!("manifest compilation failed: {diags:?}"))?;
    let rendered_a = render_config(&linked_a)?;
    let (probe_app, app_entry, expected_msg) = extract_probe_app_contract(&linked_a, &rendered_a)?;

    let (lock, lock_sha256, lock_dir) = SeedLock::from_file(lock_path)?;
    validate_lock_satisfies_base_packages(&linked_a, &lock)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified = lock.verify_cache(&cache_dir, &lock_dir)?;
    let vendor_baseline = linked_a.vendor_units_baseline.clone();
    let (sk, pk) = ensure_host_signing_key(scratch_dir)?;

    let (linked_b, rendered_b) = compile_candidate_b(manifest_path, &linked_a)?;
    let rendered_c = build_rollback_unsafe_rendered_config(&rendered_a)?;

    let warm_dir = ensure_confined_dir(&scratch_dir.join("warm-store"))?;
    let store_disk = warm_dir.join("seed-store.ext4");
    let cache_index_path = warm_dir.join(CACHE_INDEX_FILENAME);
    let run_dir = create_unique_subdir(scratch_dir, "m2-boot")?;

    let mut host_counters = HostCounters::default();
    let mut sess = WarmProductSession::start(
        scratch_dir,
        tmpdir,
        &run_dir,
        store_disk.clone(),
        Some(cache_index_path),
        &lock,
        &verified,
        &vendor_baseline,
        &pk,
        &mut host_counters,
    )?;

    let prod_a = sess.resolve_products(
        &mut host_counters,
        &linked_a,
        &rendered_a,
        &lock,
        &vendor_baseline,
        &probe_app,
        &app_entry,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    let cfg_b = ingest_rendered_config(sess.appliance_mut()?, &rendered_b)?;
    let cfg_c = ingest_rendered_config(sess.appliance_mut()?, &rendered_c)?;

    let tier3_assets = pack_tier3_assets(
        &verified.arch,
        &sess.loam_init,
        &pk,
        &TrustExpectation {
            host: linked_a.host_name.clone(),
            target: linked_a.target.clone(),
        },
        &prod_a.base.finalize.tier3_modules,
        Some((
            crate::tier3_probe::TIER3_PROBE_SCRIPT.as_bytes(),
            &lock.rustup_offline_fixture.toolchain,
        )),
        &run_dir.join("boot-tier3"),
    )?;

    let (seed_a, seed_b, seed_c) = sign_m2_boot_candidates(
        &linked_a,
        &rendered_a,
        &linked_b,
        &rendered_b,
        &rendered_c,
        &prod_a,
        &cfg_b,
        &cfg_c,
        &tier3_assets,
        &lock_sha256,
        &probe_app,
        app_entry,
        &sk,
    )?;

    let trial_id_b = "b1b2b3b4b5b6b7b8b9b0b1b2b3b4b5b6".to_string();
    let trial_id_c = "c1c2c3c4c5c6c7c8c9c0c1c2c3c4c5c6".to_string();
    let wrong_boot_id = format!("sha256:{}", "0".repeat(64));

    let persist_disks = format_all_persist_disks(
        sess.appliance_mut()?,
        &run_dir,
        &seed_a,
        &seed_b,
        &seed_c,
        &wrong_boot_id,
        &trial_id_b,
        &trial_id_c,
    )?;

    // Quiesce warm builder cleanly BEFORE mounting seed-store.ext4 read-only in Tier 3 guests.
    sess.quiesce_and_commit(&sk)?;

    Ok(PreparedM2BootSuite {
        run_dir,
        store_disk,
        tier3_assets,
        seed_a,
        seed_b,
        seed_c,
        persist_disks,
        wrong_boot_id,
        trial_id_b,
        expected_msg,
    })
}

pub fn run_m2_boot_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M2BootSuiteReport> {
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let prep = prepare_m2_boot_suite(manifest_path, lock_path, &scratch_dir, &tmpdir)?;

    let store_ro = open_readonly_scratch_file(&prep.store_disk)?;
    let cases = execute_m2_boot_cases(
        &prep.tier3_assets,
        &store_ro,
        &prep.persist_disks,
        &prep.seed_a,
        &prep.seed_b,
        &prep.seed_c,
        &prep.wrong_boot_id,
        &prep.trial_id_b,
        &prep.expected_msg,
        &tmpdir,
    )?;

    drop(prep.persist_disks);
    let ok = cases.iter().all(|c| c.passed);
    Ok(M2BootSuiteReport {
        ok,
        work_dir: prep.run_dir.display().to_string(),
        boot_id_a: prep.seed_a.boot_id,
        seed_a_sha256: prep.seed_a.sha256,
        boot_id_b: prep.seed_b.boot_id,
        seed_b_sha256: prep.seed_b.sha256,
        boot_id_c: prep.seed_c.boot_id,
        seed_c_sha256: prep.seed_c.sha256,
        cases,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_m2_boot_cases(
    tier3_assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_disks: &FormattedPersistDisks,
    seed_a: &SignedCandidate,
    seed_b: &SignedCandidate,
    seed_c: &SignedCandidate,
    wrong_boot_id: &str,
    trial_id_b: &str,
    expected_msg: &str,
    tmpdir: &Path,
) -> Result<Vec<M2BootCaseOutcome>> {
    let mut cases = Vec::new();
    cases.extend(run_happy_and_wrong_boot_id_cases(
        tier3_assets,
        store_ro,
        persist_disks,
        seed_a,
        wrong_boot_id,
        expected_msg,
        tmpdir,
    )?);
    cases.extend(run_pending_trial_cases(
        tier3_assets,
        store_ro,
        persist_disks,
        seed_a,
        seed_b,
        trial_id_b,
        expected_msg,
        tmpdir,
    )?);
    cases.extend(run_boot_i7_and_cmdline_cases(
        tier3_assets,
        store_ro,
        persist_disks,
        seed_a,
        seed_c,
        tmpdir,
    )?);
    Ok(cases)
}

fn run_happy_and_wrong_boot_id_cases(
    tier3_assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_disks: &FormattedPersistDisks,
    seed_a: &SignedCandidate,
    wrong_boot_id: &str,
    expected_msg: &str,
    tmpdir: &Path,
) -> Result<Vec<M2BootCaseOutcome>> {
    // Production command line: `loam.boot=<boot_id>` with NO `loam.mode=` (S7).
    let rep1: M2BootProbeReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.happy,
        &format!("loam.boot={} loam.m2_boot_probe=1", seed_a.boot_id),
        tmpdir,
    )?;
    let case1_ok = validate_happy_boot_probe(
        &rep1,
        seed_a,
        BootSelection::Confirmed,
        None,
        1,
        expected_msg,
    );
    let rep2: Tier3InitRejectionReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.wrong_boot_id,
        &format!("loam.boot={wrong_boot_id}"),
        tmpdir,
    )?;
    Ok(vec![
        M2BootCaseOutcome {
            name: "m2-boot-confirmed-happy".into(),
            passed: case1_ok,
            detail: format!(
                "ok={} selection={:?} trust_ro={} persist_rw={} sysusers_masked={} mounts={} step={:?} err={:?}",
                rep1.ok,
                rep1.boot_context.as_ref().map(|c| c.boot_selection),
                rep1.trust_ro,
                rep1.persist_rw,
                rep1.sysusers_masked,
                rep1.mounts.as_ref().map_or(0, |m| m.mounts.len()),
                rep1.failed_step,
                rep1.error
            ),
        },
        M2BootCaseOutcome {
            name: "m2-boot-wrong-boot-id-rejected".into(),
            passed: evaluate_tier3_rejection(&rep2, "verify_boot_id", "boot_id_mismatch"),
            detail: format!("phase={:?} kind={:?}", rep2.failed_phase, rep2.error_kind),
        },
    ])
}

#[allow(clippy::too_many_arguments)]
fn run_pending_trial_cases(
    tier3_assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_disks: &FormattedPersistDisks,
    seed_a: &SignedCandidate,
    seed_b: &SignedCandidate,
    trial_id_b: &str,
    expected_msg: &str,
    tmpdir: &Path,
) -> Result<Vec<M2BootCaseOutcome>> {
    let rep3a: M2BootProbeReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.trial,
        &format!("loam.boot={} loam.m2_boot_probe=1", seed_b.boot_id),
        tmpdir,
    )?;
    let case3a_ok = validate_happy_boot_probe(
        &rep3a,
        seed_b,
        BootSelection::PendingTrial,
        Some(trial_id_b),
        2,
        expected_msg,
    ) && rep3a
        .authorized
        .as_ref()
        .is_some_and(|a| a.pending_trial.is_none());
    let boot1_kboot = rep3a
        .boot_context
        .as_ref()
        .map(|c| c.kernel_boot_id.clone());

    let rep3b: Tier3InitRejectionReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.trial,
        &format!("loam.boot={}", seed_b.boot_id),
        tmpdir,
    )?;

    let rep3c: M2BootProbeReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.trial,
        &format!("loam.boot={} loam.m2_boot_probe=1", seed_a.boot_id),
        tmpdir,
    )?;
    let boot3_kboot = rep3c
        .boot_context
        .as_ref()
        .map(|c| c.kernel_boot_id.clone());
    let case3c_ok = validate_happy_boot_probe(
        &rep3c,
        seed_a,
        BootSelection::Confirmed,
        None,
        2,
        expected_msg,
    ) && boot1_kboot.is_some()
        && boot3_kboot.is_some()
        && boot1_kboot != boot3_kboot;

    Ok(vec![
        M2BootCaseOutcome {
            name: "m2-boot-pending-trial-consumed".into(),
            passed: case3a_ok,
            detail: format!(
                "ok={} selection={:?} consumed={:?} pending_after={:?} step={:?} err={:?}",
                rep3a.ok,
                rep3a.boot_context.as_ref().map(|c| c.boot_selection),
                rep3a
                    .boot_context
                    .as_ref()
                    .and_then(|c| c.consumed_trial_id.as_deref()),
                rep3a
                    .authorized
                    .as_ref()
                    .and_then(|a| a.pending_trial.as_ref()),
                rep3a.failed_step,
                rep3a.error
            ),
        },
        M2BootCaseOutcome {
            name: "m2-boot-consumed-trial-reentry-rejected".into(),
            passed: evaluate_tier3_rejection(&rep3b, "resolve_boot_id", "boot_id_not_authorized"),
            detail: format!("phase={:?} kind={:?}", rep3b.failed_phase, rep3b.error_kind),
        },
        M2BootCaseOutcome {
            name: "m2-boot-confirmed-fallback-after-consumed-trial".into(),
            passed: case3c_ok,
            detail: format!(
                "ok={} distinct_kernel_boot_id={} step={:?} err={:?}",
                rep3c.ok,
                boot1_kboot != boot3_kboot,
                rep3c.failed_step,
                rep3c.error
            ),
        },
    ])
}

fn run_boot_i7_and_cmdline_cases(
    tier3_assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_disks: &FormattedPersistDisks,
    seed_a: &SignedCandidate,
    seed_c: &SignedCandidate,
    tmpdir: &Path,
) -> Result<Vec<M2BootCaseOutcome>> {
    let rep4: Tier3InitRejectionReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.i7_forward,
        &format!("loam.boot={}", seed_a.boot_id),
        tmpdir,
    )?;
    let rep5a: Tier3InitRejectionReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.i7_rollback,
        &format!("loam.boot={}", seed_c.boot_id),
        tmpdir,
    )?;
    let rep5b: Tier3InitRejectionReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.i7_rollback,
        &format!("loam.boot={}", seed_c.boot_id),
        tmpdir,
    )?;
    let rep6: Tier3InitRejectionReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        &persist_disks.happy,
        &format!("loam.boot={} loam.seed={}", seed_a.boot_id, seed_a.sha256),
        tmpdir,
    )?;
    Ok(vec![
        M2BootCaseOutcome {
            name: "m2-boot-i7-confirmed-forward-rejected".into(),
            passed: evaluate_tier3_rejection(
                &rep4,
                "verify_state_contracts",
                "state_contract_violation",
            ),
            detail: format!("phase={:?} kind={:?}", rep4.failed_phase, rep4.error_kind),
        },
        M2BootCaseOutcome {
            name: "m2-boot-i7-trial-rollback-rejected".into(),
            passed: evaluate_tier3_rejection(
                &rep5a,
                "verify_state_contracts",
                "state_contract_violation",
            ),
            detail: format!("phase={:?} kind={:?}", rep5a.failed_phase, rep5a.error_kind),
        },
        M2BootCaseOutcome {
            name: "m2-boot-i7-failed-trial-consumed".into(),
            passed: evaluate_tier3_rejection(&rep5b, "resolve_boot_id", "boot_id_not_authorized"),
            detail: format!("phase={:?} kind={:?}", rep5b.failed_phase, rep5b.error_kind),
        },
        M2BootCaseOutcome {
            name: "m2-boot-conflicting-cmdline-rejected".into(),
            passed: evaluate_tier3_rejection(&rep6, "parse_cmdline", "conflicting_boot_selector"),
            detail: format!("phase={:?} kind={:?}", rep6.failed_phase, rep6.error_kind),
        },
    ])
}

fn validate_happy_boot_probe(
    rep: &M2BootProbeReport,
    expected_seed: &SignedCandidate,
    expected_selection: BootSelection,
    expected_trial_id: Option<&str>,
    expected_revision: u64,
    expected_message: &str,
) -> bool {
    let Some(ctx) = rep.boot_context.as_ref() else {
        return false;
    };
    let Some(bv) = rep.boot_verify.as_ref() else {
        return false;
    };
    let Some(auth) = rep.authorized.as_ref() else {
        return false;
    };
    let Some(mounts) = rep.mounts.as_ref() else {
        return false;
    };

    let boot_verify_ok = bv.schema == BOOT_VERIFY_SCHEMA
        && bv.ok
        && bv.error.is_none()
        && bv.kernel_boot_id == ctx.kernel_boot_id
        && bv.boot_id == expected_seed.boot_id
        && bv.booted_seed_sha256 == expected_seed.sha256;

    let unique_ids: BTreeSet<u64> = mounts.mounts.values().map(|m| m.mnt_id_unique).collect();
    let mounts_ok = mounts.mounts.len() == 3
        && unique_ids.len() == 3
        && unique_ids.iter().all(|&id| id > 0)
        && mounts.kernel_boot_id == ctx.kernel_boot_id
        && mounts.mounts.get("/usr").is_some_and(|m| {
            m.kind == "base"
                && m.erofs_verity_digest == expected_seed.manifest.products.base.erofs_verity_digest
        });

    rep.ok
        && rep.kernel_release == EXPECTED_KERNEL_RELEASE
        && rep.pid1_comm.as_deref() == Some("systemd")
        && rep.current_target.as_deref()
            == Some(format!("/run/loam/generations/{}", expected_seed.sha256).as_str())
        && rep.trust_ro
        && rep.persist_rw
        && rep.sysusers_masked
        && rep.pam_user_manager_ok
        && boot_verify_ok
        && rep.probe_message.as_deref() == Some(expected_message)
        && ctx.boot_mode == BootMode::Boot
        && ctx.boot_selection == expected_selection
        && ctx.boot_id == expected_seed.boot_id
        && ctx.booted_seed_sha256 == expected_seed.sha256
        && ctx.consumed_trial_id.as_deref() == expected_trial_id
        && ctx.persist_root.as_deref() == Some("/persist")
        && auth.revision == expected_revision
        && mounts_ok
}

fn build_rollback_unsafe_rendered_config(base_rendered: &RenderedConfig) -> Result<RenderedConfig> {
    let mut cfg = base_rendered.clone();
    let dev_sc = cfg
        .state_contracts
        .get_mut("/home/dev")
        .context("missing /home/dev state contract")?;
    dev_sc.reads.insert(2);
    dev_sc.may_write.clear();
    dev_sc.may_write.insert(2);

    let contracts_bytes = to_jcs_bytes(&StateContractsFile {
        format: STATE_CONTRACTS_FORMAT,
        contracts: cfg.state_contracts.clone(),
    })?;
    let accounts_bytes = cfg
        .files
        .get("accounts.json")
        .context("missing accounts.json in rendered config")?
        .content
        .clone();
    cfg.files.insert(
        "state-contracts.json".to_string(),
        RenderedFile {
            mode: 0o644,
            content: contracts_bytes.clone(),
        },
    );
    cfg.state_digest = compute_state_digest(&accounts_bytes, &contracts_bytes)?;
    let (_erofs, erofs_digest) = render_config_erofs(&cfg.files)?;
    cfg.config_erofs_verity_digest = erofs_digest;
    Ok(cfg)
}

fn ingest_rendered_config(
    appliance: &mut WarmAppliance,
    rendered: &RenderedConfig,
) -> Result<CachedConfigEntry> {
    let files = rendered_config_to_rpc_files(rendered);
    let (payload, _, _) =
        appliance.call_ok(&AgentRequest::IngestConfig { files }, DEFAULT_RPC_TIMEOUT)?;
    let AgentPayload::ConfigIngested {
        config_erofs_verity_digest,
        ..
    } = payload
    else {
        bail!("unexpected IngestConfig payload: {payload:?}");
    };
    ensure!(
        config_erofs_verity_digest == rendered.config_erofs_verity_digest,
        "ingested config digest '{}' != local rendered '{}'",
        config_erofs_verity_digest,
        rendered.config_erofs_verity_digest
    );
    Ok(CachedConfigEntry {
        config_erofs_verity_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn format_all_persist_disks(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    seed_a: &SignedCandidate,
    seed_b: &SignedCandidate,
    seed_c: &SignedCandidate,
    wrong_boot_id: &str,
    trial_id_b: &str,
    trial_id_c: &str,
) -> Result<FormattedPersistDisks> {
    let base_auth = AuthorizedDeployments {
        format: 1,
        revision: 1,
        host: seed_a.manifest.host.clone(),
        target: seed_a.manifest.target.clone(),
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
    };

    let happy = build_persist_disk(appliance, run_dir, &base_auth, &[seed_a], None)?;

    let mut wrong_auth = base_auth.clone();
    wrong_auth.deployments.insert(
        wrong_boot_id.to_string(),
        DeploymentSlots {
            current_confirmed: seed_a.sha256.clone(),
            previous_confirmed: None,
            pinned_fallback: None,
            confirmed_tx: None,
        },
    );
    let wrong_boot_id_disk = build_persist_disk(appliance, run_dir, &wrong_auth, &[seed_a], None)?;

    let mut trial_auth = base_auth.clone();
    trial_auth.pending_trial = Some(PendingTrial {
        boot_id: seed_b.boot_id.clone(),
        seed_sha256: seed_b.sha256.clone(),
        trial_id: trial_id_b.to_string(),
    });
    let trial = build_persist_disk(appliance, run_dir, &trial_auth, &[seed_a, seed_b], None)?;

    let bad_schemas = StateSchemasFile {
        format: 1,
        schemas: BTreeMap::from([("/home/dev".to_string(), 99)]),
    };
    let i7_forward = build_persist_disk(
        appliance,
        run_dir,
        &base_auth,
        &[seed_a],
        Some(&bad_schemas),
    )?;

    let mut rollback_auth = base_auth;
    rollback_auth.pending_trial = Some(PendingTrial {
        boot_id: seed_c.boot_id.clone(),
        seed_sha256: seed_c.sha256.clone(),
        trial_id: trial_id_c.to_string(),
    });
    let i7_rollback =
        build_persist_disk(appliance, run_dir, &rollback_auth, &[seed_a, seed_c], None)?;

    Ok(FormattedPersistDisks {
        happy,
        wrong_boot_id: wrong_boot_id_disk,
        trial,
        i7_forward,
        i7_rollback,
    })
}

fn build_persist_disk(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth: &AuthorizedDeployments,
    seeds: &[&SignedCandidate],
    schemas: Option<&StateSchemasFile>,
) -> Result<PinnedTempScratchFile> {
    let mut files_b64 = BTreeMap::new();
    files_b64.insert(
        AUTHORIZED_REL_PATH.to_string(),
        encode_base64(&auth.to_canonical_bytes()?),
    );
    for s in seeds {
        files_b64.insert(
            format!("{SEEDS_REL_DIR}/{}.json", s.sha256),
            encode_base64(&s.bytes),
        );
    }
    if let Some(sc) = schemas {
        files_b64.insert(
            STATE_SCHEMAS_REL_PATH.to_string(),
            encode_base64(&to_jcs_bytes(sc)?),
        );
    }
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::FormatPersistDisk {
            size_mib: 16,
            files_b64,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::PersistDiskFormatted { ext4_zstd_b64, .. } = payload else {
        bail!("unexpected FormatPersistDisk payload: {payload:?}");
    };
    let compressed = decode_base64(&ext4_zstd_b64)?;
    let raw_ext4 = zstd::stream::decode_all(compressed.as_slice())
        .context("decompressing persist.ext4 from builder")?;
    PinnedTempScratchFile::create_from_bytes(&raw_ext4, run_dir, "persist-ext4")
}

fn open_verified_inheritable_fd(path: &Path, expected: &str, label: &str) -> Result<OwnedFd> {
    let mut file = open_readonly_scratch_file(path)
        .with_context(|| format!("opening pinned {label} '{}'", path.display()))?;
    verify_reader_sha256(&mut file, label, expected)?;
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("rewinding pinned {label}"))?;
    dup_inheritable(&file)
}

fn run_m2_boot_guest<T: for<'de> Deserialize<'de>>(
    assets: &PackedSingleInitrd,
    store_ro: &File,
    persist_rw: &PinnedTempScratchFile,
    append_extra: &str,
    tmpdir: &Path,
) -> Result<T> {
    // Pin and hash vmlinuz + initrd descriptors, then pass those exact inherited
    // inodes to QEMU via /proc/self/fd/<fd> with zero pathname reopen (S10).
    let vmlinuz_fd =
        open_verified_inheritable_fd(&assets.vmlinuz_path, &assets.vmlinuz_sha256, "vmlinuz")?;
    let initrd_fd =
        open_verified_inheritable_fd(&assets.initrd_path, &assets.initrd_sha256, "initrd")?;

    let store_fd = dup_inheritable(store_ro)?;
    let persist_rw_file = open_readwrite_inode_fd(persist_rw.file()?)?;
    let persist_rw_fd = dup_inheritable(&persist_rw_file)?;
    let persist_ro_file = open_readonly_inode_fd(persist_rw.file()?)?;
    let persist_ro_fd = dup_inheritable(&persist_ro_file)?;

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-smp",
            "2",
            "-m",
            "1024",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
            &format!("/proc/self/fd/{}", vmlinuz_fd.as_raw_fd()),
            "-initrd",
            &format!("/proc/self/fd/{}", initrd_fd.as_raw_fd()),
            "-append",
            &format!("console=ttyS0 panic=-1 quiet {append_extra}"),
            "-add-fd",
            &format!("fd={},set=1", store_fd.as_raw_fd()),
            "-drive",
            "file=/dev/fdset/1,format=raw,if=virtio,readonly=on",
            "-add-fd",
            &format!("fd={},set=2", persist_rw_fd.as_raw_fd()),
            "-add-fd",
            &format!("fd={},set=2", persist_ro_fd.as_raw_fd()),
            "-drive",
            "file=/dev/fdset/2,format=raw,if=virtio,cache=writethrough",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let res = run_qemu_and_parse_json(cmd, M2_BOOT_TIMEOUT);
    drop((
        vmlinuz_fd,
        initrd_fd,
        store_fd,
        persist_rw_fd,
        persist_rw_file,
        persist_ro_fd,
        persist_ro_file,
    ));
    res
}
