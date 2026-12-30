//! M2 Step 4 live-switch KVM smoke test helper (`loam test --tier m2-boot`):
//! builds a same-`boot_id` live-config candidate D (`seed_d`) and proves real
//! end-to-end `loam-switch status`, `switch` (< 5s), overlapping `exit 4`,
//! `abort` + idempotent repeat `abort`, `switch` + `confirm`, `no-deploy`,
//! `user@1001.service` continuity, and genuine reboot persistence into Gen D
//! from durable `/persist/var/lib/loam/deployments/authorized.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{
    AUTHORIZED_REL_PATH, AuthorizedDeployments, DeploymentSlots, SEEDS_REL_DIR,
};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::BootSelection;
use loam_core::rpc::{AgentPayload, AgentRequest, decode_base64, encode_base64};
use loam_core::state_contract::{
    STATE_CONTRACTS_FORMAT, STATE_SCHEMAS_REL_PATH, StateContractsFile, StateSchemasFile,
    compute_state_digest,
};
use serde::{Deserialize, Serialize};

use crate::appliance::{DEFAULT_RPC_TIMEOUT, WarmAppliance};
use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::initrd::PackedSingleInitrd;
use crate::ir::LinkedHost;
use crate::linker::{compile_manifest_str_in_dir, manifest_fixture_dir};
use crate::m2_boot::{
    M2BootCaseOutcome, M2BootProbeReport, SignedCandidate, run_m2_boot_guest,
    validate_happy_boot_probe,
};
use crate::pinned_fd::PinnedTempScratchFile;
use crate::render::{RenderedConfig, RenderedFile, render_config, render_config_erofs};

pub(crate) const LIVE_SWITCH_GEN_B_MESSAGE: &str = "hello from live-switch gen B";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct M2SwitchSmokeReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    #[serde(default)]
    pub pid1_comm: Option<String>,
    #[serde(default)]
    pub kernel_boot_id: Option<String>,
    #[serde(default)]
    pub tx1: Option<String>,
    #[serde(default)]
    pub tx2: Option<String>,
    #[serde(default)]
    pub activation1_ms: Option<u64>,
    #[serde(default)]
    pub activation2_ms: Option<u64>,
    #[serde(default)]
    pub overlapping_exit_code: Option<i32>,
    #[serde(default)]
    pub current_target: Option<String>,
    #[serde(default)]
    pub msg_initial: Option<String>,
    #[serde(default)]
    pub msg_switch1: Option<String>,
    #[serde(default)]
    pub msg_after_abort: Option<String>,
    #[serde(default)]
    pub msg_switch2: Option<String>,
    #[serde(default)]
    pub user_manager_ok: bool,
    #[serde(default)]
    pub user_reexec_initial_rebound: bool,
    #[serde(default)]
    pub user_reexec_unchanged_stable: bool,
    #[serde(default)]
    pub user_pid: Option<u32>,
    #[serde(default)]
    pub user_sock_ino_before: Option<String>,
    #[serde(default)]
    pub user_sock_ino_after: Option<String>,
    #[serde(default)]
    pub authorized: Option<AuthorizedDeployments>,
    #[serde(default)]
    pub failed_step: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

pub(crate) fn build_rollback_unsafe_rendered_config(
    base_rendered: &RenderedConfig,
) -> Result<RenderedConfig> {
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

/// Compiles a same-`boot_id` live-config candidate D by changing only the
/// `m1-probe` service message (leaving base, apps, boot-critical files, and
/// state contracts identical).
pub(crate) fn compile_live_candidate_d(
    manifest_path: &Path,
    expected_msg_a: &str,
) -> Result<(LinkedHost, RenderedConfig)> {
    let raw_manifest = std::fs::read_to_string(manifest_path)?;
    let manifest_d_src = raw_manifest.replacen(
        &format!("message = \"{expected_msg_a}\""),
        &format!("message = \"{LIVE_SWITCH_GEN_B_MESSAGE}\""),
        1,
    );
    ensure!(
        manifest_d_src != raw_manifest,
        "failed to substitute m1-probe message for live-switch candidate D"
    );
    let linked_d = compile_manifest_str_in_dir(
        &manifest_path.display().to_string(),
        &manifest_d_src,
        &manifest_fixture_dir(manifest_path),
    )
    .map_err(|d| anyhow::anyhow!("compiling live candidate D: {d:?}"))?;
    let rendered_d = render_config(&linked_d)?;
    Ok((linked_d, rendered_d))
}

pub(crate) fn build_persist_disk_with_extra(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth: &AuthorizedDeployments,
    seeds: &[&SignedCandidate],
    schemas: Option<&StateSchemasFile>,
    extra_files_b64: &BTreeMap<String, String>,
    label: &str,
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
    for (k, v) in extra_files_b64 {
        files_b64.insert(k.clone(), v.clone());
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
    PinnedTempScratchFile::create_from_bytes(&raw_ext4, run_dir, label)
}

/// Formats the writable persistent ext4 disk for the M2 Step 4 live-switch
/// smoke test, containing Gen A confirmed in `authorized.json` plus staged
/// `cand-d.json` and `cand-d-message.txt` under `var/lib/loam/staging/`.
pub(crate) fn build_live_switch_persist_disk(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    seed_a: &SignedCandidate,
    seed_d: &SignedCandidate,
) -> Result<PinnedTempScratchFile> {
    let auth = AuthorizedDeployments {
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

    let extra = BTreeMap::from([
        (
            "var/lib/loam/staging/cand-d.json".to_string(),
            encode_base64(&seed_d.bytes),
        ),
        (
            "var/lib/loam/staging/cand-d-message.txt".to_string(),
            encode_base64(LIVE_SWITCH_GEN_B_MESSAGE.as_bytes()),
        ),
    ]);
    build_persist_disk_with_extra(
        appliance,
        run_dir,
        &auth,
        &[seed_a],
        None,
        &extra,
        "persist-live-switch",
    )
}

/// Runs Boot 1 (live switch -> overlap exit 4 -> abort -> repeat abort ->
/// switch -> confirm -> no-deploy) and Boot 2 (genuine reboot into Gen D on
/// the same persistent ext4 disk).
pub(crate) fn run_live_switch_smoke_cases(
    tier3_assets: &PackedSingleInitrd,
    store_ro: &File,
    live_switch_disk: &PinnedTempScratchFile,
    seed_a: &SignedCandidate,
    seed_d: &SignedCandidate,
    expected_msg_a: &str,
    tmpdir: &Path,
) -> Result<Vec<M2BootCaseOutcome>> {
    let rep1: M2SwitchSmokeReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        live_switch_disk,
        &format!("loam.boot={} loam.m2_switch_smoke=1", seed_a.boot_id),
        tmpdir,
    )?;

    let boot1_auth_ok = rep1.authorized.as_ref().is_some_and(|a| {
        a.revision == 2
            && a.deployments.get(&seed_a.boot_id).is_some_and(|s| {
                s.current_confirmed == seed_d.sha256
                    && s.previous_confirmed.as_deref() == Some(seed_a.sha256.as_str())
            })
    });
    let smoke_ok = rep1.ok
        && rep1.kernel_release == EXPECTED_KERNEL_RELEASE
        && rep1.pid1_comm.as_deref() == Some("systemd")
        && rep1.tx1.is_some()
        && rep1.tx2.is_some()
        && rep1.tx1 != rep1.tx2
        && rep1.activation1_ms.is_some_and(|ms| ms < 5_000)
        && rep1.activation2_ms.is_some_and(|ms| ms < 5_000)
        && rep1.overlapping_exit_code == Some(4)
        && rep1.current_target.as_deref()
            == Some(format!("/run/loam/generations/{}", seed_d.sha256).as_str())
        && rep1.msg_initial.as_deref() == Some(expected_msg_a)
        && rep1.msg_switch1.as_deref() == Some(LIVE_SWITCH_GEN_B_MESSAGE)
        && rep1.msg_after_abort.as_deref() == Some(expected_msg_a)
        && rep1.msg_switch2.as_deref() == Some(LIVE_SWITCH_GEN_B_MESSAGE)
        && rep1.user_manager_ok
        && rep1.user_reexec_initial_rebound
        && rep1.user_reexec_unchanged_stable
        && rep1.user_pid.is_some_and(|p| p > 0)
        && rep1.user_sock_ino_before.is_some()
        && rep1.user_sock_ino_after.is_some()
        && rep1.user_sock_ino_before != rep1.user_sock_ino_after
        && boot1_auth_ok;

    // Boot 2: genuine reboot on the SAME persistent ext4 disk with same loam.boot=<boot_id_a>!
    let rep2: M2BootProbeReport = run_m2_boot_guest(
        tier3_assets,
        store_ro,
        live_switch_disk,
        &format!("loam.boot={} loam.m2_boot_probe=1", seed_a.boot_id),
        tmpdir,
    )?;
    let boot2_kboot = rep2
        .boot_context
        .as_ref()
        .map(|c| c.kernel_boot_id.as_str());
    let reboot_ok = validate_happy_boot_probe(
        &rep2,
        seed_d,
        BootSelection::Confirmed,
        None,
        2,
        LIVE_SWITCH_GEN_B_MESSAGE,
    ) && rep1.kernel_boot_id.as_deref().is_some()
        && boot2_kboot.is_some()
        && rep1.kernel_boot_id.as_deref() != boot2_kboot;

    Ok(vec![
        M2BootCaseOutcome {
            name: "m2-live-switch-abort-confirm-smoke".into(),
            passed: smoke_ok,
            detail: format!(
                "ok={} act1_ms={:?} act2_ms={:?} overlap_rc={:?} user_ok={} reexec_rebound={} reexec_stable={} step={:?} err={:?}",
                rep1.ok,
                rep1.activation1_ms,
                rep1.activation2_ms,
                rep1.overlapping_exit_code,
                rep1.user_manager_ok,
                rep1.user_reexec_initial_rebound,
                rep1.user_reexec_unchanged_stable,
                rep1.failed_step,
                rep1.error
            ),
        },
        M2BootCaseOutcome {
            name: "m2-live-switch-reboot-persisted".into(),
            passed: reboot_ok,
            detail: format!(
                "ok={} distinct_kboot={} booted_seed={} rev={:?} msg={:?} step={:?} err={:?}",
                rep2.ok,
                rep1.kernel_boot_id.as_deref() != boot2_kboot,
                rep2.boot_context
                    .as_ref()
                    .map_or("", |c| c.booted_seed_sha256.as_str()),
                rep2.authorized.as_ref().map(|a| a.revision),
                rep2.probe_message,
                rep2.failed_step,
                rep2.error
            ),
        },
    ])
}
