//! Shared unit constructors, config mutation helpers, and isolated writable
//! `/persist` ext4 disk builders for Milestone 2 (`loam test --tier m2`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::{AuthorizedDeployments, DeploymentSlots, PendingTrial};
use loam_core::etc_reconcile::{ETC_MANIFEST_SCHEMA, EtcManifest, EtcManifestEntry};
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::encode_base64;
use loam_core::seed::sha256_hex;
use loam_core::state_contract::{
    STATE_CONTRACTS_FORMAT, StateContractsFile, StateSchemasFile, compute_state_digest,
};
use loam_core::units_manifest::{
    ManagedRestartPolicy, ManagedServiceType, ManagedUnitEntry, ManagedUnitExec, ManagedUnitKind,
    UNITS_MANIFEST_SCHEMA, UnitsManifest, validate_units_manifest,
};
use loam_core::vendor_units::VendorUnitsIndex;

use crate::appliance::WarmAppliance;
use crate::ir::LinkedHost;
use crate::linker::{compile_manifest_str_in_dir, manifest_fixture_dir};
use crate::m2_boot::SignedCandidate;
use crate::m2_seeds::{
    AllM2Seeds, M2_E1_APPS_C_REV, M2_E5A_MSG, M2_GEN_B_MSG, M2_TRIAL_ID, M2_WRONG_BOOT_ID,
    M2PersistDisks,
};
use crate::m2_switch_smoke::build_persist_disk_with_extra;
use crate::pinned_fd::PinnedTempScratchFile;
use crate::render::{RenderedConfig, RenderedFile, render_config, render_config_erofs};
use crate::seed_lock::SeedLock;
use crate::tier3::validate_lock_satisfies_base_packages;

pub(crate) fn format_all_m2_disks(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    all: &AllM2Seeds,
) -> Result<M2PersistDisks> {
    let auth_a = single_confirmed_auth(&all.seed_a);
    let (e1, e2_core, e2_prepub, e2_hard_reset, e2_trial) =
        format_e1_e2_disks(appliance, run_dir, &auth_a, all)?;
    let (e3, e4_fence, e4_timer, e4_helper) = format_e3_e4_disks(appliance, run_dir, &auth_a, all)?;
    let (e5, e6, e7_live, e7c_boot) = format_e5_e7_disks(appliance, run_dir, &auth_a, all)?;
    let (e8_live, e8_wrong_boot_id, e8_boot_i7_confirmed, e8_boot_i7_trial, e8_prod_probe_reject) =
        format_e8_disks(appliance, run_dir, &auth_a, all)?;

    Ok(M2PersistDisks {
        e1,
        e2_core,
        e2_prepub,
        e2_hard_reset,
        e2_trial,
        e3,
        e4_fence,
        e4_timer,
        e4_helper,
        e5,
        e6,
        e7_live,
        e7c_boot,
        e8_live,
        e8_wrong_boot_id,
        e8_boot_i7_confirmed,
        e8_boot_i7_trial,
        e8_prod_probe_reject,
    })
}

fn format_e1_e2_disks(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth_a: &AuthorizedDeployments,
    all: &AllM2Seeds,
) -> Result<(
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
)> {
    let e1 = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("cand-c.json", &all.seed_c.bytes),
            ("cand-c-ev.json", &all.seed_c_ev.bytes),
            ("msg-b.txt", M2_GEN_B_MSG.as_bytes()),
        ],
        "m2-e1",
    )?;
    let e2_core = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("cand-c.json", &all.seed_c.bytes),
            ("msg-b.txt", M2_GEN_B_MSG.as_bytes()),
        ],
        "m2-e2-core",
    )?;
    let e2_prepub = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[("cand-b.json", &all.seed_b.bytes)],
        "m2-e2-prepub",
    )?;
    let e2_hard_reset = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("msg-b.txt", M2_GEN_B_MSG.as_bytes()),
        ],
        "m2-e2-hard-reset",
    )?;
    let mut trial_auth = auth_a.clone();
    trial_auth.pending_trial = Some(PendingTrial {
        boot_id: all.seed_trial_b.boot_id.clone(),
        seed_sha256: all.seed_trial_b.sha256.clone(),
        trial_id: M2_TRIAL_ID.to_string(),
    });
    let e2_trial = mk_disk(
        appliance,
        run_dir,
        &trial_auth,
        &[&all.seed_a, &all.seed_trial_b],
        None,
        &[("cand-b.json", &all.seed_b.bytes)],
        "m2-e2-trial",
    )?;
    Ok((e1, e2_core, e2_prepub, e2_hard_reset, e2_trial))
}

fn format_e3_e4_disks(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth_a: &AuthorizedDeployments,
    all: &AllM2Seeds,
) -> Result<(
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
)> {
    let auth_e3 = single_confirmed_auth(&all.seed_e3b_base);
    let e3 = mk_disk(
        appliance,
        run_dir,
        &auth_e3,
        &[&all.seed_e3b_base],
        None,
        &[
            ("cand-e3-b.json", &all.seed_e3_b.bytes),
            ("cand-e3b-hung.json", &all.seed_e3b_hung.bytes),
            ("cand-e3d-fail.json", &all.seed_e3d_fail.bytes),
        ],
        "m2-e3",
    )?;
    let e4_fence = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("e4-mode.txt", b"fence"),
        ],
        "m2-e4-fence",
    )?;
    let e4_timer = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("e4-mode.txt", b"timer"),
        ],
        "m2-e4-timer",
    )?;
    let e4_helper = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("e4-mode.txt", b"helper"),
        ],
        "m2-e4-helper",
    )?;
    Ok((e3, e4_fence, e4_timer, e4_helper))
}

fn format_e5_e7_disks(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth_a: &AuthorizedDeployments,
    all: &AllM2Seeds,
) -> Result<(
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
)> {
    let mut e5_files: Vec<(String, Vec<u8>)> = vec![
        ("cand-e5a.json".into(), all.seed_e5a.bytes.clone()),
        ("cand-e5b.json".into(), all.seed_e5b.bytes.clone()),
        ("cand-e5c.json".into(), all.seed_e5c.bytes.clone()),
        ("msg-e5a.txt".into(), M2_E5A_MSG.as_bytes().to_vec()),
    ];
    for (name, cand) in &all.seeds_e5d {
        e5_files.push((format!("cand-e5d-{name}.json"), cand.bytes.clone()));
    }
    let e5_refs: Vec<(&str, &[u8])> = e5_files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let e5 = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &e5_refs,
        "m2-e5",
    )?;
    let e6 = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[
            ("cand-b.json", &all.seed_b.bytes),
            ("cand-e6-u1.json", &all.seed_e6_u1.bytes),
            ("cand-e6-u2.json", &all.seed_e6_u2.bytes),
            ("cand-e6-add.json", &all.seed_e6_add.bytes),
            ("cand-e6-edit.json", &all.seed_e6_edit.bytes),
        ],
        "m2-e6",
    )?;
    let mut e7_files: Vec<(String, Vec<u8>)> = vec![
        ("cand-b.json".into(), all.seed_b.bytes.clone()),
        (
            "cand-e7d-bundle.json".into(),
            all.seed_e7d_bundle.bytes.clone(),
        ),
        (
            "cand-e7e-collide.json".into(),
            all.seed_e7e_collide.bytes.clone(),
        ),
    ];
    for (name, cand) in &all.seeds_e7a {
        e7_files.push((format!("cand-e7a-{name}.json"), cand.bytes.clone()));
    }
    let e7_refs: Vec<(&str, &[u8])> = e7_files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let e7_live = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &e7_refs,
        "m2-e7-live",
    )?;
    let e7c_boot = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        None,
        &[],
        "m2-e7c",
    )?;
    Ok((e5, e6, e7_live, e7c_boot))
}

fn format_e8_live_disk(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    all: &AllM2Seeds,
) -> Result<PinnedTempScratchFile> {
    let cfg_a_hex = all
        .seed_e8_wide_a
        .manifest
        .products
        .config
        .erofs_verity_digest
        .strip_prefix("fsverity-sha256:")
        .context("bad cfg_wide_a digest")?;
    let cfg_e8f_hex = all
        .seed_e8f
        .manifest
        .products
        .config
        .erofs_verity_digest
        .strip_prefix("fsverity-sha256:")
        .context("bad cfg_e8f digest")?;
    // S18: Start e8_live with TWO distinct confirmed deployments in
    // authorized.json:
    // - Running deployment (`seed_e8_wide_a`, epoch 1, reads [1,2], may_write [1])
    // - Separate retained fallback deployment (`seed_e8_narrow_ep2`, epoch 2,
    //   reads [1], may_write [1])
    // so `seed_i7_rollback` (reads [1,2], may_write [2]) is compatible with the
    // running deployment and rejected SOLELY because of the separate retained
    // fallback's narrower read range, while upgrading the running slot to
    // epoch 2 (`ep2_a` -> `ep2_b`) still ratchets `min_policy_epoch` from 1 to 2!
    let auth_e8_live = AuthorizedDeployments {
        format: 1,
        revision: 1,
        host: all.seed_e8_wide_a.manifest.host.clone(),
        target: all.seed_e8_wide_a.manifest.target.clone(),
        min_policy_epoch: 1,
        deployments: BTreeMap::from([
            (
                all.seed_e8_wide_a.boot_id.clone(),
                DeploymentSlots {
                    current_confirmed: all.seed_e8_wide_a.sha256.clone(),
                    previous_confirmed: None,
                    pinned_fallback: None,
                    confirmed_tx: None,
                },
            ),
            (
                all.seed_e8_narrow_ep2.boot_id.clone(),
                DeploymentSlots {
                    current_confirmed: all.seed_e8_narrow_ep2.sha256.clone(),
                    previous_confirmed: None,
                    pinned_fallback: None,
                    confirmed_tx: None,
                },
            ),
        ]),
        retired_seeds: BTreeSet::new(),
        pending_trial: None,
    };
    mk_disk(
        appliance,
        run_dir,
        &auth_e8_live,
        &[&all.seed_e8_wide_a, &all.seed_e8_narrow_ep2],
        None,
        &[
            ("cand-a.json", &all.seed_e8_wide_a.bytes),
            ("cand-b.json", &all.seed_e8_wide_b.bytes),
            ("cand-c.json", &all.seed_e8_wide_c.bytes),
            ("cand-e8-abi-internal.json", &all.seed_e8_abi_internal.bytes),
            ("cand-e8-abi-running.json", &all.seed_e8_abi_running.bytes),
            ("cand-e8-boot-crit.json", &all.seed_e8_boot_crit.bytes),
            ("cand-e8-paired-base.json", &all.seed_e8_paired_base.bytes),
            ("cand-e8-i7-rollback.json", &all.seed_i7_rollback.bytes),
            ("cand-e8-bad-sig.json", &all.seed_e8_bad_sig),
            ("cand-e8-ep2-a.json", &all.seed_e8_ep2_a.bytes),
            ("cand-e8-ep2-b.json", &all.seed_e8_ep2_b.bytes),
            ("cand-e8-fresh-ep1.json", &all.seed_e8_fresh_ep1.bytes),
            ("cand-e8f.json", &all.seed_e8f.bytes),
            ("cfg-a-hex.txt", cfg_a_hex.as_bytes()),
            ("e8f-cfg-hex.txt", cfg_e8f_hex.as_bytes()),
        ],
        "m2-e8-live",
    )
}

fn format_e8_disks(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth_a: &AuthorizedDeployments,
    all: &AllM2Seeds,
) -> Result<(
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
    PinnedTempScratchFile,
)> {
    let e8_live = format_e8_live_disk(appliance, run_dir, all)?;

    let mut wrong_auth = auth_a.clone();
    wrong_auth.deployments.insert(
        M2_WRONG_BOOT_ID.to_string(),
        DeploymentSlots {
            current_confirmed: all.seed_a.sha256.clone(),
            previous_confirmed: None,
            pinned_fallback: None,
            confirmed_tx: None,
        },
    );
    let e8_wrong_boot_id = mk_disk(
        appliance,
        run_dir,
        &wrong_auth,
        &[&all.seed_a],
        None,
        &[],
        "m2-e8-wrong-bid",
    )?;

    let bad_schemas = StateSchemasFile {
        format: 1,
        schemas: BTreeMap::from([("/home/dev".to_string(), 99)]),
    };
    let e8_boot_i7_confirmed = mk_disk(
        appliance,
        run_dir,
        auth_a,
        &[&all.seed_a],
        Some(&bad_schemas),
        &[],
        "m2-e8-boot-i7-conf",
    )?;

    let mut i7_trial_auth = auth_a.clone();
    i7_trial_auth.pending_trial = Some(PendingTrial {
        boot_id: all.seed_i7_rollback.boot_id.clone(),
        seed_sha256: all.seed_i7_rollback.sha256.clone(),
        trial_id: "e1e2e3e4e5e6e7e8e9e0e1e2e3e4e5e6".into(),
    });
    let e8_boot_i7_trial = mk_disk(
        appliance,
        run_dir,
        &i7_trial_auth,
        &[&all.seed_a, &all.seed_i7_rollback],
        None,
        &[],
        "m2-e8-boot-i7-trial",
    )?;

    let auth_prod = single_confirmed_auth(&all.seed_prod_a);
    let e8_prod_probe_reject = mk_disk(
        appliance,
        run_dir,
        &auth_prod,
        &[&all.seed_prod_a],
        None,
        &[],
        "m2-e8-prod-probe-reject",
    )?;
    Ok((
        e8_live,
        e8_wrong_boot_id,
        e8_boot_i7_confirmed,
        e8_boot_i7_trial,
        e8_prod_probe_reject,
    ))
}

fn single_confirmed_auth(seed: &SignedCandidate) -> AuthorizedDeployments {
    AuthorizedDeployments {
        format: 1,
        revision: 1,
        host: seed.manifest.host.clone(),
        target: seed.manifest.target.clone(),
        min_policy_epoch: 1,
        deployments: BTreeMap::from([(
            seed.boot_id.clone(),
            DeploymentSlots {
                current_confirmed: seed.sha256.clone(),
                previous_confirmed: None,
                pinned_fallback: None,
                confirmed_tx: None,
            },
        )]),
        retired_seeds: BTreeSet::new(),
        pending_trial: None,
    }
}

fn mk_disk(
    appliance: &mut WarmAppliance,
    run_dir: &Path,
    auth: &AuthorizedDeployments,
    seeds: &[&SignedCandidate],
    schemas: Option<&StateSchemasFile>,
    staging_files: &[(&str, &[u8])],
    label: &str,
) -> Result<PinnedTempScratchFile> {
    let mut extra = BTreeMap::new();
    for (name, bytes) in staging_files {
        extra.insert(format!("var/lib/loam/staging/{name}"), encode_base64(bytes));
    }
    build_persist_disk_with_extra(appliance, run_dir, auth, seeds, schemas, &extra, label)
}

pub(crate) fn mutate_rendered_config<F>(
    base: &RenderedConfig,
    vendor_index: &VendorUnitsIndex,
    validate_units: bool,
    mutator: F,
) -> Result<RenderedConfig>
where
    F: FnOnce(&mut UnitsManifest, &mut EtcManifest, &mut BTreeMap<String, RenderedFile>),
{
    let mut cfg = base.clone();
    let mut units: UnitsManifest = serde_json::from_slice(
        &cfg.files
            .get("units-manifest.json")
            .context("missing units-manifest.json")?
            .content,
    )?;
    let mut etc: EtcManifest = serde_json::from_slice(
        &cfg.files
            .get("etc-manifest.json")
            .context("missing etc-manifest.json")?
            .content,
    )?;
    mutator(&mut units, &mut etc, &mut cfg.files);

    units.schema = UNITS_MANIFEST_SCHEMA;
    if validate_units {
        validate_units_manifest(&units, vendor_index)
            .context("validating mutated units-manifest.json")?;
    }
    etc.schema = ETC_MANIFEST_SCHEMA;
    etc.validate()
        .context("validating mutated etc-manifest.json")?;

    cfg.files.insert(
        "units-manifest.json".into(),
        RenderedFile {
            mode: 0o644,
            content: to_jcs_bytes(&units)?,
        },
    );
    cfg.files.insert(
        "etc-manifest.json".into(),
        RenderedFile {
            mode: 0o644,
            content: to_jcs_bytes(&etc)?,
        },
    );
    let (_erofs, verity) = render_config_erofs(&cfg.files)?;
    cfg.config_erofs_verity_digest = verity;
    Ok(cfg)
}

pub(crate) fn put_live_etc_file(
    etc: &mut EtcManifest,
    files: &mut BTreeMap<String, RenderedFile>,
    etc_rel: &str,
    cfg_rel: &str,
    content: &[u8],
) {
    files.insert(
        cfg_rel.to_string(),
        RenderedFile {
            mode: 0o644,
            content: content.to_vec(),
        },
    );
    etc.entries.insert(
        etc_rel.to_string(),
        EtcManifestEntry {
            config_rel_path: cfg_rel.to_string(),
            mode: 0o644,
            sha256: sha256_hex(content),
        },
    );
}

pub(crate) fn set_probe_message(units: &mut UnitsManifest, new_msg: &str) {
    if let Some(u) = units
        .units
        .iter_mut()
        .find(|u| u.name == "m1-probe.service")
        && let Some(ManagedUnitExec::AppRef { args, .. }) = &mut u.exec
        && let Some(pos) = args.iter().position(|a| a == "--message")
        && let Some(slot) = args.get_mut(pos + 1)
    {
        *slot = new_msg.to_string();
    }
}

pub(crate) fn empty_unit(name: &str, kind: ManagedUnitKind, desc: &str) -> ManagedUnitEntry {
    ManagedUnitEntry {
        name: name.into(),
        kind,
        description: desc.into(),
        service_type: None,
        restart_policy: ManagedRestartPolicy::RestartOnChange,
        inert: false,
        exec: None,
        exec_stop: None,
        user: None,
        runtime_directory: None,
        environment: BTreeMap::new(),
        timeout_stop_secs: None,
        timeout_abort_secs: None,
        timeout_start_secs: None,
        remain_after_exit: false,
        wanted_by: Vec::new(),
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
        timer_accuracy_sec: None,
        path_exists: None,
        activation_sources: Vec::new(),
        aliases: Vec::new(),
    }
}

pub(crate) fn mk_worker_unit(desc: &str) -> ManagedUnitEntry {
    let mut u = empty_unit("m2-worker.service", ManagedUnitKind::Service, desc);
    u.service_type = Some(ManagedServiceType::Simple);
    u.restart_policy = ManagedRestartPolicy::NeverRestartLive;
    u.exec = Some(ManagedUnitExec::Static {
        binary: "/usr/bin/sleep".into(),
        args: vec!["infinity".into()],
    });
    u.timeout_stop_secs = Some(5);
    u.timeout_abort_secs = Some(5);
    u.wanted_by = vec!["multi-user.target".into()];
    u
}

pub(crate) fn mk_simple_sleep_unit(name: &str, desc: &str) -> ManagedUnitEntry {
    let mut u = empty_unit(name, ManagedUnitKind::Service, desc);
    u.service_type = Some(ManagedServiceType::Simple);
    u.exec = Some(ManagedUnitExec::Static {
        binary: "/usr/bin/sleep".into(),
        args: vec!["infinity".into()],
    });
    u.timeout_stop_secs = Some(5);
    u.timeout_abort_secs = Some(5);
    u.wanted_by = vec!["multi-user.target".into()];
    u
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn mk_oneshot_unit(
    name: &str,
    desc: &str,
    script: &str,
    timeout_start: u64,
    timeout_stop: u64,
    wanted_by: Vec<String>,
    after: Vec<String>,
    before: Vec<String>,
) -> ManagedUnitEntry {
    let mut u = empty_unit(name, ManagedUnitKind::Service, desc);
    u.service_type = Some(ManagedServiceType::Oneshot);
    u.exec = Some(ManagedUnitExec::Static {
        binary: "/usr/bin/bash".into(),
        args: vec!["-c".into(), script.into()],
    });
    u.timeout_start_secs = Some(timeout_start);
    u.timeout_stop_secs = Some(timeout_stop);
    u.timeout_abort_secs = Some(timeout_stop);
    u.wanted_by = wanted_by;
    u.after = after;
    u.before = before;
    u
}

pub(crate) fn mk_long_blocker_unit() -> ManagedUnitEntry {
    mk_oneshot_unit(
        "m2-long-blocker.service",
        "M2 E5 pre-existing long blocker oneshot",
        "while [ ! -f /run/loam-m2-test/release-blocker ]; do sleep 0.1; done",
        60,
        3,
        Vec::new(),
        Vec::new(),
        vec!["m2-dependent.service".into()],
    )
}

pub(crate) fn mk_dependent_unit(ver: &str) -> ManagedUnitEntry {
    mk_oneshot_unit(
        "m2-dependent.service",
        &format!("M2 E5 blocker-dependent oneshot ({ver})"),
        &format!(
            "mkdir -p /run/loam-m2-test && printf '{ver}\\n' > /run/loam-m2-test/dependent-ver.txt"
        ),
        15,
        3,
        vec!["multi-user.target".into()],
        vec!["m2-long-blocker.service".into()],
        Vec::new(),
    )
}

/// Builds a rendered config identical to `base_rendered` except `/home/dev`
/// widens `reads` to `{1, 2}` while keeping `may_write = {1}` (`S18`).
pub(crate) fn build_wide_reader_rendered_config(
    base_rendered: &RenderedConfig,
) -> Result<RenderedConfig> {
    let mut cfg = base_rendered.clone();
    let dev_sc = cfg
        .state_contracts
        .get_mut("/home/dev")
        .context("missing /home/dev state contract")?;
    dev_sc.reads.insert(1);
    dev_sc.reads.insert(2);
    dev_sc.may_write.clear();
    dev_sc.may_write.insert(1);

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

/// Builds all 12 invalid `M2-E7a` rendered configs (skipping host-side
/// validation so they can be signed, ingested, and rejected by the REAL
/// `/usr/lib/systemd/system-generators/loam-generator` binary in KVM, `S15`).
pub(crate) fn build_e7a_invalid_rendered_configs(
    rendered_a: &RenderedConfig,
    vendor_index: &VendorUnitsIndex,
) -> Result<Vec<(&'static str, RenderedConfig)>> {
    type MutFn = fn(&mut UnitsManifest);
    let specs: [(&'static str, MutFn); 12] = [
        ("reserved_name", |u| {
            u.units
                .push(mk_simple_sleep_unit("loam-revert@x.service", "bad"));
        }),
        ("reserved_mask", |u| {
            u.masks.push("loam-revert@.service".into());
        }),
        ("shadow_dbus", |u| {
            u.units.push(mk_simple_sleep_unit("dbus.service", "bad"));
        }),
        ("reserved_alias", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.aliases.push("loam-boot-verify.service".into());
            u.units.push(svc);
        }),
        ("before_reserved", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.before.push("loam-revert@x.service".into());
            u.units.push(svc);
        }),
        ("shadow_basic_target", |u| {
            let t = empty_unit("basic.target", ManagedUnitKind::Target, "bad");
            u.units.push(t);
        }),
        ("indirect_vendor_wants", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.wants.push("systemd-networkd.service".into());
            u.units.push(svc);
        }),
        ("var_run_loam_socket", |u| {
            let mut s = empty_unit("e7a-bad.socket", ManagedUnitKind::Socket, "bad");
            s.socket_listen_stream = Some("/var/run/loam/tx/s".into());
            s.wanted_by = vec!["sockets.target".into()];
            u.units.push(s);
        }),
        ("rd_loam_tx", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.runtime_directory = Some("loam/tx".into());
            u.units.push(svc);
        }),
        ("rd_colon_loam_tx", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.runtime_directory = Some("ok:loam/tx".into());
            u.units.push(svc);
        }),
        ("rd_space_loam_tx", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.runtime_directory = Some("ok loam/tx".into());
            u.units.push(svc);
        }),
        ("rd_specifier", |u| {
            let mut svc = mk_simple_sleep_unit("e7a-ok.service", "bad");
            svc.runtime_directory = Some("%t/loam".into());
            u.units.push(svc);
        }),
    ];
    let mut out = Vec::with_capacity(specs.len());
    for (name, mutator) in specs {
        let cfg = mutate_rendered_config(rendered_a, vendor_index, false, |u, _, _| mutator(u))?;
        out.push((name, cfg));
    }
    Ok(out)
}

pub(crate) struct AppsSourceOverrides {
    pub raw: BTreeMap<String, Vec<u8>>,
    pub b64: BTreeMap<String, String>,
}

pub(crate) fn build_apps_c_source_override(staged_workspace: &Path) -> Result<AppsSourceOverrides> {
    let rel = "crates/m1-probe-svc/src/main.rs";
    let orig = fs::read_to_string(staged_workspace.join(rel))
        .context("reading staged crates/m1-probe-svc/src/main.rs")?;
    let needle = "\"service\": \"m1-probe-svc\",";
    ensure!(orig.contains(needle), "missing payload marker in {rel}");
    let edited = orig.replacen(
        needle,
        &format!("{needle}\n        \"revision\": \"{M2_E1_APPS_C_REV}\","),
        1,
    );
    ensure!(edited != orig, "apps_c source mutation was a no-op");
    Ok(AppsSourceOverrides {
        raw: BTreeMap::from([(rel.to_string(), edited.as_bytes().to_vec())]),
        b64: BTreeMap::from([(rel.to_string(), encode_base64(edited.as_bytes()))]),
    })
}

pub(crate) fn compile_alt_machine_id(
    manifest_path: &Path,
    linked_a: &LinkedHost,
) -> Result<(LinkedHost, RenderedConfig)> {
    let raw = fs::read_to_string(manifest_path)?;
    let alt = if linked_a.machine_id == "fedcba9876543210fedcba9876543210" {
        "0123456789abcdef0123456789abcdef"
    } else {
        "fedcba9876543210fedcba9876543210"
    };
    let mutated = raw.replacen(
        &format!("machine_id = \"{}\"", linked_a.machine_id),
        &format!("machine_id = \"{alt}\""),
        1,
    );
    ensure!(mutated != raw, "failed substituting machine_id");
    let linked = compile_manifest_str_in_dir(
        &manifest_path.display().to_string(),
        &mutated,
        &manifest_fixture_dir(manifest_path),
    )
    .map_err(|d| anyhow::anyhow!("compiling alt machine_id manifest: {d:?}"))?;
    let rendered = render_config(&linked)?;
    Ok((linked, rendered))
}

pub(crate) fn compile_alt_base_without_pkgconf(
    manifest_path: &Path,
    lock: &SeedLock,
) -> Result<(LinkedHost, RenderedConfig, SeedLock)> {
    let raw = fs::read_to_string(manifest_path)?;
    let mutated = raw.replacen("  \"pkgconf\",\n", "", 1);
    ensure!(
        mutated != raw,
        "failed removing pkgconf from base.packages for M2-E8b base2"
    );
    let linked = compile_manifest_str_in_dir(
        &manifest_path.display().to_string(),
        &mutated,
        &manifest_fixture_dir(manifest_path),
    )
    .map_err(|d| anyhow::anyhow!("compiling alt base2 manifest without pkgconf: {d:?}"))?;
    let rendered = render_config(&linked)?;
    let mut lock2 = lock.clone();
    let before_len = lock2.packages.len();
    lock2.packages.retain(|p| p.name != "pkgconf");
    ensure!(
        lock2.packages.len() + 1 == before_len,
        "expected exactly one pkgconf entry in seed.lock for M2-E8b base2"
    );
    validate_lock_satisfies_base_packages(&linked, &lock2)?;
    Ok((linked, rendered, lock2))
}
