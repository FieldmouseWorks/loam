use std::collections::{BTreeMap, BTreeSet};

use loam_core::app_ref::AppEntry;
use loam_core::seed::{
    AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedManifest,
    SeedProducts, StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
};

use crate::classify::{
    BuiltProductDigests, TransitionClass, plan_against_seed, plan_between_configs,
};
use crate::ir::StateContractSpec;
use crate::linker::{compile_manifest_str, decode_manifest_str};
use crate::render::{RenderedConfig, render_config};
use crate::schema::HostManifest;
use crate::tier1::{Tier1CaseOutcome, push_result};

pub(crate) fn run_classifier_cases(file: &str, src: &str, cases: &mut Vec<Tier1CaseOutcome>) {
    let res = (|| -> Result<String, String> {
        let (base_manifest, _) = decode_manifest_str(file, src).map_err(|d| format!("{d:?}"))?;
        let r1 = compile_and_render_manifest(file, &base_manifest)?;
        let abi = format!("sha256:{}", "a".repeat(64));
        check_live_and_noop_plans(file, &base_manifest, &r1, &abi)?;
        check_trial_boot_and_abi_plans(file, &base_manifest, &r1, &abi)?;
        check_seed_fail_closed_plans(file, &base_manifest, &r1)?;
        Ok("verified no-deploy, live config/runner/app-input, trial-boot, ABI-rejected, and fail-closed seed planning".into())
    })();
    push_result(
        cases,
        "classifier-transition-matrix",
        "E6",
        "classifier",
        res,
    );
}

pub(crate) fn check_i7_state_migration_cases(file: &str, src: &str) -> Result<String, String> {
    let l1 = compile_manifest_str(file, src).map_err(|d| format!("{d:?}"))?;
    let r1 = render_config(&l1).map_err(|e| format!("{e:#}"))?;
    let existing = BTreeMap::from([("/persist/var/lib/loam".into(), 1u32)]);

    assert_state_rule(
        &r1,
        with_loam_contract(&r1, &[1, 2], &[2]),
        &existing,
        TransitionClass::MigrationRequired,
        Some("rollback_safety"),
    )?;
    assert_state_rule(
        &r1,
        with_loam_contract(&r1, &[2], &[2]),
        &existing,
        TransitionClass::MigrationRequired,
        Some("forward_safety"),
    )?;

    // S6a: unknown on-disk schema with prev reads={1,2}, may_write={2} -> cand reads={2} MUST fail!
    let prev_dual = with_loam_contract(&r1, &[1, 2], &[2]);
    let cand_drop_v1 = with_loam_contract(&r1, &[2], &[2]);
    assert_state_rule(
        &prev_dual,
        cand_drop_v1,
        &BTreeMap::new(),
        TransitionClass::MigrationRequired,
        Some("forward_safety"),
    )?;

    // S6b: new candidate path with observed on-disk schema v1 not in cand.reads={2} MUST fail!
    let mut cand_new_path = r1.clone();
    cand_new_path.state_contracts.insert(
        "/persist/var/lib/extra".into(),
        StateContractSpec {
            path: "/persist/var/lib/extra".into(),
            owner_user: "root".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            reads: BTreeSet::from([2]),
            may_write: BTreeSet::from([2]),
        },
    );
    let extra_existing = BTreeMap::from([("/persist/var/lib/extra".into(), 1u32)]);
    assert_state_rule(
        &r1,
        cand_new_path,
        &extra_existing,
        TransitionClass::MigrationRequired,
        Some("forward_safety"),
    )?;

    // R2-2: retained fallback rollback check catches reintroduced path absent from `previous`.
    check_i7_reintroduced_fallback_case(&r1)?;

    // S13: pick an existing user contract dynamically instead of assuming `/home/dev`.
    let owner_path = r1
        .state_contracts
        .keys()
        .find(|p| p.as_str() != "/persist/var/lib/loam")
        .cloned()
        .unwrap_or_else(|| "/persist/var/lib/loam".into());
    let mut r_owner = r1.clone();
    if let Some(c) = r_owner.state_contracts.get_mut(&owner_path) {
        c.uid = c.uid.saturating_add(1);
    }
    assert_state_rule(
        &r1,
        r_owner,
        &existing,
        TransitionClass::MigrationRequired,
        Some("ownership_drift"),
    )?;

    let p_safe = plan_between_configs(
        &r1,
        &with_loam_contract(&r1, &[1, 2], &[1]),
        &BTreeSet::new(),
        None,
        None,
        None,
        &existing,
        &[],
    );
    if p_safe.classification == TransitionClass::MigrationRequired {
        return Err(format!(
            "safe dual-read transition falsely blocked: {p_safe:?}"
        ));
    }

    Ok("I7 blocked rollback-unsafe, forward-unsafe (known & unknown on-disk), new-path existing data, reintroduced fallback, and ownership drift".into())
}

fn check_i7_reintroduced_fallback_case(r1: &RenderedConfig) -> Result<(), String> {
    let mut cand_reintro = r1.clone();
    cand_reintro.state_contracts.insert(
        "/persist/var/lib/reintro".into(),
        StateContractSpec {
            path: "/persist/var/lib/reintro".into(),
            owner_user: "root".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            reads: BTreeSet::from([1, 2]),
            may_write: BTreeSet::from([2]),
        },
    );
    let fb_map = BTreeMap::from([(
        "/persist/var/lib/reintro".into(),
        StateContractSpec {
            path: "/persist/var/lib/reintro".into(),
            owner_user: "root".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            reads: BTreeSet::from([1]),
            may_write: BTreeSet::from([1]),
        },
    )]);
    let p_reintro = plan_between_configs(
        r1,
        &cand_reintro,
        &BTreeSet::new(),
        None,
        None,
        None,
        &BTreeMap::new(),
        &[&fb_map],
    );
    if p_reintro.classification != TransitionClass::MigrationRequired
        || !p_reintro
            .state_violations
            .iter()
            .any(|v| v.rule == "rollback_safety")
    {
        return Err(format!(
            "reintroduced path violating retained fallback rollback safety not blocked: {p_reintro:?}"
        ));
    }

    // R3-2: reintroduced path with compatible schemas but different owner/UID/GID vs fallback.
    let mut cand_reintro_owner = r1.clone();
    cand_reintro_owner.state_contracts.insert(
        "/persist/var/lib/reintro".into(),
        StateContractSpec {
            path: "/persist/var/lib/reintro".into(),
            owner_user: "dev".into(),
            uid: 1001,
            gid: 1001,
            mode: 0o750,
            reads: BTreeSet::from([1]),
            may_write: BTreeSet::from([1]),
        },
    );
    let p_reintro_owner = plan_between_configs(
        r1,
        &cand_reintro_owner,
        &BTreeSet::new(),
        None,
        None,
        None,
        &BTreeMap::new(),
        &[&fb_map],
    );
    if p_reintro_owner.classification != TransitionClass::MigrationRequired
        || !p_reintro_owner
            .state_violations
            .iter()
            .any(|v| v.rule == "ownership_drift")
    {
        return Err(format!(
            "reintroduced path violating retained fallback ownership not blocked: {p_reintro_owner:?}"
        ));
    }
    Ok(())
}

fn compile_and_render_manifest(file: &str, m: &HostManifest) -> Result<RenderedConfig, String> {
    let toml_text = toml::to_string(m).map_err(|e| format!("serializing mutated manifest: {e}"))?;
    let linked = compile_manifest_str(file, &toml_text).map_err(|d| format!("{d:?}"))?;
    render_config(&linked).map_err(|e| format!("{e:#}"))
}

fn check_live_and_noop_plans(
    file: &str,
    base_manifest: &HostManifest,
    r1: &RenderedConfig,
    abi: &str,
) -> Result<(), String> {
    let empty_apps = BTreeSet::new();
    let empty_schemas = BTreeMap::new();

    let p_noop = plan_between_configs(
        r1,
        r1,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_noop.classification != TransitionClass::NoDeploy {
        return Err(format!(
            "expected NoDeploy, got {:?}",
            p_noop.classification
        ));
    }

    // Mutate decoded message directly (S13) -> Live, reuses base + apps.
    let mut m_msg = base_manifest.clone();
    let svc = m_msg
        .modules
        .app_service
        .as_mut()
        .ok_or_else(|| "manifest missing [modules.app_service]".to_string())?;
    svc.message.push_str("-edited");
    let r_msg = compile_and_render_manifest(file, &m_msg)?;
    if r_msg.boot_critical_digest != r1.boot_critical_digest {
        return Err("message-only edit mutated boot_critical_digest".into());
    }
    let p_msg = plan_between_configs(
        r1,
        &r_msg,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_msg.classification != TransitionClass::Live
        || p_msg.reused_products != vec!["base", "apps"]
        || p_msg.rebuilt_products != vec!["config"]
        || p_msg.restart_units != vec!["m1-probe.service"]
        || !p_msg
            .reasons
            .iter()
            .any(|r| r.field == "[modules.app_service].message")
    {
        return Err(format!("unexpected message-edit plan: {p_msg:?}"));
    }

    // S8: changing [apps.m1-probe].source with empty manual changed_apps derives consumer restart!
    let mut m_app = base_manifest.clone();
    if let Some(spec) = m_app.apps.get_mut("m1-probe") {
        spec.source.push_str("-v2");
    }
    let r_app = compile_and_render_manifest(file, &m_app)?;
    let p_app = plan_between_configs(
        r1,
        &r_app,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_app.classification != TransitionClass::Live
        || p_app.reused_products != vec!["base", "config"]
        || p_app.rebuilt_products != vec!["apps"]
        || p_app.restart_units != vec!["m1-probe.service"]
    {
        return Err(format!("unexpected app-input-edit plan: {p_app:?}"));
    }

    // S9 + R2-8: runner definition, timezone, and confirm_seconds edits classify Live.
    check_runner_and_deploy_live_plans(file, base_manifest, r1, abi)
}

fn check_runner_and_deploy_live_plans(
    file: &str,
    base_manifest: &HostManifest,
    r1: &RenderedConfig,
    abi: &str,
) -> Result<(), String> {
    let empty_apps = BTreeSet::new();
    let empty_schemas = BTreeMap::new();

    // S9: changing runner repository renders into runners.json -> Live next-start (not NoDeploy).
    let mut m_runner = base_manifest.clone();
    let first_runner = m_runner
        .runners
        .first_mut()
        .ok_or_else(|| "manifest has no [[runner]] entries".to_string())?;
    let expected_runner_unit = format!("{}.service", first_runner.name);
    first_runner.repository.push_str("-moved");
    let r_runner = compile_and_render_manifest(file, &m_runner)?;
    let p_runner = plan_between_configs(
        r1,
        &r_runner,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_runner.classification != TransitionClass::Live
        || p_runner.rebuilt_products != vec!["config"]
        || !p_runner.restart_units.is_empty()
        || p_runner.deferred_next_start_units != vec![expected_runner_unit]
    {
        return Err(format!("unexpected runner-edit plan: {p_runner:?}"));
    }

    // R2-8: changing host.timezone or deploy.confirm_seconds renders into deploy.json -> Live.
    let mut m_tz = base_manifest.clone();
    m_tz.host.timezone = if m_tz.host.timezone == "UTC" {
        "America/Los_Angeles".into()
    } else {
        "UTC".into()
    };
    let r_tz = compile_and_render_manifest(file, &m_tz)?;
    let p_tz = plan_between_configs(
        r1,
        &r_tz,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_tz.classification != TransitionClass::Live
        || !p_tz.reasons.iter().any(|r| r.field == "deploy.json")
    {
        return Err(format!("timezone edit must classify Live: {p_tz:?}"));
    }

    let mut m_confirm = base_manifest.clone();
    m_confirm.deploy.confirm_seconds = if m_confirm.deploy.confirm_seconds == 600 {
        300
    } else {
        600
    };
    let r_confirm = compile_and_render_manifest(file, &m_confirm)?;
    let p_confirm = plan_between_configs(
        r1,
        &r_confirm,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_confirm.classification != TransitionClass::Live
        || !p_confirm.reasons.iter().any(|r| r.field == "deploy.json")
    {
        return Err(format!(
            "confirm_seconds edit must classify Live: {p_confirm:?}"
        ));
    }
    Ok(())
}

fn check_trial_boot_and_abi_plans(
    file: &str,
    base_manifest: &HostManifest,
    r1: &RenderedConfig,
    abi: &str,
) -> Result<(), String> {
    let empty_apps = BTreeSet::new();
    let empty_schemas = BTreeMap::new();

    // S8: base package change -> TrialBoot AND invalidates apps (cannot reuse apps across base ABI).
    let mut m_pkg = base_manifest.clone();
    m_pkg.base.packages.push("jq".into());
    let r_pkg = compile_and_render_manifest(file, &m_pkg)?;
    let p_pkg = plan_between_configs(
        r1,
        &r_pkg,
        &empty_apps,
        Some(abi),
        Some(abi),
        Some(abi),
        &empty_schemas,
        &[],
    );
    if p_pkg.classification != TransitionClass::TrialBoot
        || !p_pkg.rebuilt_products.contains(&"base".to_string())
        || !p_pkg.rebuilt_products.contains(&"apps".to_string())
    {
        return Err(format!(
            "expected TrialBoot invalidating base+apps, got {p_pkg:?}"
        ));
    }

    let mut changed_apps = BTreeSet::new();
    changed_apps.insert("m1-probe".into());
    let bad_abi = format!("sha256:{}", "b".repeat(64));
    let p_abi = plan_between_configs(
        r1,
        r1,
        &changed_apps,
        Some(abi),
        Some(abi),
        Some(&bad_abi),
        &empty_schemas,
        &[],
    );
    if p_abi.classification != TransitionClass::Rejected {
        return Err(format!("expected Rejected on ABI mismatch, got {p_abi:?}"));
    }
    Ok(())
}

fn check_seed_fail_closed_plans(
    file: &str,
    base_manifest: &HostManifest,
    r1: &RenderedConfig,
) -> Result<(), String> {
    let prev_seed = synthetic_signed_seed_for(r1)?;
    let empty_apps = BTreeSet::new();
    let empty_schemas = BTreeMap::new();

    // S1: without built base/apps digests, plan_against_seed fails closed EVEN with prev_rendered
    // (because seed.json does not bind raw base.packages or apps.*.source lists).
    let p_unverified =
        plan_against_seed(&prev_seed, r1, None, None, &empty_apps, &empty_schemas, &[]);
    if p_unverified.classification != TransitionClass::Rejected {
        return Err(format!(
            "plan_against_seed without built digests must fail closed, got {:?}",
            p_unverified.classification
        ));
    }
    let mut m_jq = base_manifest.clone();
    m_jq.base.packages.push("jq".into());
    let r_jq = compile_and_render_manifest(file, &m_jq)?;
    let p_jq_both = plan_against_seed(
        &prev_seed,
        &r_jq,
        Some(&r_jq),
        None,
        &empty_apps,
        &empty_schemas,
        &[],
    );
    if p_jq_both.classification != TransitionClass::Rejected {
        return Err(format!(
            "unbuilt base-mutated prev+cand against seed must fail closed, got {:?}",
            p_jq_both.classification
        ));
    }

    // S2 + S13: mutate an existing user to an overflow-free unused UID -> MigrationRequired.
    let mut m_uid = base_manifest.clone();
    let used_uids: BTreeSet<u32> = m_uid.accounts.users.values().map(|u| u.uid).collect();
    let unused_uid = pick_unused_uid(&used_uids)?;
    let first_user = m_uid
        .accounts
        .users
        .values_mut()
        .next()
        .ok_or_else(|| "manifest has no declared users".to_string())?;
    first_user.uid = unused_uid;
    let r_uid = compile_and_render_manifest(file, &m_uid)?;
    let p_uid_no_prev = plan_against_seed(
        &prev_seed,
        &r_uid,
        None,
        None,
        &empty_apps,
        &empty_schemas,
        &[],
    );
    if p_uid_no_prev.classification != TransitionClass::MigrationRequired {
        return Err(format!(
            "UID change against seed without contracts must classify MigrationRequired, got {:?}",
            p_uid_no_prev.classification
        ));
    }
    let p_uid_with_prev = plan_against_seed(
        &prev_seed,
        &r_uid,
        Some(r1),
        None,
        &empty_apps,
        &empty_schemas,
        &[],
    );
    if p_uid_with_prev.classification != TransitionClass::MigrationRequired {
        return Err(format!(
            "UID drift against seed+prev_manifest must classify MigrationRequired, got {:?}",
            p_uid_with_prev.classification
        ));
    }

    // S2 + R2-3 + R3-6: built-digest path checks existing_schemas, stale config digest,
    // and never emits app restarts alongside NoDeploy when built app digest is unchanged.
    check_seed_built_digest_guards(file, base_manifest, &prev_seed, r1)
}

fn pick_unused_uid(used: &BTreeSet<u32>) -> Result<u32, String> {
    (1000..=u32::MAX)
        .find(|uid| !used.contains(uid))
        .ok_or_else(|| "no unused non-vendor UID available".to_string())
}

fn check_seed_built_digest_guards(
    file: &str,
    base_manifest: &HostManifest,
    prev_seed: &SeedManifest,
    r1: &RenderedConfig,
) -> Result<(), String> {
    let empty_apps = BTreeSet::new();
    let empty_schemas = BTreeMap::new();
    let matching_built = BuiltProductDigests {
        base_erofs_verity_digest: prev_seed.products.base.erofs_verity_digest.clone(),
        base_abi_id: prev_seed.products.base.abi_id.clone(),
        kernel_sha256: prev_seed.products.base.kernel_sha256.clone(),
        initrd_sha256: prev_seed.products.base.initrd_sha256.clone(),
        apps_erofs_verity_digest: prev_seed.products.apps.erofs_verity_digest.clone(),
        apps_requires_base: prev_seed.products.apps.requires_base.clone(),
        config_erofs_verity_digest: r1.config_erofs_verity_digest.clone(),
    };
    let bad_existing = BTreeMap::from([("/persist/var/lib/loam".into(), 99u32)]);
    let p_built_i7 = plan_against_seed(
        prev_seed,
        r1,
        None,
        Some(&matching_built),
        &empty_apps,
        &bad_existing,
        &[],
    );
    if p_built_i7.classification != TransitionClass::MigrationRequired {
        return Err(format!(
            "built seed path with unchanged state.digest ignored existing_schemas: {p_built_i7:?}"
        ));
    }

    // R3-6: identical built digests with differing prev_rendered app source must NOT schedule restarts on NoDeploy.
    let mut m_alt_src = base_manifest.clone();
    if let Some(spec) = m_alt_src.apps.get_mut("m1-probe") {
        spec.source.push_str("-alt");
    }
    let r_alt_src = compile_and_render_manifest(file, &m_alt_src)?;
    let p_noop_src = plan_against_seed(
        prev_seed,
        r1,
        Some(&r_alt_src),
        Some(&matching_built),
        &empty_apps,
        &empty_schemas,
        &[],
    );
    if p_noop_src.classification != TransitionClass::NoDeploy
        || !p_noop_src.restart_units.is_empty()
    {
        return Err(format!(
            "NoDeploy with unchanged built apps digest must not schedule restarts: {p_noop_src:?}"
        ));
    }

    let mut stale_built = matching_built;
    stale_built.config_erofs_verity_digest = format!("fsverity-sha256:{}", "f".repeat(64));
    let p_stale_cfg = plan_against_seed(
        prev_seed,
        r1,
        None,
        Some(&stale_built),
        &empty_apps,
        &empty_schemas,
        &[],
    );
    if p_stale_cfg.classification != TransitionClass::Rejected {
        return Err(format!(
            "stale built config_erofs_verity_digest must be Rejected: {p_stale_cfg:?}"
        ));
    }
    Ok(())
}

fn synthetic_signed_seed_for(r: &RenderedConfig) -> Result<SeedManifest, String> {
    let (sk, _) = generate_ed25519_keypair().map_err(|e| format!("{e:#}"))?;
    let h = "a".repeat(64);
    let mut entries = BTreeMap::new();
    for (name, spec) in &r.apps {
        entries.insert(
            name.clone(),
            AppEntry {
                rel_root: name.clone(),
                binary: format!("{name}/{}", spec.binary),
            },
        );
    }
    let unsigned = UnsignedSeedManifest {
        format: 1,
        target: r.target.clone(),
        host: r.host_name.clone(),
        policy_epoch: 1,
        products: SeedProducts {
            base: BaseProduct {
                erofs_verity_digest: format!("fsverity-sha256:{h}"),
                image_format: EROFS_IMAGE_FORMAT.into(),
                kernel_sha256: format!("sha256:{h}"),
                initrd_sha256: format!("sha256:{h}"),
                abi_id: format!("sha256:{h}"),
            },
            apps: AppsProduct {
                erofs_verity_digest: format!("fsverity-sha256:{h}"),
                image_format: EROFS_IMAGE_FORMAT.into(),
                requires_base: format!("sha256:{h}"),
                entries,
            },
            config: ConfigProduct {
                erofs_verity_digest: r.config_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.into(),
                boot_critical_digest: r.boot_critical_digest.clone(),
            },
            state: StateProduct {
                digest: r.state_digest.clone(),
            },
        },
        evidence: SeedEvidence {
            host_git_rev: None,
            lock_sha256: format!("sha256:{h}"),
            built_at: "2026-12-29T00:00:00Z".into(),
        },
    };
    let (signed, _, _) = sign_seed(unsigned, &sk, "k1").map_err(|e| format!("{e:#}"))?;
    Ok(signed)
}

fn with_loam_contract(base: &RenderedConfig, reads: &[u32], may_write: &[u32]) -> RenderedConfig {
    let mut next = base.clone();
    next.state_contracts.insert(
        "/persist/var/lib/loam".into(),
        StateContractSpec {
            path: "/persist/var/lib/loam".into(),
            owner_user: "root".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            reads: reads.iter().copied().collect(),
            may_write: may_write.iter().copied().collect(),
        },
    );
    next
}

fn assert_state_rule(
    prev: &RenderedConfig,
    cand: RenderedConfig,
    existing: &BTreeMap<String, u32>,
    expected_class: TransitionClass,
    expected_rule: Option<&str>,
) -> Result<(), String> {
    let plan = plan_between_configs(
        prev,
        &cand,
        &BTreeSet::new(),
        None,
        None,
        None,
        existing,
        &[],
    );
    if plan.classification != expected_class {
        return Err(format!(
            "expected {expected_class:?}, got {:?}",
            plan.classification
        ));
    }
    if let Some(rule) = expected_rule
        && !plan.state_violations.iter().any(|v| v.rule == rule)
    {
        return Err(format!(
            "expected state violation rule '{rule}', got {:?}",
            plan.state_violations
        ));
    }
    Ok(())
}
