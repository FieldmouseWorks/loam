use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use loam_core::rpc::{AgentCounters, AgentPayload, AgentRequest, encode_base64};
use loam_core::seed::sign_seed;
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::Serialize;

use crate::appliance::{DEFAULT_RPC_TIMEOUT, HostCounters, WarmAppliance};
use crate::build::assemble_unsigned_seed;
use crate::cache::CachedAppsEntry;
use crate::classify::{BuiltProductDigests, TransitionClass, plan_against_seed};
use crate::resolver::WarmProductSession;
use crate::seed_lock::SeedLock;
use crate::tier2::BaselineContext;
use crate::tier3::KEY_ID;

const E3_REVISION_TAG: &str = "e3-app-v2";

#[derive(Debug, Clone, Serialize)]
pub struct E3CaseOutcome {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct E3AppEditReport {
    pub passed: bool,
    pub base_digest_unchanged: bool,
    pub config_digest_unchanged: bool,
    pub apps_digest_changed: bool,
    pub base_cache_key_unchanged: bool,
    pub config_cache_key_unchanged: bool,
    pub apps_cache_key_changed: bool,
    pub cache_reused_products: Vec<String>,
    pub cache_rebuilt_products: Vec<String>,
    pub classification: TransitionClass,
    pub reused_products: Vec<String>,
    pub rebuilt_products: Vec<String>,
    pub restart_units: Vec<String>,
    pub live_probe_message: String,
    pub live_probe_revision: String,
    pub host_delta: HostCounters,
    pub guest_delta: AgentCounters,
    pub negative_cases: Vec<E3CaseOutcome>,
}

struct E3SourceEdit {
    overrides_raw: BTreeMap<String, Vec<u8>>,
    overrides_b64: BTreeMap<String, String>,
}

fn prepare_e3_source_edit(staged_workspace: &Path) -> Result<E3SourceEdit> {
    let probe_src_rel = "crates/m1-probe-svc/src/main.rs";
    let orig_src = fs::read_to_string(staged_workspace.join(probe_src_rel))
        .context("reading staged crates/m1-probe-svc/src/main.rs for E3 edit")?;
    let needle = "\"service\": \"m1-probe-svc\",";
    ensure!(
        orig_src.contains(needle),
        "expected payload marker in {probe_src_rel}"
    );
    let edited_src = orig_src.replacen(
        needle,
        &format!("{needle}\n        \"revision\": \"{E3_REVISION_TAG}\","),
        1,
    );
    ensure!(edited_src != orig_src, "E3 source mutation was a no-op");

    let mut overrides_raw = BTreeMap::new();
    overrides_raw.insert(probe_src_rel.to_string(), edited_src.as_bytes().to_vec());
    let mut overrides_b64 = BTreeMap::new();
    overrides_b64.insert(
        probe_src_rel.to_string(),
        encode_base64(edited_src.as_bytes()),
    );
    Ok(E3SourceEdit {
        overrides_raw,
        overrides_b64,
    })
}

/// Executes E3 strictly through the production `WarmProductSession::resolve_products`
/// resolver (S3), proving `base` and `config` hit the authenticated verified
/// cache (`0 pacman`, `0 base_ingest`, `0 config_ingest`) while `apps` rebuilds
/// (`1 cargo`, `1 apps_ingest`) and passes live Tier 2 + negative ABI/AppRef checks.
pub(crate) fn run_e3_app_edit_and_negatives(
    sess: &mut WarmProductSession,
    host_counters: &mut HostCounters,
    ctx: &BaselineContext,
    lock: &SeedLock,
    vendor_baseline: &VendorUnitsBaseline,
) -> Result<E3AppEditReport> {
    let edit = prepare_e3_source_edit(&sess.staged_workspace)?;

    let host_before = host_counters.clone();
    let guest_before = sess.appliance()?.latest_guest_counters().clone();

    let resolved = sess.resolve_products(
        host_counters,
        &ctx.linked,
        &ctx.rendered,
        lock,
        vendor_baseline,
        &ctx.app_name,
        &ctx.app_entry,
        &edit.overrides_raw,
        &edit.overrides_b64,
    )?;

    let base_cache_key_unchanged = resolved.cache_keys.base == ctx.cache_keys.base;
    let config_cache_key_unchanged = resolved.cache_keys.config == ctx.cache_keys.config;
    let apps_cache_key_changed = resolved.cache_keys.apps != ctx.cache_keys.apps;

    let plan = classify_e3_transition(ctx, &resolved.apps);
    let unsigned = assemble_unsigned_seed(
        &ctx.linked,
        &ctx.rendered,
        &resolved.base,
        &resolved.apps,
        &resolved.config,
        &ctx.vmlinuz_sha256,
        &ctx.initrd_sha256,
        &ctx.lock_sha256,
        &ctx.app_name,
        ctx.app_entry.clone(),
    );
    let (e3_seed, e3_bytes, e3_sha) = sign_seed(unsigned, &ctx.sk, KEY_ID)?;
    let (probe_message, live_probe_revision) = verify_e3_tier2_live_probe(
        sess.appliance_mut()?,
        host_counters,
        ctx,
        &e3_bytes,
        &e3_sha,
    )?;

    let host_delta = host_counters.delta_since(&host_before);
    let guest_delta = sess
        .appliance()?
        .latest_guest_counters()
        .delta_since(&guest_before);

    let app_binary_rel = ctx
        .app_entry
        .binary
        .strip_prefix(&format!("{}/", ctx.app_name))
        .context("app binary missing app_name prefix")?;
    let negative_cases =
        run_e3_negatives(sess.appliance_mut()?, ctx, &resolved.apps, app_binary_rel)?;

    let base_digest_unchanged =
        e3_seed.products.base.erofs_verity_digest == ctx.seed.products.base.erofs_verity_digest;
    let config_digest_unchanged =
        e3_seed.products.config.erofs_verity_digest == ctx.seed.products.config.erofs_verity_digest;
    let apps_digest_changed =
        e3_seed.products.apps.erofs_verity_digest != ctx.seed.products.apps.erofs_verity_digest;

    let passed = evaluate_e3_outcome(
        base_digest_unchanged,
        config_digest_unchanged,
        apps_digest_changed,
        base_cache_key_unchanged,
        config_cache_key_unchanged,
        apps_cache_key_changed,
        &resolved.cache_reused,
        &resolved.cache_rebuilt,
        &host_delta,
        &guest_delta,
        &plan,
        &probe_message,
        &ctx.expected_msg,
        &live_probe_revision,
        &negative_cases,
    );

    Ok(E3AppEditReport {
        passed,
        base_digest_unchanged,
        config_digest_unchanged,
        apps_digest_changed,
        base_cache_key_unchanged,
        config_cache_key_unchanged,
        apps_cache_key_changed,
        cache_reused_products: resolved.cache_reused,
        cache_rebuilt_products: resolved.cache_rebuilt,
        classification: plan.classification,
        reused_products: plan.reused_products,
        rebuilt_products: plan.rebuilt_products,
        restart_units: plan.restart_units,
        live_probe_message: probe_message,
        live_probe_revision,
        host_delta,
        guest_delta,
        negative_cases,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_e3_outcome(
    base_digest_unchanged: bool,
    config_digest_unchanged: bool,
    apps_digest_changed: bool,
    base_cache_key_unchanged: bool,
    config_cache_key_unchanged: bool,
    apps_cache_key_changed: bool,
    cache_reused: &[String],
    cache_rebuilt: &[String],
    host_delta: &HostCounters,
    guest_delta: &AgentCounters,
    plan: &crate::classify::PlanReport,
    probe_message: &str,
    expected_msg: &str,
    live_probe_revision: &str,
    negative_cases: &[E3CaseOutcome],
) -> bool {
    base_digest_unchanged
        && config_digest_unchanged
        && apps_digest_changed
        && base_cache_key_unchanged
        && config_cache_key_unchanged
        && apps_cache_key_changed
        && cache_reused == ["base", "config"]
        && cache_rebuilt == ["apps"]
        && host_delta.host_pacman_invocations == 0
        && host_delta.host_cargo_invocations == 0
        && host_delta.rpc_has_image_calls == 2
        && host_delta.rpc_build_base_calls == 0
        && host_delta.rpc_build_apps_calls == 1
        && host_delta.rpc_ingest_config_calls == 0
        && host_delta.rpc_verify_tier2_calls == 1
        && guest_delta.pacman_invocations == 0
        && guest_delta.cargo_invocations == 1
        && guest_delta.base_ingest_invocations == 0
        && guest_delta.config_ingest_invocations == 0
        && guest_delta.apps_ingest_invocations == 1
        && guest_delta.tier2_verify_invocations == 1
        && plan.classification == TransitionClass::Live
        && plan.reused_products == ["base", "config"]
        && plan.rebuilt_products == ["apps"]
        && plan.restart_units == ["m1-probe.service"]
        && probe_message == expected_msg
        && live_probe_revision == E3_REVISION_TAG
        && negative_cases.iter().all(|c| c.passed)
}

fn classify_e3_transition(
    ctx: &BaselineContext,
    new_apps: &CachedAppsEntry,
) -> crate::classify::PlanReport {
    let built_digests = BuiltProductDigests {
        policy_epoch: ctx.seed.policy_epoch,
        base_erofs_verity_digest: ctx.base.base_erofs_verity_digest.clone(),
        kernel_sha256: format!("sha256:{}", ctx.vmlinuz_sha256),
        initrd_sha256: format!("sha256:{}", ctx.initrd_sha256),
        microcode_sha256: None,
        cmdline_policy: None,
        base_abi_id: ctx.base.base_abi_id.clone(),
        apps_erofs_verity_digest: new_apps.apps_erofs_verity_digest.clone(),
        apps_requires_base: new_apps.requires_base.clone(),
        apps_entries: ctx.seed.products.apps.entries.clone(),
        config_erofs_verity_digest: ctx.config.config_erofs_verity_digest.clone(),
    };
    plan_against_seed(
        &ctx.seed,
        &ctx.rendered,
        Some(&ctx.rendered),
        Some(&built_digests),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &[],
    )
}

fn verify_e3_tier2_live_probe(
    appliance: &mut WarmAppliance,
    host_counters: &mut HostCounters,
    ctx: &BaselineContext,
    e3_bytes: &[u8],
    e3_sha: &str,
) -> Result<(String, String)> {
    host_counters.rpc_verify_tier2_calls += 1;
    let (v_payload, _, _) = appliance.call_ok(
        &AgentRequest::VerifyTier2 {
            seed_json_b64: encode_base64(e3_bytes),
            expected_seed_sha256: e3_sha.to_string(),
            pubkey_hex: hex::encode(ctx.pk),
            expected_host: ctx.linked.host_name.clone(),
            expected_target: ctx.linked.target.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::Tier2Verified {
        base_mount_ok,
        apps_mount_ok,
        config_mount_ok,
        probe_response_raw,
        probe_message,
        boot_json_runners,
        health_probe_ok,
        ..
    } = v_payload
    else {
        bail!("unexpected E3 VerifyTier2 payload");
    };
    ensure!(
        base_mount_ok && apps_mount_ok && config_mount_ok && health_probe_ok,
        "E3 Tier 2 mount/health check failed"
    );
    ensure!(
        boot_json_runners == ctx.linked.boot_blockers.len(),
        "E3 boot.json runners mismatch"
    );
    let parsed_resp: serde_json::Value =
        serde_json::from_str(&probe_response_raw).context("parsing E3 live probe JSON")?;
    let live_probe_revision = parsed_resp
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok((probe_message, live_probe_revision))
}

fn run_e3_negatives(
    appliance: &mut WarmAppliance,
    ctx: &BaselineContext,
    new_apps: &CachedAppsEntry,
    app_binary_rel: &str,
) -> Result<Vec<E3CaseOutcome>> {
    let mut outcomes = Vec::new();

    // 1. Real ELF ABI mismatch (missing DT_NEEDED, GCC_99.0 VERNEED/VERDEF, /nix/store PT_INTERP).
    let (abi_payload, _, _) = appliance.call_ok(
        &AgentRequest::CheckAbiNegative {
            base_erofs_verity_digest: ctx.base.base_erofs_verity_digest.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::AbiNegativeChecked { rejected, detail } = abi_payload else {
        bail!("unexpected CheckAbiNegative payload");
    };
    outcomes.push(E3CaseOutcome {
        id: "e3-neg-abi-elf-mismatch".into(),
        passed: rejected,
        detail,
    });

    // 2. Signed Seed ABI mismatch (apps.requires_base != base.abi_id rejected before mount).
    let mut bad_apps = new_apps.clone();
    bad_apps.requires_base = format!("sha256:{}", "f".repeat(64));
    let bad_unsigned = assemble_unsigned_seed(
        &ctx.linked,
        &ctx.rendered,
        &ctx.base,
        &bad_apps,
        &ctx.config,
        &ctx.vmlinuz_sha256,
        &ctx.initrd_sha256,
        &ctx.lock_sha256,
        &ctx.app_name,
        ctx.app_entry.clone(),
    );
    let (_, bad_bytes, bad_sha) = sign_seed(bad_unsigned, &ctx.sk, KEY_ID)?;
    let abi_seed_resp = appliance.call(
        &AgentRequest::VerifyTier2 {
            seed_json_b64: encode_base64(&bad_bytes),
            expected_seed_sha256: bad_sha,
            pubkey_hex: hex::encode(ctx.pk),
            expected_host: ctx.linked.host_name.clone(),
            expected_target: ctx.linked.target.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let seed_abi_ok =
        !abi_seed_resp.ok && abi_seed_resp.error_kind.as_deref() == Some("abi_mismatch");
    outcomes.push(E3CaseOutcome {
        id: "e3-neg-abi-seed-mismatch".into(),
        passed: seed_abi_ok,
        detail: format!(
            "kind={:?} error={}",
            abi_seed_resp.error_kind,
            abi_seed_resp.error.as_deref().unwrap_or("none")
        ),
    });

    // 3. Real mounted verified composefs apps image containing depth-independent escaping symlink.
    let (esc_payload, _, _) = appliance.call_ok(
        &AgentRequest::CheckAppRefEscape {
            app_name: ctx.app_name.clone(),
            app_binary_rel: app_binary_rel.to_string(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::AppRefEscapeChecked { rejected, detail } = esc_payload else {
        bail!("unexpected CheckAppRefEscape payload");
    };
    outcomes.push(E3CaseOutcome {
        id: "e3-neg-appref-symlink-escape".into(),
        passed: rejected,
        detail,
    });

    Ok(outcomes)
}
