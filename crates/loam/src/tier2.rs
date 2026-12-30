use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use loam_core::app_ref::AppEntry;
use loam_core::rpc::{AgentCounters, AgentRequest, encode_base64};
use loam_core::seed::{SeedManifest, TrustExpectation, sign_seed};
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::Serialize;

use crate::appliance::{DEFAULT_RPC_TIMEOUT, HostCounters};
use crate::build::{assemble_unsigned_seed, extract_probe_app_contract, extract_tier2_summary};
use crate::builder::create_unique_subdir;
use crate::cache::CACHE_INDEX_FILENAME;
use crate::cache::{CachedAppsEntry, CachedBaseEntry, CachedConfigEntry};
use crate::classify::{BuiltProductDigests, TransitionClass, plan_against_seed};
use crate::initrd::pack_tier3_assets;
use crate::ir::LinkedHost;
use crate::linker::{
    compile_manifest_file, compile_manifest_str_in_dir, decode_manifest_str, manifest_fixture_dir,
};
use crate::render::{RenderedConfig, render_config_with_base_inputs};
use crate::resolver::{ProductCacheKeys, WarmProductSession};
use crate::scratch::{confine_scratch_path, ensure_confined_dir};
use crate::seed_lock::{SeedLock, VerifiedSeedCache};
use crate::tier2_e3::{E3AppEditReport, run_e3_app_edit_and_negatives};
use crate::tier3::{KEY_ID, ensure_host_signing_key, validate_lock_satisfies_base_packages};
use crate::tier3_probe::TIER3_PROBE_SCRIPT;

const E2_ITERATIONS: usize = 30;
const E2_P95_BUDGET_MS: f64 = 2000.0;

#[derive(Debug, Clone, Serialize)]
pub struct ColdStartTimingsMs {
    pub appliance_boot_ms: f64,
    pub base_build_ms: f64,
    pub apps_build_ms: f64,
    pub baseline_config_and_verify_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct E2BenchmarkReport {
    pub passed: bool,
    pub run_id: String,
    pub iterations: usize,
    pub distinct_config_digests: usize,
    pub p95_budget_ms: f64,
    pub min_ms: f64,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub samples_ms: Vec<f64>,
    pub base_digest_unchanged: bool,
    pub apps_digest_unchanged: bool,
    pub all_live_citing_message: bool,
    pub host_delta: HostCounters,
    pub guest_delta: AgentCounters,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tier2SuiteReport {
    pub ok: bool,
    pub work_dir: String,
    pub host: String,
    pub target: String,
    pub kernel_release: String,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub baseline_apps_erofs_verity_digest: String,
    pub baseline_config_erofs_verity_digest: String,
    pub cold_start_ms: ColdStartTimingsMs,
    pub e2: E2BenchmarkReport,
    pub e3: E3AppEditReport,
    pub total_host_counters: HostCounters,
    pub total_guest_counters: AgentCounters,
}

pub(crate) struct BaselineContext {
    pub manifest_file: String,
    pub manifest_dir: PathBuf,
    pub manifest_src: String,
    pub linked: LinkedHost,
    pub rendered: RenderedConfig,
    pub base: CachedBaseEntry,
    pub apps: CachedAppsEntry,
    pub config: CachedConfigEntry,
    pub cache_keys: ProductCacheKeys,
    pub seed: SeedManifest,
    pub vmlinuz_sha256: String,
    pub initrd_sha256: String,
    pub lock_sha256: String,
    pub app_name: String,
    pub app_entry: AppEntry,
    pub expected_msg: String,
    pub sk: [u8; 32],
    pub pk: [u8; 32],
}

struct PreparedSuite {
    run_dir: PathBuf,
    manifest_file: String,
    manifest_dir: PathBuf,
    manifest_src: String,
    linked: LinkedHost,
    rendered: RenderedConfig,
    lock: SeedLock,
    lock_sha256: String,
    verified: VerifiedSeedCache,
    vendor_baseline: VendorUnitsBaseline,
    app_name: String,
    app_entry: AppEntry,
    expected_msg: String,
    sk: [u8; 32],
    pk: [u8; 32],
    sess: WarmProductSession,
}

/// Runs the Milestone 1 Tier 2 (`--tier userspace`) executable suite through
/// the unified production `WarmProductSession` resolver (`E2` + `E3`, S3).
pub fn run_tier2_userspace_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<Tier2SuiteReport> {
    let mut host_counters = HostCounters::default();
    let mut prep =
        prepare_and_boot_tier2_suite(manifest_path, lock_path, scratch_dir, &mut host_counters)?;
    let kernel_release = prep.sess.appliance()?.kernel_release().to_string();

    let (ctx, cold_start_ms) = build_cold_baseline(&mut prep, &mut host_counters)?;
    let e2 = run_e2_warm_config_benchmark(
        &mut prep.sess,
        &mut host_counters,
        &ctx,
        &prep.lock,
        &prep.vendor_baseline,
    )?;
    let e3 = run_e3_app_edit_and_negatives(
        &mut prep.sess,
        &mut host_counters,
        &ctx,
        &prep.lock,
        &prep.vendor_baseline,
    )?;

    let total_guest_counters = prep.sess.quiesce_and_commit(&prep.sk)?;
    Ok(Tier2SuiteReport {
        ok: e2.passed && e3.passed,
        work_dir: prep.run_dir.display().to_string(),
        host: ctx.linked.host_name,
        target: ctx.linked.target,
        kernel_release,
        base_erofs_verity_digest: ctx.base.base_erofs_verity_digest,
        base_abi_id: ctx.base.base_abi_id,
        baseline_apps_erofs_verity_digest: ctx.apps.apps_erofs_verity_digest,
        baseline_config_erofs_verity_digest: ctx.config.config_erofs_verity_digest,
        cold_start_ms,
        e2,
        e3,
        total_host_counters: host_counters,
        total_guest_counters,
    })
}

fn prepare_and_boot_tier2_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    host_counters: &mut HostCounters,
) -> Result<PreparedSuite> {
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;

    let manifest_src = fs::read_to_string(manifest_path)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    let manifest_file = manifest_path.display().to_string();
    let manifest_dir = manifest_fixture_dir(manifest_path);
    let linked = compile_manifest_file(manifest_path)
        .map_err(|diags| anyhow::anyhow!("manifest compilation failed: {diags:?}"))?;
    let (lock, lock_sha256, lock_dir) = SeedLock::from_file(lock_path)?;
    validate_lock_satisfies_base_packages(&linked, &lock)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified = lock.verify_cache(&cache_dir, &lock_dir)?;
    let vendor_baseline = linked.vendor_units_baseline.clone();
    let (sk, pk) = ensure_host_signing_key(&scratch_dir)?;

    let run_dir = create_unique_subdir(&scratch_dir, "tier2")?;
    let store_disk = run_dir.join("seed-store.ext4");
    let cache_index_path = run_dir.join(CACHE_INDEX_FILENAME);
    let sess = WarmProductSession::start(
        &scratch_dir,
        &tmpdir,
        &run_dir,
        store_disk,
        Some(cache_index_path),
        &lock,
        &verified,
        &vendor_baseline,
        &pk,
        host_counters,
    )?;

    host_counters.config_render_count += 1;
    let rendered = render_config_with_base_inputs(&linked, &sess.staged_workspace, &lock)?;
    let (app_name, app_entry, expected_msg) = extract_probe_app_contract(&linked, &rendered)?;

    Ok(PreparedSuite {
        run_dir,
        manifest_file,
        manifest_dir,
        manifest_src,
        linked,
        rendered,
        lock,
        lock_sha256,
        verified,
        vendor_baseline,
        app_name,
        app_entry,
        expected_msg,
        sk,
        pk,
        sess,
    })
}

fn build_cold_baseline(
    prep: &mut PreparedSuite,
    host_counters: &mut HostCounters,
) -> Result<(BaselineContext, ColdStartTimingsMs)> {
    let empty_raw = BTreeMap::new();
    let empty_b64 = BTreeMap::new();
    let resolved = prep.sess.resolve_products(
        host_counters,
        &prep.linked,
        &prep.rendered,
        &prep.lock,
        &prep.vendor_baseline,
        &prep.app_name,
        &prep.app_entry,
        &empty_raw,
        &empty_b64,
    )?;

    let verify_start = Instant::now();
    let expectation = TrustExpectation {
        host: prep.linked.host_name.clone(),
        target: prep.linked.target.clone(),
    };
    let tier3_assets = pack_tier3_assets(
        &prep.verified.arch,
        &prep.sess.loam_init,
        &prep.pk,
        &expectation,
        &resolved.base.finalize.tier3_modules,
        Some((
            TIER3_PROBE_SCRIPT.as_bytes(),
            &prep.lock.rustup_offline_fixture.toolchain,
        )),
        false,
        &prep.run_dir.join("boot-tier3"),
    )?;
    let unsigned = assemble_unsigned_seed(
        &prep.linked,
        &prep.rendered,
        &resolved.base,
        &resolved.apps,
        &resolved.config,
        &tier3_assets.vmlinuz_sha256,
        &tier3_assets.initrd_sha256,
        &prep.lock_sha256,
        &prep.app_name,
        prep.app_entry.clone(),
    );
    let (baseline_seed, baseline_bytes, baseline_sha) = sign_seed(unsigned, &prep.sk, KEY_ID)?;

    host_counters.rpc_verify_tier2_calls += 1;
    let (v_payload, _, _) = prep.sess.appliance_mut()?.call_ok(
        &AgentRequest::VerifyTier2 {
            seed_json_b64: encode_base64(&baseline_bytes),
            expected_seed_sha256: baseline_sha,
            pubkey_hex: hex::encode(prep.pk),
            expected_host: prep.linked.host_name.clone(),
            expected_target: prep.linked.target.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    extract_tier2_summary(
        v_payload,
        &prep.expected_msg,
        prep.linked.boot_blockers.len(),
    )?;
    let baseline_config_and_verify_ms =
        resolved.config_ms + verify_start.elapsed().as_secs_f64() * 1000.0;

    let ctx = BaselineContext {
        manifest_file: prep.manifest_file.clone(),
        manifest_dir: prep.manifest_dir.clone(),
        manifest_src: prep.manifest_src.clone(),
        linked: prep.linked.clone(),
        rendered: prep.rendered.clone(),
        base: resolved.base,
        apps: resolved.apps,
        config: resolved.config,
        cache_keys: resolved.cache_keys,
        seed: baseline_seed,
        vmlinuz_sha256: tier3_assets.vmlinuz_sha256,
        initrd_sha256: tier3_assets.initrd_sha256,
        lock_sha256: prep.lock_sha256.clone(),
        app_name: prep.app_name.clone(),
        app_entry: prep.app_entry.clone(),
        expected_msg: prep.expected_msg.clone(),
        sk: prep.sk,
        pk: prep.pk,
    };
    Ok((
        ctx,
        ColdStartTimingsMs {
            appliance_boot_ms: prep.sess.appliance_boot_ms,
            base_build_ms: resolved.base_ms,
            apps_build_ms: resolved.apps_ms,
            baseline_config_and_verify_ms,
        },
    ))
}

struct E2IterationOutcome {
    elapsed_ms: f64,
    config_digest: String,
    signed: SeedManifest,
    rendered: RenderedConfig,
    live_citing_message: bool,
    base_unchanged: bool,
    apps_unchanged: bool,
}

#[allow(clippy::too_many_arguments)]
fn run_single_e2_iteration(
    sess: &mut WarmProductSession,
    host_counters: &mut HostCounters,
    ctx: &BaselineContext,
    lock: &SeedLock,
    vendor_baseline: &VendorUnitsBaseline,
    base_doc: &crate::schema::HostManifest,
    prev_seed: &SeedManifest,
    prev_rendered: &RenderedConfig,
    msg: &str,
    idx: usize,
) -> Result<E2IterationOutcome> {
    let iter_start = Instant::now();

    let mut edited_doc = base_doc.clone();
    edited_doc
        .modules
        .app_service
        .as_mut()
        .context("baseline manifest missing [modules.app_service]")?
        .message = msg.to_string();
    let edited_toml = toml::to_string(&edited_doc).context("serializing E2 edited manifest")?;

    let linked = compile_manifest_str_in_dir(&ctx.manifest_file, &edited_toml, &ctx.manifest_dir)
        .map_err(|d| anyhow::anyhow!("E2 iter {idx} compile failed: {d:?}"))?;
    host_counters.config_render_count += 1;
    let rendered = render_config_with_base_inputs(&linked, &sess.staged_workspace, lock)?;

    // S3: execute the EXACT production product resolver on every E2 iteration!
    let resolved = sess.resolve_products(
        host_counters,
        &linked,
        &rendered,
        lock,
        vendor_baseline,
        &ctx.app_name,
        &ctx.app_entry,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    ensure!(
        resolved.cache_reused == vec!["base".to_string(), "apps".to_string()]
            && resolved.cache_rebuilt == vec!["config".to_string()],
        "E2 iter {idx}: expected base+apps cache reuse and config rebuild, got reused={:?} rebuilt={:?}",
        resolved.cache_reused,
        resolved.cache_rebuilt
    );

    let built_digests = BuiltProductDigests {
        policy_epoch: prev_seed.policy_epoch,
        base_erofs_verity_digest: resolved.base.base_erofs_verity_digest.clone(),
        kernel_sha256: format!("sha256:{}", ctx.vmlinuz_sha256),
        initrd_sha256: format!("sha256:{}", ctx.initrd_sha256),
        microcode_sha256: None,
        cmdline_policy: None,
        base_abi_id: resolved.base.base_abi_id.clone(),
        apps_erofs_verity_digest: resolved.apps.apps_erofs_verity_digest.clone(),
        apps_requires_base: resolved.apps.requires_base.clone(),
        apps_entries: prev_seed.products.apps.entries.clone(),
        config_erofs_verity_digest: resolved.config.config_erofs_verity_digest.clone(),
    };
    let plan = plan_against_seed(
        prev_seed,
        &rendered,
        Some(prev_rendered),
        Some(&built_digests),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &[],
    );
    let cites_message = plan
        .reasons
        .iter()
        .any(|r| r.field == "[modules.app_service].message");
    let live_citing_message = plan.classification == TransitionClass::Live
        && cites_message
        && plan.reused_products == vec!["base".to_string(), "apps".to_string()]
        && plan.rebuilt_products == vec!["config".to_string()]
        && plan.restart_units == vec!["m1-probe.service".to_string()];

    let unsigned = assemble_unsigned_seed(
        &linked,
        &rendered,
        &resolved.base,
        &resolved.apps,
        &resolved.config,
        &ctx.vmlinuz_sha256,
        &ctx.initrd_sha256,
        &ctx.lock_sha256,
        &ctx.app_name,
        ctx.app_entry.clone(),
    );
    let (signed, signed_bytes, seed_sha256) = sign_seed(unsigned, &ctx.sk, KEY_ID)?;
    let base_unchanged =
        signed.products.base.erofs_verity_digest == ctx.base.base_erofs_verity_digest;
    let apps_unchanged =
        signed.products.apps.erofs_verity_digest == ctx.apps.apps_erofs_verity_digest;

    host_counters.rpc_verify_tier2_calls += 1;
    let (v_payload, _, _) = sess.appliance_mut()?.call_ok(
        &AgentRequest::VerifyTier2 {
            seed_json_b64: encode_base64(&signed_bytes),
            expected_seed_sha256: seed_sha256,
            pubkey_hex: hex::encode(ctx.pk),
            expected_host: linked.host_name.clone(),
            expected_target: linked.target.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    extract_tier2_summary(v_payload, msg, linked.boot_blockers.len())?;

    Ok(E2IterationOutcome {
        elapsed_ms: iter_start.elapsed().as_secs_f64() * 1000.0,
        config_digest: resolved.config.config_erofs_verity_digest,
        signed,
        rendered,
        live_citing_message,
        base_unchanged,
        apps_unchanged,
    })
}

fn run_e2_warm_config_benchmark(
    sess: &mut WarmProductSession,
    host_counters: &mut HostCounters,
    ctx: &BaselineContext,
    lock: &SeedLock,
    vendor_baseline: &VendorUnitsBaseline,
) -> Result<E2BenchmarkReport> {
    let run_id = format!(
        "p{}-t{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );
    let (base_doc, _) = decode_manifest_str(&ctx.manifest_file, &ctx.manifest_src)
        .map_err(|d| anyhow::anyhow!("decoding baseline manifest: {d:?}"))?;

    let host_before = host_counters.clone();
    let guest_before = sess.appliance()?.latest_guest_counters().clone();

    let mut prev_seed = ctx.seed.clone();
    let mut prev_rendered = ctx.rendered.clone();
    let mut distinct_digests = BTreeSet::new();
    let mut samples_ms = Vec::with_capacity(E2_ITERATIONS);
    let mut all_live_citing_message = true;
    let mut base_unchanged = true;
    let mut apps_unchanged = true;

    for idx in 1..=E2_ITERATIONS {
        let msg = format!("m1-bench-{run_id}-{idx:02}");
        let outcome = run_single_e2_iteration(
            sess,
            host_counters,
            ctx,
            lock,
            vendor_baseline,
            &base_doc,
            &prev_seed,
            &prev_rendered,
            &msg,
            idx,
        )?;
        distinct_digests.insert(outcome.config_digest);
        samples_ms.push(outcome.elapsed_ms);
        all_live_citing_message &= outcome.live_citing_message;
        base_unchanged &= outcome.base_unchanged;
        apps_unchanged &= outcome.apps_unchanged;
        prev_seed = outcome.signed;
        prev_rendered = outcome.rendered;
    }

    let host_delta = host_counters.delta_since(&host_before);
    let guest_delta = sess
        .appliance()?
        .latest_guest_counters()
        .delta_since(&guest_before);
    let (min_ms, median_ms, p95_ms, max_ms) = summarize_timings_ms(&samples_ms)?;

    let passed = evaluate_e2_benchmark(
        distinct_digests.len(),
        &host_delta,
        &guest_delta,
        base_unchanged,
        apps_unchanged,
        all_live_citing_message,
        p95_ms,
    );
    let detail = format!(
        "{} distinct config digests, renders={}, guest_ingests={}, tier2_verifies={}, cache_checks={}, pacman={}, cargo={}, median={:.1}ms, p95={:.1}ms (budget < {:.0}ms)",
        distinct_digests.len(),
        host_delta.config_render_count,
        guest_delta.config_ingest_invocations,
        guest_delta.tier2_verify_invocations,
        host_delta.rpc_has_image_calls,
        host_delta.host_pacman_invocations + guest_delta.pacman_invocations,
        host_delta.host_cargo_invocations + guest_delta.cargo_invocations,
        median_ms,
        p95_ms,
        E2_P95_BUDGET_MS,
    );

    Ok(E2BenchmarkReport {
        passed,
        run_id,
        iterations: E2_ITERATIONS,
        distinct_config_digests: distinct_digests.len(),
        p95_budget_ms: E2_P95_BUDGET_MS,
        min_ms,
        median_ms,
        p95_ms,
        max_ms,
        samples_ms,
        base_digest_unchanged: base_unchanged,
        apps_digest_unchanged: apps_unchanged,
        all_live_citing_message,
        host_delta,
        guest_delta,
        detail,
    })
}

pub fn nearest_rank_percentile_ms(samples_ms: &[f64], percentile: f64) -> Result<f64> {
    ensure!(
        !samples_ms.is_empty(),
        "timing sample slice cannot be empty"
    );
    ensure!(
        (0.0..=100.0).contains(&percentile),
        "percentile {percentile} out of range 0..=100"
    );
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((percentile / 100.0) * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    Ok(sorted[idx])
}

fn summarize_timings_ms(samples_ms: &[f64]) -> Result<(f64, f64, f64, f64)> {
    ensure!(!samples_ms.is_empty(), "empty samples");
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(f64::total_cmp);
    let min_ms = sorted[0];
    let max_ms = sorted[sorted.len() - 1];
    let median_ms = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    let p95_ms = nearest_rank_percentile_ms(&sorted, 95.0)?;
    Ok((min_ms, median_ms, p95_ms, max_ms))
}

pub fn evaluate_e2_benchmark(
    distinct_config_digests: usize,
    host_delta: &HostCounters,
    guest_delta: &AgentCounters,
    base_unchanged: bool,
    apps_unchanged: bool,
    all_live_citing_message: bool,
    p95_ms: f64,
) -> bool {
    distinct_config_digests == E2_ITERATIONS
        && host_delta.config_render_count == E2_ITERATIONS as u64
        && host_delta.rpc_has_image_calls == (E2_ITERATIONS as u64 * 2)
        && host_delta.rpc_ingest_config_calls == E2_ITERATIONS as u64
        && host_delta.rpc_verify_tier2_calls == E2_ITERATIONS as u64
        && host_delta.host_pacman_invocations == 0
        && host_delta.host_cargo_invocations == 0
        && host_delta.rpc_build_base_calls == 0
        && host_delta.rpc_build_apps_calls == 0
        && guest_delta.config_ingest_invocations == E2_ITERATIONS as u64
        && guest_delta.tier2_verify_invocations == E2_ITERATIONS as u64
        && guest_delta.pacman_invocations == 0
        && guest_delta.cargo_invocations == 0
        && guest_delta.base_ingest_invocations == 0
        && guest_delta.apps_ingest_invocations == 0
        && base_unchanged
        && apps_unchanged
        && all_live_citing_message
        && p95_ms < E2_P95_BUDGET_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_p95_matches_spec_index_28_for_30_samples() {
        let mut samples: Vec<f64> = (1..=30).map(|n| n as f64 * 10.0).collect();
        samples.reverse();
        let p95 = nearest_rank_percentile_ms(&samples, 95.0).unwrap();
        assert!((p95 - 290.0).abs() < f64::EPSILON);

        let (min_ms, median_ms, p95_sum, max_ms) = summarize_timings_ms(&samples).unwrap();
        assert!((min_ms - 10.0).abs() < f64::EPSILON);
        assert!((median_ms - 155.0).abs() < f64::EPSILON);
        assert!((p95_sum - 290.0).abs() < f64::EPSILON);
        assert!((max_ms - 300.0).abs() < f64::EPSILON);
    }

    #[test]
    fn e2_evaluator_rejects_cache_hits_or_budget_overrun_or_pacman() {
        let ok_host = HostCounters {
            host_pacman_invocations: 0,
            host_cargo_invocations: 0,
            config_render_count: 30,
            rpc_has_image_calls: 60,
            rpc_build_base_calls: 0,
            rpc_build_apps_calls: 0,
            rpc_ingest_config_calls: 30,
            rpc_verify_tier2_calls: 30,
        };
        let ok_guest = AgentCounters {
            pacman_invocations: 0,
            cargo_invocations: 0,
            base_ingest_invocations: 0,
            apps_ingest_invocations: 0,
            config_ingest_invocations: 30,
            tier2_verify_invocations: 30,
        };
        assert!(evaluate_e2_benchmark(
            30, &ok_host, &ok_guest, true, true, true, 420.0
        ));
        assert!(!evaluate_e2_benchmark(
            29, &ok_host, &ok_guest, true, true, true, 420.0
        ));
        assert!(!evaluate_e2_benchmark(
            30, &ok_host, &ok_guest, true, true, true, 2000.0
        ));
        let mut bad_guest = ok_guest.clone();
        bad_guest.pacman_invocations = 1;
        assert!(!evaluate_e2_benchmark(
            30, &ok_host, &bad_guest, true, true, true, 420.0
        ));
        let mut skipped_ingest = ok_guest;
        skipped_ingest.config_ingest_invocations = 29;
        assert!(!evaluate_e2_benchmark(
            30,
            &ok_host,
            &skipped_ingest,
            true,
            true,
            true,
            420.0
        ));
    }
}
