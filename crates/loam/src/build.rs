use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use loam_core::app_ref::AppEntry;
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::{AgentCounters, AgentPayload, AgentRequest, encode_base64};
use loam_core::seed::{
    AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedManifest,
    SeedProducts, StateProduct, TrustExpectation, UnsignedSeedManifest, sha256_hex,
    sign_domain_payload, sign_seed, verify_domain_payload, verify_seed,
};
use serde::{Deserialize, Serialize};

use crate::appliance::{DEFAULT_RPC_TIMEOUT, HostCounters};
use crate::builder::create_unique_subdir;
use crate::cache::{CACHE_INDEX_FILENAME, CachedAppsEntry, CachedBaseEntry, CachedConfigEntry};
use crate::classify::{
    BuildReason, BuiltProductDigests, PlanReport, TransitionClass, plan_against_seed,
    plan_between_configs, plan_initial,
};
use crate::initrd::pack_tier3_assets;
use crate::ir::{LinkedHost, UnitExec};
use crate::linker::compile_manifest_file;
use crate::modules::app_service;
use crate::render::{RenderedConfig, render_config_with_base_inputs};
use crate::resolver::{ProductCacheKeys, ResolvedProducts, WarmProductSession};
use crate::scratch::{confine_scratch_path, ensure_confined_dir, write_atomic_scratch_file_group};
use crate::seed_lock::SeedLock;
use crate::tier3::{
    KEY_ID, ensure_host_signing_key, validate_lock_satisfies_base_packages, validate_m1_tier3_apps,
};
use crate::tier3_probe::TIER3_PROBE_SCRIPT;

const BUILD_ATTESTATION_SCHEMA: u32 = 1;
const BUILD_ATTESTATION_SIGN_DOMAIN: &[u8] = b"loam/build-attestation/v1\0";

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub manifest_path: PathBuf,
    pub lock_path: PathBuf,
    pub scratch_dir: PathBuf,
    pub out_dir: Option<PathBuf>,
    pub against_seed: Option<PathBuf>,
    pub against_pubkey: Option<PathBuf>,
    pub against_manifest: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildTimingsMs {
    pub total_ms: f64,
    pub appliance_boot_ms: f64,
    pub base_ms: f64,
    pub apps_ms: f64,
    pub config_ms: f64,
    pub tier2_verify_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tier2Summary {
    pub base_mount_ok: bool,
    pub apps_mount_ok: bool,
    pub config_mount_ok: bool,
    pub resolved_exec: String,
    pub probe_message: String,
    pub boot_json_runners: usize,
    pub health_probe_ok: bool,
}

/// Authenticated build evidence emitted alongside `seed.json` binding the
/// signed seed to the exact candidate manifest's `base_inputs_digest`,
/// `apps_inputs_digest`, `boot_critical_digest`, and `state_digest` (R2-1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildAttestation {
    pub schema: u32,
    pub seed_sha256: String,
    pub host: String,
    pub target: String,
    pub base_inputs_digest: String,
    pub apps_inputs_digest: String,
    pub boot_critical_digest: String,
    pub state_digest: String,
    pub base_erofs_verity_digest: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub base_abi_id: String,
    pub apps_erofs_verity_digest: String,
    pub apps_requires_base: String,
    pub config_erofs_verity_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedBuildAttestation {
    #[serde(flatten)]
    payload: BuildAttestation,
    signature: String,
}

impl BuildAttestation {
    pub fn to_signed_bytes(&self, sk: &[u8; 32]) -> Result<Vec<u8>> {
        ensure!(
            self.schema == BUILD_ATTESTATION_SCHEMA,
            "unsupported build attestation schema {}",
            self.schema
        );
        let jcs = to_jcs_bytes(self)?;
        let signature = sign_domain_payload(BUILD_ATTESTATION_SIGN_DOMAIN, &jcs, sk);
        let signed = SignedBuildAttestation {
            payload: self.clone(),
            signature,
        };
        serde_json::to_vec_pretty(&signed).context("serializing signed build attestation")
    }

    pub fn verify_signed_bytes(raw: &[u8], pk: &[u8; 32]) -> Result<Self> {
        let parsed: SignedBuildAttestation =
            serde_json::from_slice(raw).context("parsing signed build-attestation.json")?;
        ensure!(
            parsed.payload.schema == BUILD_ATTESTATION_SCHEMA,
            "unsupported build attestation schema {}",
            parsed.payload.schema
        );
        let jcs = to_jcs_bytes(&parsed.payload)?;
        verify_domain_payload(BUILD_ATTESTATION_SIGN_DOMAIN, &jcs, &parsed.signature, pk)
            .context("build-attestation.json Ed25519 signature verification failed")?;
        Ok(parsed.payload)
    }
}

/// Verifies a signed candidate `seed.json` AND its paired signed
/// `build-attestation.json` against the candidate manifest's rendered metadata,
/// declared app entries, and `base`/`apps` input digests (R2-1).
pub fn verify_candidate_seed_and_attestation(
    seed_bytes: &[u8],
    attestation_bytes: &[u8],
    pk: &[u8; 32],
    cand_rendered: &RenderedConfig,
) -> Result<BuiltProductDigests> {
    let seed_sha256 = sha256_hex(seed_bytes);
    let expect = TrustExpectation {
        host: cand_rendered.host_name.clone(),
        target: cand_rendered.target.clone(),
    };
    let seed = verify_seed(seed_bytes, &seed_sha256, pk, &expect, None)
        .context("authenticating candidate seed.json")?;

    ensure!(
        seed.products.config.erofs_verity_digest == cand_rendered.config_erofs_verity_digest,
        "candidate seed config digest '{}' != rendered '{}'",
        seed.products.config.erofs_verity_digest,
        cand_rendered.config_erofs_verity_digest
    );
    ensure!(
        seed.products.config.boot_critical_digest == cand_rendered.boot_critical_digest,
        "candidate seed boot_critical_digest '{}' != rendered '{}'",
        seed.products.config.boot_critical_digest,
        cand_rendered.boot_critical_digest
    );
    ensure!(
        seed.products.state.digest == cand_rendered.state_digest,
        "candidate seed state digest '{}' != rendered '{}'",
        seed.products.state.digest,
        cand_rendered.state_digest
    );

    let expected_entries: BTreeMap<String, AppEntry> = cand_rendered
        .apps
        .iter()
        .map(|(name, spec)| {
            (
                name.clone(),
                AppEntry {
                    rel_root: name.clone(),
                    binary: format!("{name}/{}", spec.binary),
                },
            )
        })
        .collect();
    ensure!(
        seed.products.apps.entries == expected_entries,
        "candidate seed apps.entries {:?} != manifest declared apps {:?}",
        seed.products.apps.entries.keys().collect::<Vec<_>>(),
        expected_entries.keys().collect::<Vec<_>>()
    );

    let att = BuildAttestation::verify_signed_bytes(attestation_bytes, pk)?;
    ensure!(
        att.seed_sha256 == seed_sha256,
        "build attestation seed_sha256 '{}' != candidate seed '{}'",
        att.seed_sha256,
        seed_sha256
    );
    ensure!(
        att.host == cand_rendered.host_name && att.target == cand_rendered.target,
        "build attestation host/target ({}/{}) != candidate ({}/{})",
        att.host,
        att.target,
        cand_rendered.host_name,
        cand_rendered.target
    );
    let expected_base_inputs = cand_rendered
        .build_base_inputs_digest
        .as_deref()
        .context(
            "candidate seed attestation verification requires explicit lock and workspace build inputs (pass --lock <seed.lock> and --workspace <dir>)",
        )?;
    ensure!(
        att.base_inputs_digest == expected_base_inputs,
        "build attestation base_inputs_digest '{}' != candidate '{}' (manifest/lock/workspace base inputs diverged)",
        att.base_inputs_digest,
        expected_base_inputs
    );
    ensure!(
        att.apps_inputs_digest == cand_rendered.apps_inputs_digest,
        "build attestation apps_inputs_digest '{}' != candidate '{}' (manifest app inputs diverged)",
        att.apps_inputs_digest,
        cand_rendered.apps_inputs_digest
    );
    ensure!(
        att.boot_critical_digest == cand_rendered.boot_critical_digest
            && att.state_digest == cand_rendered.state_digest
            && att.base_erofs_verity_digest == seed.products.base.erofs_verity_digest
            && att.kernel_sha256 == seed.products.base.kernel_sha256
            && att.initrd_sha256 == seed.products.base.initrd_sha256
            && att.base_abi_id == seed.products.base.abi_id
            && att.apps_erofs_verity_digest == seed.products.apps.erofs_verity_digest
            && att.apps_requires_base == seed.products.apps.requires_base
            && att.config_erofs_verity_digest == seed.products.config.erofs_verity_digest,
        "build attestation product digests diverged from signed candidate seed"
    );

    Ok(BuiltProductDigests::from_seed(&seed))
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildReport {
    pub ok: bool,
    pub host: String,
    pub target: String,
    pub seed_sha256: String,
    pub seed_path: Option<String>,
    pub attestation_path: Option<String>,
    pub store_disk: String,
    pub cache_index_path: String,
    pub cache_reused_products: Vec<String>,
    pub cache_rebuilt_products: Vec<String>,
    pub cache_reasons: Vec<BuildReason>,
    pub classification: TransitionClass,
    pub transition_reused_products: Vec<String>,
    pub transition_rebuilt_products: Vec<String>,
    pub restart_units: Vec<String>,
    pub deferred_next_start_units: Vec<String>,
    pub transition_reasons: Vec<BuildReason>,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub apps_erofs_verity_digest: String,
    pub config_erofs_verity_digest: String,
    pub boot_critical_digest: String,
    pub state_digest: String,
    pub vmlinuz_sha256: String,
    pub tier3_initrd_sha256: String,
    pub cache_keys: ProductCacheKeys,
    pub host_counters: HostCounters,
    pub guest_counters: AgentCounters,
    pub tier2_verified: Tier2Summary,
    pub timings_ms: BuildTimingsMs,
}

pub fn run_loam_build(opts: &BuildOptions) -> Result<BuildReport> {
    let total_start = Instant::now();
    let scratch_dir = ensure_confined_dir(&opts.scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;

    let mut host_counters = HostCounters::default();
    let linked = compile_manifest_file(&opts.manifest_path)
        .map_err(|diags| anyhow::anyhow!("manifest compilation failed: {diags:?}"))?;
    let (lock, lock_sha256, lock_dir) = SeedLock::from_file(&opts.lock_path)?;
    validate_lock_satisfies_base_packages(&linked, &lock)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified = lock.verify_cache(&cache_dir, &lock_dir)?;
    let vendor_baseline = linked.vendor_units_baseline.clone();

    let prev_seed_opt = load_optional_against_seed(opts, &linked)?;
    let (sk, pk) = ensure_host_signing_key(&scratch_dir)?;

    let warm_dir = ensure_confined_dir(&scratch_dir.join("warm-store"))?;
    let store_disk = warm_dir.join("seed-store.ext4");
    let cache_index_path = warm_dir.join(CACHE_INDEX_FILENAME);
    let run_dir = create_unique_subdir(&scratch_dir, "build-runs")?;

    let mut sess = WarmProductSession::start(
        &scratch_dir,
        &tmpdir,
        &run_dir,
        store_disk,
        Some(cache_index_path.clone()),
        &lock,
        &verified,
        &vendor_baseline,
        &pk,
        &mut host_counters,
    )?;

    // S11 & R2-5: Compute rendered config & base_inputs_digest from the exact staged
    // workspace snapshot and selected SeedLock shared with base cache key.
    let prev_rendered_opt = load_optional_prev_manifest(opts, &sess.staged_workspace, &lock)?;
    host_counters.config_render_count += 1;
    let rendered = render_config_with_base_inputs(&linked, &sess.staged_workspace, &lock)?;
    let (probe_app, app_entry, expected_msg) = extract_probe_app_contract(&linked, &rendered)?;

    let empty_raw = BTreeMap::new();
    let empty_b64 = BTreeMap::new();
    let products = sess.resolve_products(
        &mut host_counters,
        &linked,
        &rendered,
        &lock,
        &vendor_baseline,
        &probe_app,
        &app_entry,
        &empty_raw,
        &empty_b64,
    )?;

    finalize_signed_build_report(
        opts,
        sess,
        &run_dir,
        &cache_index_path,
        &linked,
        &rendered,
        &verified,
        &lock.rustup_offline_fixture.toolchain,
        &lock_sha256,
        &probe_app,
        app_entry,
        &expected_msg,
        &sk,
        &pk,
        products,
        prev_seed_opt.as_ref(),
        prev_rendered_opt.as_ref(),
        host_counters,
        total_start,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_signed_build_report(
    opts: &BuildOptions,
    mut sess: WarmProductSession,
    run_dir: &Path,
    cache_index_path: &Path,
    linked: &LinkedHost,
    rendered: &RenderedConfig,
    verified: &crate::seed_lock::VerifiedSeedCache,
    rust_toolchain: &str,
    lock_sha256: &str,
    probe_app: &str,
    app_entry: AppEntry,
    expected_msg: &str,
    sk: &[u8; 32],
    pk: &[u8; 32],
    products: ResolvedProducts,
    prev_seed_opt: Option<&SeedManifest>,
    prev_rendered_opt: Option<&RenderedConfig>,
    mut host_counters: HostCounters,
    total_start: Instant,
) -> Result<BuildReport> {
    let (tier3_assets, signed_manifest, signed_bytes, seed_sha256) = pack_and_sign_seed(
        &verified.arch,
        &sess.loam_init,
        &run_dir.join("boot-tier3"),
        linked,
        rendered,
        &products,
        rust_toolchain,
        lock_sha256,
        probe_app,
        app_entry,
        sk,
        pk,
    )?;

    let (tier2_verified, tier2_verify_ms) = verify_build_in_tier2(
        sess.appliance_mut()?,
        &mut host_counters,
        &signed_bytes,
        &seed_sha256,
        pk,
        linked,
        expected_msg,
    )?;

    let store_disk_str = sess.store_disk.display().to_string();
    let appliance_boot_ms = sess.appliance_boot_ms;
    let guest_counters = sess.quiesce_and_commit(sk)?;

    let built_digests = BuiltProductDigests::from_seed(&signed_manifest);
    let plan = compute_transition_plan(prev_seed_opt, prev_rendered_opt, rendered, &built_digests);
    let ok = !matches!(
        plan.classification,
        TransitionClass::Rejected | TransitionClass::MigrationRequired
    );

    let out_base = match &opts.out_dir {
        Some(dir) => ensure_confined_dir(dir)?,
        None => run_dir.to_path_buf(),
    };
    let seed_dst = out_base.join("seed.json");
    let att_dst = out_base.join("build-attestation.json");

    let report = BuildReport {
        ok,
        host: linked.host_name.clone(),
        target: linked.target.clone(),
        seed_sha256: seed_sha256.clone(),
        seed_path: ok.then(|| seed_dst.display().to_string()),
        attestation_path: ok.then(|| att_dst.display().to_string()),
        store_disk: store_disk_str,
        cache_index_path: cache_index_path.display().to_string(),
        cache_reused_products: products.cache_reused,
        cache_rebuilt_products: products.cache_rebuilt,
        cache_reasons: products.cache_reasons,
        classification: plan.classification,
        transition_reused_products: plan.reused_products,
        transition_rebuilt_products: plan.rebuilt_products,
        restart_units: plan.restart_units,
        deferred_next_start_units: plan.deferred_next_start_units,
        transition_reasons: plan.reasons,
        base_erofs_verity_digest: products.base.base_erofs_verity_digest,
        base_abi_id: products.base.base_abi_id,
        apps_erofs_verity_digest: products.apps.apps_erofs_verity_digest,
        config_erofs_verity_digest: products.config.config_erofs_verity_digest,
        boot_critical_digest: rendered.boot_critical_digest.clone(),
        state_digest: rendered.state_digest.clone(),
        vmlinuz_sha256: tier3_assets.vmlinuz_sha256,
        tier3_initrd_sha256: tier3_assets.initrd_sha256,
        cache_keys: products.cache_keys,
        host_counters,
        guest_counters,
        tier2_verified,
        timings_ms: BuildTimingsMs {
            total_ms: total_start.elapsed().as_secs_f64() * 1000.0,
            appliance_boot_ms,
            base_ms: products.base_ms,
            apps_ms: products.apps_ms,
            config_ms: products.config_ms,
            tier2_verify_ms,
        },
    };

    if ok {
        publish_build_artifacts(
            &out_base,
            &report,
            &signed_bytes,
            rendered,
            &built_digests,
            &seed_sha256,
            sk,
        )?;
    }
    Ok(report)
}

fn verify_build_in_tier2(
    appliance: &mut crate::appliance::WarmAppliance,
    host_counters: &mut HostCounters,
    signed_bytes: &[u8],
    seed_sha256: &str,
    pk: &[u8; 32],
    linked: &LinkedHost,
    expected_msg: &str,
) -> Result<(Tier2Summary, f64)> {
    let verify_start = Instant::now();
    host_counters.rpc_verify_tier2_calls += 1;
    let (v_payload, _, _) = appliance.call_ok(
        &AgentRequest::VerifyTier2 {
            seed_json_b64: encode_base64(signed_bytes),
            expected_seed_sha256: seed_sha256.to_string(),
            pubkey_hex: hex::encode(pk),
            expected_host: linked.host_name.clone(),
            expected_target: linked.target.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let summary = extract_tier2_summary(v_payload, expected_msg, linked.boot_blockers.len())?;
    Ok((summary, verify_start.elapsed().as_secs_f64() * 1000.0))
}

fn publish_build_artifacts(
    out_base: &Path,
    report: &BuildReport,
    signed_bytes: &[u8],
    rendered: &RenderedConfig,
    built_digests: &BuiltProductDigests,
    seed_sha256: &str,
    sk: &[u8; 32],
) -> Result<()> {
    let attestation = BuildAttestation {
        schema: BUILD_ATTESTATION_SCHEMA,
        seed_sha256: seed_sha256.to_string(),
        host: rendered.host_name.clone(),
        target: rendered.target.clone(),
        base_inputs_digest: rendered.base_inputs_digest.clone(),
        apps_inputs_digest: rendered.apps_inputs_digest.clone(),
        boot_critical_digest: rendered.boot_critical_digest.clone(),
        state_digest: rendered.state_digest.clone(),
        base_erofs_verity_digest: built_digests.base_erofs_verity_digest.clone(),
        kernel_sha256: built_digests.kernel_sha256.clone(),
        initrd_sha256: built_digests.initrd_sha256.clone(),
        base_abi_id: built_digests.base_abi_id.clone(),
        apps_erofs_verity_digest: built_digests.apps_erofs_verity_digest.clone(),
        apps_requires_base: built_digests.apps_requires_base.clone(),
        config_erofs_verity_digest: built_digests.config_erofs_verity_digest.clone(),
    };
    let att_bytes = attestation.to_signed_bytes(sk)?;
    let report_bytes = serde_json::to_vec_pretty(report)?;
    write_atomic_scratch_file_group(&[
        (&out_base.join("build-attestation.json"), &att_bytes),
        (&out_base.join("build-report.json"), &report_bytes),
        (&out_base.join("seed.json"), signed_bytes),
    ])?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn pack_and_sign_seed(
    arch: &crate::lock::VerifiedCache,
    loam_init: &Path,
    tier3_out_dir: &Path,
    linked: &LinkedHost,
    rendered: &RenderedConfig,
    products: &ResolvedProducts,
    rust_toolchain: &str,
    lock_sha256: &str,
    probe_app: &str,
    app_entry: AppEntry,
    sk: &[u8; 32],
    pk: &[u8; 32],
) -> Result<(
    crate::initrd::PackedSingleInitrd,
    SeedManifest,
    Vec<u8>,
    String,
)> {
    let expectation = TrustExpectation {
        host: linked.host_name.clone(),
        target: linked.target.clone(),
    };
    let tier3_assets = pack_tier3_assets(
        arch,
        loam_init,
        pk,
        &expectation,
        &products.base.finalize.tier3_modules,
        Some((TIER3_PROBE_SCRIPT.as_bytes(), rust_toolchain)),
        false,
        tier3_out_dir,
    )?;
    let unsigned = assemble_unsigned_seed(
        linked,
        rendered,
        &products.base,
        &products.apps,
        &products.config,
        &tier3_assets.vmlinuz_sha256,
        &tier3_assets.initrd_sha256,
        lock_sha256,
        probe_app,
        app_entry,
    );
    let (signed, signed_bytes, seed_sha256) = sign_seed(unsigned, sk, KEY_ID)?;
    Ok((tier3_assets, signed, signed_bytes, seed_sha256))
}

fn load_optional_prev_manifest(
    opts: &BuildOptions,
    workspace_dir: &Path,
    lock: &SeedLock,
) -> Result<Option<RenderedConfig>> {
    match &opts.against_manifest {
        Some(p) => {
            let l = compile_manifest_file(p)
                .map_err(|diags| anyhow::anyhow!("previous manifest failed: {diags:?}"))?;
            Ok(Some(render_config_with_base_inputs(
                &l,
                workspace_dir,
                lock,
            )?))
        }
        None => Ok(None),
    }
}

fn load_optional_against_seed(
    opts: &BuildOptions,
    linked: &LinkedHost,
) -> Result<Option<SeedManifest>> {
    let Some(seed_path) = &opts.against_seed else {
        return Ok(None);
    };
    let pubkey_path = opts
        .against_pubkey
        .as_ref()
        .context("--pubkey is required when passing --against <seed.json>")?;
    let seed_bytes = fs::read(seed_path)
        .with_context(|| format!("reading --against seed {}", seed_path.display()))?;
    let pk_bytes = fs::read(pubkey_path)
        .with_context(|| format!("reading --pubkey {}", pubkey_path.display()))?;
    let pk: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("pubkey {} must be 32 bytes", pubkey_path.display()))?;
    let expected_sha = sha256_hex(&seed_bytes);
    let expectation = TrustExpectation {
        host: linked.host_name.clone(),
        target: linked.target.clone(),
    };
    let verified = verify_seed(&seed_bytes, &expected_sha, &pk, &expectation, None)
        .context("authenticating --against seed.json")?;
    Ok(Some(verified))
}

fn compute_transition_plan(
    prev_seed: Option<&SeedManifest>,
    prev_rendered: Option<&RenderedConfig>,
    cand_rendered: &RenderedConfig,
    built_digests: &BuiltProductDigests,
) -> PlanReport {
    if let Some(prev) = prev_seed {
        return plan_against_seed(
            prev,
            cand_rendered,
            prev_rendered,
            Some(built_digests),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
    }
    if let Some(prev) = prev_rendered {
        return plan_between_configs(
            prev,
            cand_rendered,
            &BTreeSet::new(),
            Some(&built_digests.base_abi_id),
            Some(&built_digests.base_abi_id),
            Some(&built_digests.apps_requires_base),
            &BTreeMap::new(),
            &[],
        );
    }
    plan_initial(cand_rendered)
}

pub(crate) fn extract_probe_app_contract(
    linked: &LinkedHost,
    rendered: &RenderedConfig,
) -> Result<(String, AppEntry, String)> {
    let probe_unit = rendered
        .units
        .get(app_service::UNIT_NAME)
        .context("manifest missing enabled [modules.app_service] (m1-probe.service)")?;
    let UnitExec::AppRef { app_ref, .. } = &probe_unit.exec else {
        bail!("m1-probe.service must use symbolic UnitExec::AppRef");
    };
    app_ref.validate()?;
    let app_spec = linked
        .apps
        .get(&app_ref.app)
        .with_context(|| format!("undeclared app '{}'", app_ref.app))?;
    validate_m1_tier3_apps(linked, &app_ref.app)?;
    ensure!(
        app_spec.source == "workspace:m1-probe-svc",
        "M1 builder supports only app source 'workspace:m1-probe-svc', got '{}'",
        app_spec.source
    );
    let entry = AppEntry {
        rel_root: app_ref.app.clone(),
        binary: format!("{}/{}", app_ref.app, app_ref.rel_path),
    };
    entry.validate(&app_ref.app)?;
    let msg = probe_unit
        .message
        .clone()
        .context("m1-probe.service missing message")?;
    Ok((app_ref.app.clone(), entry, msg))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_unsigned_seed(
    linked: &LinkedHost,
    rendered: &RenderedConfig,
    base: &CachedBaseEntry,
    apps: &CachedAppsEntry,
    config: &CachedConfigEntry,
    vmlinuz_sha256: &str,
    initrd_sha256: &str,
    lock_sha256: &str,
    app_name: &str,
    app_entry: AppEntry,
) -> UnsignedSeedManifest {
    let mut entries = BTreeMap::new();
    entries.insert(app_name.to_string(), app_entry);
    UnsignedSeedManifest {
        format: 1,
        target: linked.target.clone(),
        host: linked.host_name.clone(),
        policy_epoch: 1,
        products: SeedProducts {
            base: BaseProduct {
                erofs_verity_digest: base.base_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.to_string(),
                kernel_sha256: format!("sha256:{vmlinuz_sha256}"),
                initrd_sha256: format!("sha256:{initrd_sha256}"),
                abi_id: base.base_abi_id.clone(),
                microcode_sha256: None,
                cmdline_policy: None,
            },
            apps: AppsProduct {
                erofs_verity_digest: apps.apps_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.to_string(),
                requires_base: apps.requires_base.clone(),
                entries,
            },
            config: ConfigProduct {
                erofs_verity_digest: config.config_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.to_string(),
                boot_critical_digest: rendered.boot_critical_digest.clone(),
            },
            state: StateProduct {
                digest: rendered.state_digest.clone(),
            },
        },
        evidence: SeedEvidence {
            host_git_rev: None,
            lock_sha256: format!("sha256:{lock_sha256}"),
            built_at: "1970-01-01T00:00:00Z".to_string(),
        },
    }
}

pub(crate) fn extract_tier2_summary(
    payload: AgentPayload,
    expected_message: &str,
    expected_runners: usize,
) -> Result<Tier2Summary> {
    let AgentPayload::Tier2Verified {
        base_mount_ok,
        apps_mount_ok,
        config_mount_ok,
        resolved_exec,
        probe_message,
        boot_json_runners,
        health_probe_ok,
        ..
    } = payload
    else {
        bail!("unexpected VerifyTier2 payload: {payload:?}");
    };
    ensure!(
        base_mount_ok && apps_mount_ok && config_mount_ok && health_probe_ok,
        "Tier 2 verification reported failed mount/health check"
    );
    ensure!(
        probe_message == expected_message,
        "Tier 2 probe message '{probe_message}' != expected '{expected_message}'"
    );
    ensure!(
        boot_json_runners == expected_runners,
        "Tier 2 boot.json runners {boot_json_runners} != expected {expected_runners}"
    );
    Ok(Tier2Summary {
        base_mount_ok,
        apps_mount_ok,
        config_mount_ok,
        resolved_exec,
        probe_message,
        boot_json_runners,
        health_probe_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linker::compile_manifest_str;
    use crate::schema::AppSpec;
    use loam_core::rpc::AgentFinalizeSummary;
    use loam_core::seed::generate_ed25519_keypair;

    fn dummy_finalize() -> AgentFinalizeSummary {
        AgentFinalizeSummary {
            modules_dep_lines: 1,
            tier3_modules: vec![],
            openzfs_version: "2.4.5".into(),
            zfs_features_count: 1,
            vendor_units_files: 1,
            vendor_units_symlinks: 1,
            vendor_units_edges: 1,
            vendor_generators_files: 1,
            vendor_system_conf_files: 0,
            vendor_system_preset_files: 0,
            ld_so_cache_bytes: 1,
            ld_so_cache_entries: 1,
            ca_bundle_bytes: 1,
            vendor_passwd_entries: 1,
            vendor_group_entries: 1,
            pam_files: 27,
            pam_tree_sha256: format!("sha256:{}", "f".repeat(64)),
        }
    }

    fn make_signed_test_candidate(
        linked: &LinkedHost,
        rendered: &RenderedConfig,
        sk: &[u8; 32],
    ) -> (Vec<u8>, Vec<u8>) {
        let base = CachedBaseEntry {
            base_erofs_verity_digest: format!("fsverity-sha256:{}", "a".repeat(64)),
            base_abi_id: format!("sha256:{}", "1".repeat(64)),
            finalize: dummy_finalize(),
        };
        let apps = CachedAppsEntry {
            apps_erofs_verity_digest: format!("fsverity-sha256:{}", "b".repeat(64)),
            requires_base: base.base_abi_id.clone(),
            m1_probe_elf_interp: "/lib64/ld-linux-x86-64.so.2".into(),
            m1_probe_needed: vec!["libc.so.6".into()],
            m1_probe_verneed_count: 1,
        };
        let cfg = CachedConfigEntry {
            config_erofs_verity_digest: rendered.config_erofs_verity_digest.clone(),
        };
        let app_entry = AppEntry {
            rel_root: "m1-probe".into(),
            binary: "m1-probe/bin/m1-probe-svc".into(),
        };
        let unsigned = assemble_unsigned_seed(
            linked,
            rendered,
            &base,
            &apps,
            &cfg,
            &"c".repeat(64),
            &"d".repeat(64),
            &"e".repeat(64),
            "m1-probe",
            app_entry,
        );
        let (_, seed_bytes, seed_sha) = sign_seed(unsigned, sk, KEY_ID).unwrap();
        let att = BuildAttestation {
            schema: BUILD_ATTESTATION_SCHEMA,
            seed_sha256: seed_sha,
            host: rendered.host_name.clone(),
            target: rendered.target.clone(),
            base_inputs_digest: rendered.base_inputs_digest.clone(),
            apps_inputs_digest: rendered.apps_inputs_digest.clone(),
            boot_critical_digest: rendered.boot_critical_digest.clone(),
            state_digest: rendered.state_digest.clone(),
            base_erofs_verity_digest: base.base_erofs_verity_digest.clone(),
            kernel_sha256: format!("sha256:{}", "c".repeat(64)),
            initrd_sha256: format!("sha256:{}", "d".repeat(64)),
            base_abi_id: base.base_abi_id.clone(),
            apps_erofs_verity_digest: apps.apps_erofs_verity_digest.clone(),
            apps_requires_base: apps.requires_base.clone(),
            config_erofs_verity_digest: cfg.config_erofs_verity_digest.clone(),
        };
        (seed_bytes, att.to_signed_bytes(sk).unwrap())
    }

    #[test]
    fn candidate_attestation_rejects_added_package_extra_app_or_tamper() {
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let (lock, _, _) = SeedLock::from_file(&ws_root.join("fixtures/seed.lock")).unwrap();
        let src = include_str!("../../../fixtures/m1-host.toml");
        let linked = compile_manifest_str("fixtures/m1-host.toml", src).unwrap();
        let rendered = render_config_with_base_inputs(&linked, ws_root, &lock).unwrap();
        let (seed_bytes, att_bytes) = make_signed_test_candidate(&linked, &rendered, &sk);

        // Matching candidate passes.
        verify_candidate_seed_and_attestation(&seed_bytes, &att_bytes, &pk, &rendered)
            .expect("matching candidate seed + attestation must verify");

        // R2-5: pure render without lock/workspace build inputs must fail closed!
        let pure_rendered = crate::render::render_config(&linked).unwrap();
        assert!(
            verify_candidate_seed_and_attestation(&seed_bytes, &att_bytes, &pk, &pure_rendered)
                .is_err()
        );

        // S11 & R2-5: changing selected SeedLock (e.g. different Arch snapshot or toolchain)
        // invalidates base_inputs_digest and rejects a stale attestation!
        let mut alt_lock = lock.clone();
        alt_lock.arch_archive.snapshot_date = "2026-12-29".into();
        let alt_lock_rendered =
            render_config_with_base_inputs(&linked, ws_root, &alt_lock).unwrap();
        let err_lock =
            verify_candidate_seed_and_attestation(&seed_bytes, &att_bytes, &pk, &alt_lock_rendered)
                .expect_err("must reject candidate rendered with different lock");
        assert!(err_lock.to_string().contains("base_inputs_digest"));

        // R2-1: adding an undeclared package (`jq`) to candidate manifest MUST reject.
        let mut with_jq = linked.clone();
        with_jq.base_packages.push("jq".into());
        let with_jq_rendered = render_config_with_base_inputs(&with_jq, ws_root, &lock).unwrap();
        let err_jq =
            verify_candidate_seed_and_attestation(&seed_bytes, &att_bytes, &pk, &with_jq_rendered)
                .expect_err("must reject candidate manifest with added package");
        assert!(err_jq.to_string().contains("base_inputs_digest"));

        // S11: changing reviewed vendor baseline contents MUST invalidate base_inputs_digest
        // and reject a stale attestation!
        let mut with_alt_baseline = linked.clone();
        with_alt_baseline
            .vendor_units_baseline
            .allowed_vendor_edges
            .insert("extra-reviewed.target".into());
        let with_alt_rendered =
            render_config_with_base_inputs(&with_alt_baseline, ws_root, &lock).unwrap();
        let err_base =
            verify_candidate_seed_and_attestation(&seed_bytes, &att_bytes, &pk, &with_alt_rendered)
                .expect_err("must reject candidate with changed vendor baseline contents");
        assert!(err_base.to_string().contains("base_inputs_digest"));

        // R2-1: adding a second app to candidate manifest MUST reject.
        let mut with_extra_app = linked;
        with_extra_app.apps.insert(
            "extra".into(),
            AppSpec {
                source: "workspace:extra".into(),
                binary: "bin/extra".into(),
            },
        );
        let with_extra_rendered =
            render_config_with_base_inputs(&with_extra_app, ws_root, &lock).unwrap();
        let err_app = verify_candidate_seed_and_attestation(
            &seed_bytes,
            &att_bytes,
            &pk,
            &with_extra_rendered,
        )
        .expect_err("must reject candidate manifest with extra app");
        assert!(err_app.to_string().contains("apps.entries"));

        // R3-2: mutate ONLY the Ed25519 signature (leaving every payload field
        // identical) and assert the exact signature verification error.
        let mut bad_sig_att: SignedBuildAttestation =
            serde_json::from_slice(&att_bytes).expect("parse signed attestation");
        let flipped = if bad_sig_att.signature.starts_with('0') {
            "1"
        } else {
            "0"
        };
        bad_sig_att.signature = format!("{flipped}{}", &bad_sig_att.signature[1..]);
        let bad_sig_bytes = serde_json::to_vec(&bad_sig_att).unwrap();
        let err_sig =
            verify_candidate_seed_and_attestation(&seed_bytes, &bad_sig_bytes, &pk, &rendered)
                .expect_err("mutated attestation signature must fail verification");
        assert!(
            err_sig
                .to_string()
                .contains("build-attestation.json Ed25519 signature verification failed"),
            "expected signature verification error, got: {err_sig:#}"
        );
    }
}
