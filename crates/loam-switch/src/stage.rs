//! Lock-free immutable staging, `STATX_MNT_ID_UNIQUE` mount provenance
//! verification, retained-fallback state-contract authentication, and Stage A
//! private candidate preflight (`M2_SPEC.md` §5.2, §6.3 step 1, `M2-E8f`).

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_auth::{AuthorizedDeployments, RetainedDeploymentSlot, SEEDS_REL_DIR};
use loam_core::boot_trial::{acquire_store_lock, read_verified_boot_settled};
use loam_core::durable::{
    BoundedFlock, kernel_boot_id, open_confined_dir_under, random_tx_id,
    read_confined_root_owned_file_under, statx_mnt_id_unique, write_atomic_durable_under,
};
use loam_core::etc_reconcile::EtcManifest;
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::{
    BOOT_CONTEXT_SCHEMA, BOOT_VERIFY_SCHEMA, BootContext, BootMode, BootSelection,
    BootVerifyResult, MOUNT_REGISTRY_SCHEMA, VerifiedMountRecord, VerifiedMountRegistry,
};
use loam_core::seed::{
    SeedManifest, TrustExpectation, sha256_hex, strip_digest_prefix, verify_seed,
};
use loam_core::state_contract::{StateContractSpec, authenticate_state_contracts};
use loam_core::units_manifest::UnitsManifest;
use loam_core::vendor_units::{VENDOR_UNITS_INDEX_USR_REL, VendorUnitsIndex};
use rustix::fs::{CWD, RenameFlags, fsync, renameat_with};
use rustix::io::Errno;

use crate::error::{SwitchError, SwitchResult};
use crate::state::{
    BOOT_VERIFY_RESULT_FILE, GENERATIONS_DIR, GcRootPinGuard, MOUNTS_REGISTRY_FILE, RUN_LOAM_DIR,
    STAGE_LOCK_FILE, TRUST_DIR,
};
use crate::verify_recovery::run_stage_a_preflight;

const STAGE_LOCK_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct StagedRetainedSlot {
    pub label: String,
    pub contracts: BTreeMap<String, StateContractSpec>,
}

#[derive(Debug, Clone)]
pub struct TrustedAnchor {
    pub pubkey: [u8; 32],
    pub expectation: TrustExpectation,
    pub boot_ctx: BootContext,
    pub live_kboot: String,
}

#[derive(Debug, Clone)]
pub struct StagedCandidate {
    pub cand_seed_sha256: String,
    pub cand_seed: SeedManifest,
    pub cand_apps_mount: PathBuf,
    pub cand_units: UnitsManifest,
    pub cand_etc: EtcManifest,
    pub cand_contracts: BTreeMap<String, StateContractSpec>,
    pub running_seed_sha256: String,
    pub running_seed: SeedManifest,
    pub running_apps_mount: PathBuf,
    pub running_units: UnitsManifest,
    pub running_etc: EtcManifest,
    pub running_contracts: BTreeMap<String, StateContractSpec>,
    pub retained_contracts: Vec<StagedRetainedSlot>,
    pub vendor_index: VendorUnitsIndex,
}

/// Loads `/run/loam/trust/{pubkey.ed25519,expect.json,boot-context.json}`
/// without enforcing confirmed-boot selection (used by `status`, internal
/// callbacks, and `switch` prechecks).
pub fn load_trusted_anchor_raw() -> SwitchResult<TrustedAnchor> {
    let live_kboot = kernel_boot_id().map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    let trust_dir = Path::new(TRUST_DIR);
    let pk_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("pubkey.ed25519"))
        .map_err(|e| SwitchError::rejected(format!("reading trusted pubkey: {e:#}")))?;
    let pubkey: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| SwitchError::rejected("trusted pubkey.ed25519 must be 32 bytes"))?;
    let exp_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("expect.json"))
        .map_err(|e| SwitchError::rejected(format!("reading trusted expect.json: {e:#}")))?;
    let expectation: TrustExpectation = serde_json::from_slice(&exp_bytes)
        .map_err(|e| SwitchError::rejected(format!("parsing expect.json: {e}")))?;
    let ctx_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("boot-context.json"))
        .map_err(|e| SwitchError::rejected(format!("reading boot-context.json: {e:#}")))?;
    let boot_ctx: BootContext = serde_json::from_slice(&ctx_bytes)
        .map_err(|e| SwitchError::rejected(format!("parsing boot-context.json: {e}")))?;
    if boot_ctx.schema != BOOT_CONTEXT_SCHEMA {
        return Err(SwitchError::rejected(format!(
            "unsupported boot-context.json schema {}",
            boot_ctx.schema
        )));
    }
    if boot_ctx.kernel_boot_id != live_kboot {
        return Err(SwitchError::rejected(format!(
            "boot-context kernel_boot_id '{}' != live '{live_kboot}'",
            boot_ctx.kernel_boot_id
        )));
    }
    Ok(TrustedAnchor {
        pubkey,
        expectation,
        boot_ctx,
        live_kboot,
    })
}

/// Enforces `M2_SPEC.md` §6.3 step 1 & `M3_SPEC.md` §6.3 live admission gate:
/// `boot_mode == Boot`, either `boot_selection == Confirmed` OR
/// (`boot_selection == PendingTrial` AND verified root-owned
/// `/run/loam/boot-settled.json` matching `(live_kboot, boot_id,
/// booted_seed_sha256, consumed_trial_id)`), and
/// `/run/loam/boot-verify-result.json` passed for this exact boot.
pub fn verify_confirmed_boot_gate(anchor: &TrustedAnchor) -> SwitchResult<()> {
    if anchor.boot_ctx.boot_mode != BootMode::Boot {
        return Err(SwitchError::rejected(format!(
            "live switch requires production loam.boot mode, got {:?}",
            anchor.boot_ctx.boot_mode
        )));
    }
    match anchor.boot_ctx.boot_selection {
        BootSelection::Confirmed => {}
        BootSelection::PendingTrial => {
            let consumed_tid = anchor
                .boot_ctx
                .consumed_trial_id
                .as_deref()
                .ok_or_else(|| {
                    SwitchError::rejected("PendingTrial boot-context missing consumed_trial_id")
                })?;
            read_verified_boot_settled(
                Path::new(RUN_LOAM_DIR),
                &anchor.live_kboot,
                &anchor.boot_ctx.boot_id,
                &anchor.boot_ctx.booted_seed_sha256,
                consumed_tid,
            )
            .map_err(|e| {
                SwitchError::rejected(format!(
                    "live switch refused on unsettled PendingTrial boot: {e:#}"
                ))
            })?;
        }
        other => {
            return Err(SwitchError::rejected(format!(
                "live switch refused on non-confirmed boot selection {:?}",
                other
            )));
        }
    }
    let bv_bytes = read_confined_root_owned_file_under(
        Path::new(RUN_LOAM_DIR),
        Path::new(BOOT_VERIFY_RESULT_FILE),
    )
    .map_err(|e| SwitchError::rejected(format!("reading boot-verify-result.json: {e:#}")))?;
    let bv: BootVerifyResult = serde_json::from_slice(&bv_bytes)
        .map_err(|e| SwitchError::rejected(format!("parsing boot-verify-result.json: {e}")))?;
    if bv.schema != BOOT_VERIFY_SCHEMA
        || !bv.ok
        || bv.kernel_boot_id != anchor.live_kboot
        || bv.boot_id != anchor.boot_ctx.boot_id
        || bv.booted_seed_sha256 != anchor.boot_ctx.booted_seed_sha256
    {
        return Err(SwitchError::rejected(format!(
            "boot-verify-result.json did not pass for active confirmed boot (ok={}, err={:?})",
            bv.ok, bv.error
        )));
    }
    Ok(())
}

/// Performs all lock-free immutable staging outside `switch.lock` and
/// `authorized.lock` (`M2_SPEC.md` §6.3 step 1):
/// 1. Authenticates candidate `seed.json` + internal ABI compatibility.
/// 2. Under `stage.lock`: verifies/mounts candidate `apps`+`config`, running
///    `config`, and every retained fallback's `config` with `repo.require_verity()`
///    + `IntegrityPolicy::Explicit(VerityState::Enabled)` + `STATX_MNT_ID_UNIQUE`.
/// 3. Authenticates `state.digest` for running, candidate, and all retained slots.
/// 4. Publishes immutable `/run/loam/generations/<cand_seed_sha256>/`.
/// 5. Runs Stage A private candidate preflight (`render_resolved_units` + temp write).
#[allow(clippy::too_many_arguments)]
pub fn stage_candidate_lock_free(
    anchor: &TrustedAnchor,
    tx_id: &str,
    cand_seed_bytes: &[u8],
    cand_seed_sha256: &str,
    cand_seed: SeedManifest,
    authorized_snapshot: &AuthorizedDeployments,
    running_seed_sha256: &str,
    pin_guard: &mut Option<GcRootPinGuard>,
) -> SwitchResult<StagedCandidate> {
    let vendor_index = load_verified_vendor_index()?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .ok_or_else(|| SwitchError::rejected("boot-context missing persist_root"))?,
    );

    let (staged, cand_gen_dir) = mount_and_publish_under_stage_lock(
        anchor,
        persist_root,
        tx_id,
        authorized_snapshot,
        running_seed_sha256,
        cand_seed_sha256,
        cand_seed_bytes,
        cand_seed,
        vendor_index,
        pin_guard,
    )?;

    // Stage A private candidate preflight (§5.2): execute real loam-generator
    // into a private 0700 temp directory triple and verify exact output.
    run_stage_a_preflight(
        tx_id,
        &cand_gen_dir,
        &staged.cand_seed_sha256,
        &staged.cand_units,
        &staged.cand_etc,
        &staged.cand_seed,
        &staged.cand_apps_mount,
        &staged.vendor_index,
    )?;
    Ok(staged)
}

pub(crate) fn verify_candidate_seed_file(
    anchor: &TrustedAnchor,
    cand_seed_path: &Path,
) -> SwitchResult<(Vec<u8>, String, SeedManifest)> {
    let cand_seed_bytes = fs::read(cand_seed_path).map_err(|e| {
        SwitchError::rejected(format!(
            "reading candidate seed '{}': {e}",
            cand_seed_path.display()
        ))
    })?;
    let cand_seed_sha256 = sha256_hex(&cand_seed_bytes);
    let cand_seed = verify_seed(
        &cand_seed_bytes,
        &cand_seed_sha256,
        &anchor.pubkey,
        &anchor.expectation,
        None,
    )
    .map_err(|e| SwitchError::rejected(format!("candidate seed verification failed: {e}")))?;
    if cand_seed.products.apps.requires_base != cand_seed.products.base.abi_id {
        return Err(SwitchError::rejected(format!(
            "candidate internal ABI mismatch: apps.requires_base '{}' != base.abi_id '{}'",
            cand_seed.products.apps.requires_base, cand_seed.products.base.abi_id
        )));
    }
    Ok((cand_seed_bytes, cand_seed_sha256, cand_seed))
}

fn load_verified_vendor_index() -> SwitchResult<VendorUnitsIndex> {
    let vendor_bytes = read_confined_root_owned_file_under(
        Path::new("/usr"),
        Path::new(VENDOR_UNITS_INDEX_USR_REL),
    )
    .map_err(|e| SwitchError::rejected(format!("reading vendor-units-names.json: {e:#}")))?;
    let vendor_index: VendorUnitsIndex = serde_json::from_slice(&vendor_bytes)
        .map_err(|e| SwitchError::rejected(format!("parsing vendor-units-names.json: {e}")))?;
    vendor_index
        .validate()
        .map_err(|e| SwitchError::rejected(format!("invalid vendor-units-names.json: {e:#}")))?;
    Ok(vendor_index)
}

#[allow(clippy::too_many_arguments)]
fn mount_and_publish_under_stage_lock(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    tx_id: &str,
    authorized_snapshot: &AuthorizedDeployments,
    running_seed_sha256: &str,
    cand_seed_sha256: &str,
    cand_seed_bytes: &[u8],
    cand_seed: SeedManifest,
    vendor_index: VendorUnitsIndex,
    pin_guard: &mut Option<GcRootPinGuard>,
) -> SwitchResult<(StagedCandidate, PathBuf)> {
    // Acquire store.lock -> open bounded verified repo -> verify & publish GC
    // root pin -> acquire stage.lock strictly OUTSIDE switch.lock and
    // authorized.lock per M3_SPEC.md §7.2 5-level global lock order!
    let _store_lock = acquire_store_lock(STAGE_LOCK_TIMEOUT)
        .map_err(|e| SwitchError::operational(format!("acquiring store.lock: {e:#}")))?;
    let repo =
        open_verified_store_repo_bounded(&anchor.boot_ctx.store_repo_path, STAGE_LOCK_TIMEOUT)?;
    if pin_guard.is_none() {
        let guard = GcRootPinGuard::pin_verified_under_store_lock(
            Path::new(RUN_LOAM_DIR),
            tx_id,
            cand_seed_sha256,
            &cand_seed,
            &repo,
        )
        .map_err(|e| {
            SwitchError::rejected(format!("verifying/pinning candidate gc-root: {e:#}"))
        })?;
        *pin_guard = Some(guard);
    }
    let _stage_lock = BoundedFlock::acquire_under(
        Path::new(RUN_LOAM_DIR),
        Path::new(STAGE_LOCK_FILE),
        STAGE_LOCK_TIMEOUT,
    )
    .map_err(|e| SwitchError::operational(format!("acquiring stage.lock: {e}")))?;

    let mut registry = load_mount_registry(&anchor.live_kboot)?;
    let (running_seed, running_apps_mount, running_contracts, running_units, running_etc) =
        load_and_verify_running_generation(anchor, running_seed_sha256, &mut registry, &repo)?;

    let cand_apps_mount = ensure_verified_product_mount(
        "apps",
        &cand_seed.products.apps.erofs_verity_digest,
        &mut registry,
        &repo,
    )?;
    let cand_config_mount = ensure_verified_product_mount(
        "config",
        &cand_seed.products.config.erofs_verity_digest,
        &mut registry,
        &repo,
    )?;
    let cand_contracts = authenticate_mount_state_contracts(&cand_config_mount, &cand_seed)?;
    let (cand_units, cand_etc) = load_generation_manifests(&cand_config_mount)?;

    let retained_contracts = load_retained_fallback_contracts(
        anchor,
        persist_root,
        &authorized_snapshot.all_retained_slots(),
        &mut registry,
        &repo,
    )?;

    let cand_gen_dir = publish_immutable_generation_dir(
        cand_seed_sha256,
        cand_seed_bytes,
        &cand_apps_mount,
        &cand_config_mount,
        &cand_seed,
        &registry,
    )?;

    let staged = StagedCandidate {
        cand_seed_sha256: cand_seed_sha256.to_string(),
        cand_seed,
        cand_apps_mount,
        cand_units,
        cand_etc,
        cand_contracts,
        running_seed_sha256: running_seed_sha256.to_string(),
        running_seed,
        running_apps_mount,
        running_units,
        running_etc,
        running_contracts,
        retained_contracts,
        vendor_index,
    };
    Ok((staged, cand_gen_dir))
}

#[allow(clippy::type_complexity)]
fn load_and_verify_running_generation(
    anchor: &TrustedAnchor,
    running_seed_sha256: &str,
    registry: &mut VerifiedMountRegistry,
    repo: &Repository<Sha256HashValue>,
) -> SwitchResult<(
    SeedManifest,
    PathBuf,
    BTreeMap<String, StateContractSpec>,
    UnitsManifest,
    EtcManifest,
)> {
    let running_gen_dir = Path::new(GENERATIONS_DIR).join(running_seed_sha256);
    let running_seed_bytes =
        read_confined_root_owned_file_under(&running_gen_dir, Path::new("seed.json"))
            .map_err(|e| SwitchError::rejected(format!("reading running seed.json: {e:#}")))?;
    let running_seed = verify_seed(
        &running_seed_bytes,
        running_seed_sha256,
        &anchor.pubkey,
        &anchor.expectation,
        None,
    )
    .map_err(|e| SwitchError::rejected(format!("verifying running seed.json: {e}")))?;
    let running_apps_mount = ensure_verified_product_mount(
        "apps",
        &running_seed.products.apps.erofs_verity_digest,
        registry,
        repo,
    )?;
    let running_config_mount = ensure_verified_product_mount(
        "config",
        &running_seed.products.config.erofs_verity_digest,
        registry,
        repo,
    )?;
    verify_existing_generation_dir(
        &running_gen_dir,
        &running_seed_bytes,
        &running_apps_mount,
        &running_config_mount,
        &running_seed,
        registry,
    )?;
    let running_contracts =
        authenticate_mount_state_contracts(&running_config_mount, &running_seed)?;
    let (running_units, running_etc) = load_generation_manifests(&running_config_mount)?;
    Ok((
        running_seed,
        running_apps_mount,
        running_contracts,
        running_units,
        running_etc,
    ))
}

pub(crate) fn load_mount_registry(live_kboot: &str) -> SwitchResult<VerifiedMountRegistry> {
    let raw = read_confined_root_owned_file_under(
        Path::new(RUN_LOAM_DIR),
        Path::new(MOUNTS_REGISTRY_FILE),
    )
    .map_err(|e| SwitchError::rejected(format!("reading mounts.json: {e:#}")))?;
    let reg: VerifiedMountRegistry = serde_json::from_slice(&raw)
        .map_err(|e| SwitchError::rejected(format!("parsing mounts.json: {e}")))?;
    if reg.schema != MOUNT_REGISTRY_SCHEMA || reg.kernel_boot_id != live_kboot {
        return Err(SwitchError::rejected(format!(
            "mounts.json schema/kernel_boot_id mismatch (schema={}, kboot='{}')",
            reg.schema, reg.kernel_boot_id
        )));
    }
    Ok(reg)
}

fn save_mount_registry(reg: &VerifiedMountRegistry) -> SwitchResult<()> {
    let bytes = to_jcs_bytes(reg).map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    write_atomic_durable_under(
        Path::new(RUN_LOAM_DIR),
        Path::new(MOUNTS_REGISTRY_FILE),
        &bytes,
        0o644,
    )
    .map_err(|e| SwitchError::operational(format!("writing mounts.json: {e:#}")))
}

/// Opens a `composefs` store repository with a bounded timeout so an external
/// exclusive flock on the repository directory cannot indefinitely stall
/// staging while holding `store.lock` (`M3_SPEC.md` §7.2).
pub(crate) fn open_verified_store_repo_bounded(
    repo_path: &str,
    timeout: Duration,
) -> SwitchResult<Repository<Sha256HashValue>> {
    let start = Instant::now();
    // Hold a bounded non-blocking shared flock directly on the repo directory
    // across `Repository::open_path` so an external exclusive flock fails
    // cleanly within `timeout` instead of blocking indefinitely.
    let _dir_shared =
        BoundedFlock::acquire_shared_dir(Path::new(repo_path), timeout).map_err(|e| {
            SwitchError::operational(format!(
                "bounded shared lock on composefs store '{repo_path}': {e}"
            ))
        })?;

    let remaining = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_millis(50));
    let owned_path = repo_path.to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let res = Repository::<Sha256HashValue>::open_path(CWD, &owned_path);
        let _ = tx.send(res);
    });

    let mut repo = match rx.recv_timeout(remaining) {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return Err(SwitchError::rejected(format!(
                "opening composefs store '{repo_path}': {e:#}"
            )));
        }
        Err(_) => {
            return Err(SwitchError::operational(format!(
                "timed out waiting {}ms opening composefs store '{repo_path}'",
                timeout.as_millis()
            )));
        }
    };
    repo.require_verity().map_err(|e| {
        SwitchError::rejected(format!("composefs store require_verity failed: {e:#}"))
    })?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .map_err(|e| {
            SwitchError::rejected(format!(
                "setting Explicit(VerityState::Enabled) failed: {e:#}"
            ))
        })?;
    Ok(repo)
}

pub(crate) fn expected_product_mount_path(
    kind: &str,
    verity_digest: &str,
) -> SwitchResult<PathBuf> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")
        .map_err(|e| SwitchError::rejected(format!("invalid {kind} verity digest: {e:#}")))?;
    let parent_rel = match kind {
        "apps" => "opt/loam/apps",
        "config" => "opt/loam/configs",
        other => {
            return Err(SwitchError::rejected(format!(
                "unsupported product kind '{other}'"
            )));
        }
    };
    Ok(PathBuf::from("/").join(parent_rel).join(hex))
}

/// Shared mount-provenance verification (`S6`, `M2-E8f`): verifies that
/// `target` equals the signed digest-derived path `/opt/loam/{apps,configs}/<hex>`,
/// appears as a single verified ro `verity=require` overlay in `/proc/self/mountinfo`,
/// matches `/run/loam/mounts.json`, and retains the exact registered
/// `STATX_MNT_ID_UNIQUE`.
pub(crate) fn verify_registered_mount_provenance(
    kind: &str,
    verity_digest: &str,
    target: &Path,
    registry: &VerifiedMountRegistry,
) -> SwitchResult<()> {
    let expected = expected_product_mount_path(kind, verity_digest)?;
    if target != expected {
        return Err(SwitchError::rejected(format!(
            "{kind} mount target '{}' != signed digest path '{}'",
            target.display(),
            expected.display()
        )));
    }
    let target_str = target.to_string_lossy();
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| SwitchError::operational(format!("reading /proc/self/mountinfo: {e}")))?;
    match inspect_mountinfo_for_target(&mountinfo, target_str.as_ref()) {
        MountInfoState::VerifiedSingle => {}
        other => {
            return Err(SwitchError::rejected(format!(
                "mount provenance check failed at '{target_str}': {other:?}"
            )));
        }
    }
    let rec = registry.mounts.get(target_str.as_ref()).ok_or_else(|| {
        SwitchError::rejected(format!(
            "unregistered pre-existing mount at '{target_str}' (absent from mounts.json)"
        ))
    })?;
    if rec.kind != kind || rec.erofs_verity_digest != verity_digest {
        return Err(SwitchError::rejected(format!(
            "mount registry mismatch at '{target_str}': expected ({kind}, {verity_digest}), found ({}, {})",
            rec.kind, rec.erofs_verity_digest
        )));
    }
    let live_id = statx_mnt_id_unique(target, true).map_err(|e| {
        SwitchError::rejected(format!("statx_mnt_id_unique('{target_str}'): {e:#}"))
    })?;
    if live_id != rec.mnt_id_unique {
        return Err(SwitchError::rejected(format!(
            "substituted mount at '{target_str}': live STATX_MNT_ID_UNIQUE {live_id} != registered {}",
            rec.mnt_id_unique
        )));
    }
    Ok(())
}

/// Ensures `/opt/loam/{apps,configs}/<hex>` is mounted with verified composefs
/// verity and recorded `STATX_MNT_ID_UNIQUE` (`M2_SPEC.md` §6.3, `M2-E8f`).
/// Any pre-existing mount absent from `/run/loam/mounts.json`, stacked,
/// writable, missing `verity=require`, or with a differing `STATX_MNT_ID_UNIQUE`
/// is unconditionally REJECTED (`exit 8`).
fn ensure_verified_product_mount(
    kind: &str,
    verity_digest: &str,
    registry: &mut VerifiedMountRegistry,
    repo: &Repository<Sha256HashValue>,
) -> SwitchResult<PathBuf> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")
        .map_err(|e| SwitchError::rejected(format!("invalid {kind} verity digest: {e:#}")))?;
    let target = expected_product_mount_path(kind, verity_digest)?;
    let parent_rel = match kind {
        "apps" => "opt/loam/apps",
        "config" => "opt/loam/configs",
        _ => unreachable!(),
    };
    let target_str = target.to_string_lossy().into_owned();

    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| SwitchError::operational(format!("reading /proc/self/mountinfo: {e}")))?;

    match inspect_mountinfo_for_target(&mountinfo, &target_str) {
        MountInfoState::Absent => {
            let _ = open_confined_dir_under(Path::new("/"), Path::new(parent_rel), true, 0o755)
                .map_err(|e| SwitchError::operational(format!("creating /{parent_rel}: {e:#}")))?;
            let _ = open_confined_dir_under(
                Path::new("/").join(parent_rel).as_path(),
                Path::new(hex),
                true,
                0o755,
            )
            .map_err(|e| {
                SwitchError::operational(format!("creating mountpoint '{target_str}': {e:#}"))
            })?;

            let digest = Sha256HashValue::from_hex(hex).map_err(|e| {
                SwitchError::rejected(format!("parsing {kind} verity hex '{hex}': {e:#}"))
            })?;
            let fd = repo
                .mount_digest(&digest, &MountOptions::default())
                .map_err(|e| {
                    SwitchError::rejected(format!(
                        "composefs mount_digest({kind}, '{verity_digest}') failed: {e:#}"
                    ))
                })?;
            mount_at(fd, CWD, &target).map_err(|e| {
                SwitchError::rejected(format!("mount_at('{target_str}') failed: {e:#}"))
            })?;

            let after_info = fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
                SwitchError::operational(format!("re-reading /proc/self/mountinfo: {e}"))
            })?;
            match inspect_mountinfo_for_target(&after_info, &target_str) {
                MountInfoState::VerifiedSingle => {}
                other => {
                    return Err(SwitchError::rejected(format!(
                        "newly mounted '{target_str}' failed mountinfo verification: {other:?}"
                    )));
                }
            }
            let mnt_id_unique = statx_mnt_id_unique(&target, true).map_err(|e| {
                SwitchError::rejected(format!("statx_mnt_id_unique('{target_str}'): {e:#}"))
            })?;
            registry.mounts.insert(
                target_str,
                VerifiedMountRecord {
                    kind: kind.to_string(),
                    erofs_verity_digest: verity_digest.to_string(),
                    mnt_id_unique,
                },
            );
            save_mount_registry(registry)?;
            Ok(target)
        }
        MountInfoState::VerifiedSingle => {
            verify_registered_mount_provenance(kind, verity_digest, &target, registry)?;
            Ok(target)
        }
        MountInfoState::Invalid(reason) => Err(SwitchError::rejected(format!(
            "mount provenance check failed at '{target_str}': {reason}"
        ))),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MountInfoState {
    Absent,
    VerifiedSingle,
    Invalid(String),
}

/// Inspects `/proc/self/mountinfo` lines for `target`, parsing literal ASCII
/// space separators (`R2-2`), rejecting stacked mounts (>1 line), nested
/// descendant mounts strictly beneath `target`, non-overlay fstypes, writable
/// mounts, missing `verity=require`, or any `upperdir=` option (`M2-E8f`).
pub(crate) fn inspect_mountinfo_for_target(mountinfo: &str, target: &str) -> MountInfoState {
    let nested_prefix = format!("{target}/");
    let mut matched: Vec<&str> = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 10 {
            continue;
        }
        let mp = unescape_mountinfo_path(fields[4]);
        if mp == target {
            matched.push(line);
        } else if mp.starts_with(&nested_prefix) {
            return MountInfoState::Invalid(format!(
                "nested descendant mount detected at '{mp}' beneath verified product root '{target}'"
            ));
        }
    }
    if matched.is_empty() {
        return MountInfoState::Absent;
    }
    if matched.len() > 1 {
        return MountInfoState::Invalid(format!(
            "stacked mounts detected ({} entries at '{target}')",
            matched.len()
        ));
    }
    let line = matched[0];
    let fields: Vec<&str> = line.split(' ').collect();
    if fields.len() < 10 {
        return MountInfoState::Invalid("malformed mountinfo line with too few fields".into());
    }
    let mount_opts: Vec<&str> = fields[5].split(',').collect();
    let Some(sep) = fields.iter().skip(6).position(|&f| f == "-").map(|i| i + 6) else {
        return MountInfoState::Invalid("malformed mountinfo line missing '-'".into());
    };
    if fields.len() < sep + 4 {
        return MountInfoState::Invalid("malformed mountinfo line after '-'".into());
    }
    let fstype = fields[sep + 1];
    let super_opts: Vec<&str> = fields[sep + 3].split(',').collect();

    if fstype != "overlay" {
        return MountInfoState::Invalid(format!("expected overlay fstype, got '{fstype}'"));
    }
    if !mount_opts.contains(&"ro") || !super_opts.contains(&"ro") {
        return MountInfoState::Invalid(format!(
            "mount is not read-only (mount_opts={}, super_opts={})",
            fields[5],
            fields[sep + 3]
        ));
    }
    if !super_opts.contains(&"verity=require") {
        return MountInfoState::Invalid(format!(
            "mount missing verity=require (super_opts={})",
            fields[sep + 3]
        ));
    }
    if super_opts.iter().any(|o| o.starts_with("upperdir=")) {
        return MountInfoState::Invalid(format!(
            "read-only composefs mount has upperdir ({})",
            fields[sep + 3]
        ));
    }
    MountInfoState::VerifiedSingle
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
            && let Ok(code) = u8::from_str_radix(&raw[i + 1..i + 4], 8)
        {
            out.push(char::from(code));
            i += 4;
            continue;
        }
        out.push(char::from(bytes[i]));
        i += 1;
    }
    out
}

fn authenticate_mount_state_contracts(
    config_mount: &Path,
    seed: &SeedManifest,
) -> SwitchResult<BTreeMap<String, StateContractSpec>> {
    let accounts_raw =
        read_confined_root_owned_file_under(config_mount, Path::new("accounts.json"))
            .map_err(|e| SwitchError::rejected(format!("reading accounts.json: {e:#}")))?;
    let contracts_raw =
        read_confined_root_owned_file_under(config_mount, Path::new("state-contracts.json"))
            .map_err(|e| SwitchError::rejected(format!("reading state-contracts.json: {e:#}")))?;
    authenticate_state_contracts(&accounts_raw, &contracts_raw, &seed.products.state.digest)
        .map_err(|e| SwitchError::rejected(format!("authenticating state contracts: {e:#}")))
}

pub fn load_generation_manifests(
    config_mount: &Path,
) -> SwitchResult<(UnitsManifest, EtcManifest)> {
    let units_raw =
        read_confined_root_owned_file_under(config_mount, Path::new("units-manifest.json"))
            .map_err(|e| SwitchError::rejected(format!("reading units-manifest.json: {e:#}")))?;
    let units: UnitsManifest = serde_json::from_slice(&units_raw)
        .map_err(|e| SwitchError::rejected(format!("parsing units-manifest.json: {e}")))?;

    let etc_raw = read_confined_root_owned_file_under(config_mount, Path::new("etc-manifest.json"))
        .map_err(|e| SwitchError::rejected(format!("reading etc-manifest.json: {e:#}")))?;
    let etc: EtcManifest = serde_json::from_slice(&etc_raw)
        .map_err(|e| SwitchError::rejected(format!("parsing etc-manifest.json: {e}")))?;
    etc.validate()
        .map_err(|e| SwitchError::rejected(format!("invalid etc-manifest.json: {e:#}")))?;
    Ok((units, etc))
}

fn load_retained_fallback_contracts(
    anchor: &TrustedAnchor,
    persist_root: &Path,
    retained_slots: &[RetainedDeploymentSlot],
    registry: &mut VerifiedMountRegistry,
    repo: &Repository<Sha256HashValue>,
) -> SwitchResult<Vec<StagedRetainedSlot>> {
    let mut cache: BTreeMap<String, BTreeMap<String, StateContractSpec>> = BTreeMap::new();
    let mut entries = Vec::with_capacity(retained_slots.len());

    for slot in retained_slots {
        if !cache.contains_key(&slot.seed_sha256) {
            let rel = PathBuf::from(SEEDS_REL_DIR).join(format!("{}.json", slot.seed_sha256));
            let bytes = read_confined_root_owned_file_under(persist_root, &rel).map_err(|e| {
                SwitchError::rejected(format!(
                    "reading retained seed {} ({}): {e:#}",
                    slot.seed_sha256, slot.slot
                ))
            })?;
            let seed = verify_seed(
                &bytes,
                &slot.seed_sha256,
                &anchor.pubkey,
                &anchor.expectation,
                None,
            )
            .map_err(|e| {
                SwitchError::rejected(format!(
                    "verifying retained seed {} ({}): {e}",
                    slot.seed_sha256, slot.slot
                ))
            })?;
            let cfg_mnt = ensure_verified_product_mount(
                "config",
                &seed.products.config.erofs_verity_digest,
                registry,
                repo,
            )?;
            let contracts = authenticate_mount_state_contracts(&cfg_mnt, &seed)?;
            cache.insert(slot.seed_sha256.clone(), contracts);
        }
        let contracts = cache.get(&slot.seed_sha256).expect("cached");
        entries.push(StagedRetainedSlot {
            label: format!(
                "{}[{}]({})",
                slot.boot_id,
                slot.slot,
                &slot.seed_sha256[..12]
            ),
            contracts: contracts.clone(),
        });
    }
    Ok(entries)
}

fn publish_immutable_generation_dir(
    seed_sha256: &str,
    seed_bytes: &[u8],
    apps_mount: &Path,
    config_mount: &Path,
    seed: &SeedManifest,
    registry: &VerifiedMountRegistry,
) -> SwitchResult<PathBuf> {
    let gens_fd = open_confined_dir_under(
        Path::new(RUN_LOAM_DIR),
        Path::new("generations"),
        true,
        0o755,
    )
    .map_err(|e| SwitchError::operational(format!("opening {GENERATIONS_DIR}: {e:#}")))?;
    let final_dir = Path::new(GENERATIONS_DIR).join(seed_sha256);
    if final_dir.exists() {
        verify_existing_generation_dir(
            &final_dir,
            seed_bytes,
            apps_mount,
            config_mount,
            seed,
            registry,
        )?;
        return Ok(final_dir);
    }

    let rand = random_tx_id().map_err(|e| SwitchError::operational(format!("{e:#}")))?;
    let tmp_name = format!(".tmp-{}-{}", &seed_sha256[..12], &rand[..12]);
    let tmp_dir = Path::new(GENERATIONS_DIR).join(&tmp_name);
    let build_res: Result<()> = (|| {
        fs::create_dir(&tmp_dir)?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o755))?;
        let seed_dst = tmp_dir.join("seed.json");
        fs::write(&seed_dst, seed_bytes)?;
        fs::set_permissions(&seed_dst, fs::Permissions::from_mode(0o444))?;
        symlink(apps_mount, tmp_dir.join("apps"))?;
        symlink(config_mount, tmp_dir.join("config"))?;
        let tmp_fd = open_confined_dir_under(
            Path::new(GENERATIONS_DIR),
            Path::new(&tmp_name),
            false,
            0o755,
        )?;
        fsync(tmp_fd.as_fd())?;
        Ok(())
    })();
    if let Err(err) = build_res {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(SwitchError::operational(format!(
            "staging generation dir '{tmp_name}': {err:#}"
        )));
    }

    match renameat_with(
        gens_fd.as_fd(),
        tmp_name.as_str(),
        gens_fd.as_fd(),
        seed_sha256,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            fsync(gens_fd.as_fd())
                .map_err(|e| SwitchError::operational(format!("fsync gens: {e}")))?;
            Ok(final_dir)
        }
        Err(Errno::EXIST) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            verify_existing_generation_dir(
                &final_dir,
                seed_bytes,
                apps_mount,
                config_mount,
                seed,
                registry,
            )?;
            Ok(final_dir)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            Err(SwitchError::operational(format!(
                "publishing generation dir '{seed_sha256}': {e}"
            )))
        }
    }
}

fn verify_existing_generation_dir(
    gen_dir: &Path,
    expected_seed_bytes: &[u8],
    expected_apps: &Path,
    expected_config: &Path,
    seed: &SeedManifest,
    registry: &VerifiedMountRegistry,
) -> SwitchResult<()> {
    let existing_seed = read_confined_root_owned_file_under(gen_dir, Path::new("seed.json"))
        .map_err(|e| SwitchError::rejected(format!("reading existing gen seed.json: {e:#}")))?;
    if existing_seed != expected_seed_bytes {
        return Err(SwitchError::rejected(format!(
            "existing generation dir '{}' seed.json bytes mismatch",
            gen_dir.display()
        )));
    }
    let apps_link = fs::read_link(gen_dir.join("apps"))
        .map_err(|e| SwitchError::rejected(format!("readlink existing gen apps: {e}")))?;
    let cfg_link = fs::read_link(gen_dir.join("config"))
        .map_err(|e| SwitchError::rejected(format!("readlink existing gen config: {e}")))?;
    if apps_link != expected_apps || cfg_link != expected_config {
        return Err(SwitchError::rejected(format!(
            "existing generation dir '{}' symlinks diverged (apps={:?}, config={:?})",
            gen_dir.display(),
            apps_link,
            cfg_link
        )));
    }
    verify_registered_mount_provenance(
        "apps",
        &seed.products.apps.erofs_verity_digest,
        expected_apps,
        registry,
    )?;
    verify_registered_mount_provenance(
        "config",
        &seed.products.config.erofs_verity_digest,
        expected_config,
        registry,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SwitchExit;
    use crate::verify_recovery::preflight_check_continuity_propagation;

    #[test]
    fn mountinfo_checker_accepts_verified_ro_overlay_and_rejects_stacked_rw_or_missing_verity() {
        let good = "101 29 0:55 / /opt/loam/configs/abcd ro,relatime shared:44 - overlay overlay ro,lowerdir+=/run/loam/store/repo/objects,verity=require\n";
        assert_eq!(
            inspect_mountinfo_for_target(good, "/opt/loam/configs/abcd"),
            MountInfoState::VerifiedSingle
        );
        assert_eq!(
            inspect_mountinfo_for_target(good, "/opt/loam/configs/other"),
            MountInfoState::Absent
        );

        // Stacked mount at same mountpoint MUST fail (M2-E8f).
        let stacked = format!("{good}{good}");
        assert!(matches!(
            inspect_mountinfo_for_target(&stacked, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        // Missing verity=require MUST fail.
        let no_verity =
            "101 29 0:55 / /opt/loam/configs/abcd ro,relatime - overlay overlay ro,lowerdir+=/x\n";
        assert!(matches!(
            inspect_mountinfo_for_target(no_verity, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        // Writable or upperdir mount MUST fail.
        let rw = "101 29 0:55 / /opt/loam/configs/abcd rw,relatime - overlay overlay ro,verity=require\n";
        assert!(matches!(
            inspect_mountinfo_for_target(rw, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));
        let upper = "101 29 0:55 / /opt/loam/configs/abcd ro,relatime - overlay overlay ro,verity=require,upperdir=/tmp/u\n";
        assert!(matches!(
            inspect_mountinfo_for_target(upper, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));

        // R2-2: Nested descendant mount covering a subtree under a verified product root MUST fail,
        // even when an earlier field contains Unicode whitespace such as NBSP (`\u{00a0}`)!
        let nested = format!(
            "{good}102 101 0:56 /root\u{00a0}dir /opt/loam/configs/abcd/etc ro,relatime - tmpfs tmpfs ro\n"
        );
        assert!(matches!(
            inspect_mountinfo_for_target(&nested, "/opt/loam/configs/abcd"),
            MountInfoState::Invalid(_)
        ));
    }

    #[test]
    fn stage_a_propagation_violation_maps_to_trial_boot_required_exit_6() {
        use loam_core::units_manifest::{
            ManagedRestartPolicy, ManagedServiceType, ManagedUnitEntry, ManagedUnitExec,
            ManagedUnitKind,
        };
        use std::collections::BTreeSet;

        let vendor = VendorUnitsIndex {
            schema: 1,
            vendor_unit_names: BTreeSet::from(["multi-user.target".to_string()]),
            allowed_vendor_edges: BTreeSet::new(),
            vendor_aliases: BTreeMap::new(),
            generator_allowlist: loam_core::vendor_units::GeneratorAllowlist::default(),
        };
        let mut worker = ManagedUnitEntry {
            name: "w.service".into(),
            kind: ManagedUnitKind::Service,
            description: "w".into(),
            service_type: Some(ManagedServiceType::Simple),
            restart_policy: ManagedRestartPolicy::NeverRestartLive,
            inert: false,
            exec: Some(ManagedUnitExec::Static {
                binary: "/usr/bin/true".into(),
                args: Vec::new(),
            }),
            exec_stop: None,
            user: None,
            runtime_directory: None,
            environment: BTreeMap::new(),
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(5),
            timeout_start_secs: None,
            remain_after_exit: false,
            wanted_by: vec!["multi-user.target".into()],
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
        };
        let mut probe = worker.clone();
        probe.name = "p.service".into();
        probe.restart_policy = ManagedRestartPolicy::RestartOnChange;
        worker.part_of = vec!["p.service".into()];
        let manifest = UnitsManifest {
            schema: 1,
            units: vec![probe, worker],
            masks: Vec::new(),
        };
        let err = preflight_check_continuity_propagation(&manifest, &vendor).unwrap_err();
        assert_eq!(err.exit, SwitchExit::TrialBootRequired);
    }

    #[test]
    fn open_verified_store_repo_bounded_times_out_on_external_exclusive_flock() {
        use rustix::fs::{FlockOperation, Mode, OFlags, flock, openat};
        use std::fs::File;

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let repo_dir = base.join(format!("stage-repo-flock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&repo_dir);
        fs::create_dir_all(&repo_dir).unwrap();

        let fd = openat(
            CWD,
            &repo_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let held = File::from(fd);
        flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();

        let start = Instant::now();
        let Err(err) = open_verified_store_repo_bounded(
            &repo_dir.to_string_lossy(),
            Duration::from_millis(120),
        ) else {
            panic!("must time out when external exclusive repo flock is held");
        };
        let elapsed = start.elapsed();
        assert_eq!(err.exit, SwitchExit::Operational);
        assert!(
            err.message.contains("timed out"),
            "unexpected error: {}",
            err.message
        );
        assert!(elapsed < Duration::from_secs(2));

        drop(held);
        let _ = fs::remove_dir_all(&repo_dir);
    }
}
