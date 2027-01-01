//! `loam-boot stage --bundle <dir> [--json]` (`M3_SPEC.md` §6.4):
//!
//! Acquires `store.lock -> esp.lock`, authenticates candidate `seed.json` and
//! boot payloads, ingests & verifies `base`/`apps`/`config` into
//! `/run/loam/store-rw/repo` with mandatory `repo.sync()` BEFORE touching
//! `authorized.json`, publishes a temporary RAII GC pin, runs full `I9` and
//! bidirectional `I7`, persists Seed & durable boot payloads under `/persist`,
//! briefly acquires `switch.lock -> authorized.lock` to commit `staged_boots`,
//! removes the GC pin, and converges mounted ESPs while still holding `esp.lock`.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR,
    StagedBootEntry, compute_boot_id,
};
use loam_core::boot_trial::{
    BOOT_PAYLOADS_REL_DIR, GC_ROOT_PIN_SCHEMA, GcRootPin, RUN_LOAM_ROOT, SWITCH_TX_DIR,
    acquire_esp_lock, acquire_shared_switch_lock, acquire_store_lock, is_live_switch_active,
    remove_gc_root_pin, write_gc_root_pin,
};
use loam_core::durable::{
    BoundedFlock, random_tx_id, read_confined_file_checked_bounded,
    read_confined_root_owned_file_under, write_atomic_durable_under,
};
use loam_core::seed::{AuthPolicy, sha256_hex, strip_digest_prefix, verify_seed};

use crate::bundle::{
    MAX_BUNDLE_SEED_BYTES, bundle_has_image, bundle_store_dir, ingest_verified_bundle_image,
    read_confined_bundle_file_bounded, verify_bundle_image_closure,
    verify_existing_repo_image_closure,
};
use crate::esp::{
    MAX_BOOT_PAYLOAD_BYTES, build_canonical_esp_expectation, load_disk_layout, repair_mounted_esps,
};
use crate::i7::verify_bidirectional_i7_for_candidate;
use crate::i9::{
    open_verified_repo_bounded, verify_mounted_esps_rescue_for_i9,
    verify_pool_i9_for_candidate_with_repo,
};
use crate::settle::{LOCK_TIMEOUT, load_trust_anchor};

struct StagePinGuard {
    pin_id: String,
    active: bool,
}

impl StagePinGuard {
    fn publish(seed_sha256: &str, erofs_digests: [String; 3]) -> Result<Self> {
        let token = random_tx_id()?;
        let pin_id = format!("stage-{}", &token[..16]);
        let pin = GcRootPin {
            schema: GC_ROOT_PIN_SCHEMA,
            id: pin_id.clone(),
            seed_sha256: seed_sha256.to_string(),
            erofs_digests,
        };
        write_gc_root_pin(Path::new(RUN_LOAM_ROOT), &pin)?;
        Ok(Self {
            pin_id,
            active: true,
        })
    }

    fn clear(mut self) -> Result<()> {
        self.active = false;
        remove_gc_root_pin(Path::new(RUN_LOAM_ROOT), &self.pin_id)
    }
}

impl Drop for StagePinGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = remove_gc_root_pin(Path::new(RUN_LOAM_ROOT), &self.pin_id);
        }
    }
}

struct VerifiedStagePayloads {
    vmlinuz: Vec<u8>,
    initrd: Vec<u8>,
    microcode: Option<Vec<u8>>,
}

pub fn run_stage(bundle_dir: &Path, json_mode: bool) -> Result<()> {
    let anchor = load_trust_anchor()?;
    let boot_identity = anchor
        .boot_identity
        .as_ref()
        .context("loam-boot stage requires trusted /run/loam/trust/boot-identity.json")?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("loam-boot stage requires persist_root")?,
    );
    let store_rw_repo = anchor
        .boot_ctx
        .store_rw_repo_path
        .as_deref()
        .context("loam-boot stage requires writable store_rw_repo_path")?;

    // Strict §7.2 global lock order: store.lock (1) -> esp.lock (3).
    let _store_lock = acquire_store_lock(LOCK_TIMEOUT)?;
    let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;

    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let auth_snapshot = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    let rev0 = auth_snapshot.revision;

    let (seed_bytes, cand_seed_sha256, cand_seed, cand_boot_id, cand_boot_id_hex) =
        authenticate_stage_candidate(bundle_dir, &anchor, &auth_snapshot)?;
    let payloads = read_and_verify_bundle_boot_payloads(bundle_dir, &cand_seed)?;

    let layout = load_disk_layout(persist_root)?;
    let (ingested_objects_total, pin_guard) = ingest_verify_and_pin_stage_products(
        &anchor,
        boot_identity,
        persist_root,
        store_rw_repo,
        bundle_dir,
        &auth_snapshot,
        &layout,
        &cand_seed_sha256,
        &cand_seed,
    )?;

    // Persist durable Seed JSON and verified boot payloads under /persist BEFORE
    // touching authorized.json so repair-esp and crash recovery can always replay.
    persist_staged_seed_and_payloads(
        persist_root,
        &cand_seed_sha256,
        &seed_bytes,
        &cand_boot_id_hex,
        &payloads,
    )?;

    // Briefly acquire switch.lock (4) -> authorized.lock (5) for atomic commit.
    let updated_auth = commit_staged_boot_under_tx_locks(
        &anchor.live_kboot,
        persist_root,
        rev0,
        &cand_boot_id,
        &cand_seed_sha256,
        &cand_seed,
    )?;
    pin_guard.clear()?;

    // Still holding esp.lock (outside transaction locks): copy verified boot
    // payloads and write canonical grub.cfg to all mounted ESPs.
    let exp = build_canonical_esp_expectation(
        persist_root,
        &updated_auth,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let synced_esps = repair_mounted_esps(persist_root, &layout, &exp, false)?;

    emit_stage_output(
        json_mode,
        &cand_boot_id,
        &cand_seed_sha256,
        updated_auth.revision,
        ingested_objects_total,
        &synced_esps,
    );
    Ok(())
}

fn authenticate_stage_candidate(
    bundle_dir: &Path,
    anchor: &crate::settle::TrustAnchor,
    auth_snapshot: &AuthorizedDeployments,
) -> Result<(
    Vec<u8>,
    String,
    loam_core::seed::SeedManifest,
    String,
    String,
)> {
    let seed_bytes = read_confined_bundle_file_bounded(
        bundle_dir,
        Path::new("seed.json"),
        MAX_BUNDLE_SEED_BYTES,
        false,
    )
    .with_context(|| format!("reading confined {}/seed.json", bundle_dir.display()))?
    .with_context(|| format!("missing {}/seed.json", bundle_dir.display()))?;
    let cand_seed_sha256 = sha256_hex(&seed_bytes);
    let auth_policy = AuthPolicy {
        format: 1,
        min_policy_epoch: auth_snapshot.min_policy_epoch,
        authorized_seeds: None,
    };
    let cand_seed = verify_seed(
        &seed_bytes,
        &cand_seed_sha256,
        &anchor.pubkey,
        &anchor.expectation,
        Some(&auth_policy),
    )
    .map_err(|e| anyhow::anyhow!("authenticating candidate seed.json: {e}"))?;
    ensure!(
        !auth_snapshot.retired_seeds.contains(&cand_seed_sha256),
        "candidate seed '{cand_seed_sha256}' is retired and cannot be staged"
    );

    let cand_boot_id = compute_boot_id(&cand_seed)?;
    let cand_boot_id_hex = strip_digest_prefix(&cand_boot_id, "sha256:")?.to_string();
    ensure!(
        cand_boot_id != auth_snapshot.active_boot_id,
        "E_USE_LIVE_SWITCH: candidate boot_id '{cand_boot_id}' matches active_boot_id"
    );
    ensure!(
        !auth_snapshot.deployments.contains_key(&cand_boot_id),
        "E_BOOT_ID_ALREADY_RETAINED: candidate boot_id '{cand_boot_id}' already exists in retained deployments"
    );
    ensure!(
        auth_snapshot.trial.is_none(),
        "cannot stage candidate while a trial record is active"
    );
    Ok((
        seed_bytes,
        cand_seed_sha256,
        cand_seed,
        cand_boot_id,
        cand_boot_id_hex,
    ))
}

#[allow(clippy::too_many_arguments)]
fn ingest_verify_and_pin_stage_products(
    anchor: &crate::settle::TrustAnchor,
    boot_identity: &loam_core::disk::BootIdentity,
    persist_root: &Path,
    store_rw_repo: &str,
    bundle_dir: &Path,
    auth_snapshot: &AuthorizedDeployments,
    layout: &loam_core::disk::DiskLayout,
    cand_seed_sha256: &str,
    cand_seed: &loam_core::seed::SeedManifest,
) -> Result<(usize, StagePinGuard)> {
    let target_repo = open_verified_repo_bounded(Path::new(store_rw_repo), LOCK_TIMEOUT)?;
    let mut ingested_objects_total = 0usize;
    let product_digests = [
        ("base", cand_seed.products.base.erofs_verity_digest.as_str()),
        ("apps", cand_seed.products.apps.erofs_verity_digest.as_str()),
        (
            "config",
            cand_seed.products.config.erofs_verity_digest.as_str(),
        ),
    ];
    for (label, verity_digest) in product_digests {
        if bundle_has_image(bundle_dir, verity_digest)? {
            let store_dir = bundle_store_dir(bundle_dir)?;
            let verified = verify_bundle_image_closure(&store_dir, verity_digest)
                .with_context(|| format!("verifying bundle {label} image closure"))?;
            ingested_objects_total +=
                ingest_verified_bundle_image(&store_dir, &target_repo, &verified)
                    .with_context(|| format!("ingesting {label} into target seed-store"))?;
        } else {
            verify_existing_repo_image_closure(&target_repo, verity_digest).with_context(|| {
                format!(
                    "bundle missing {label} image '{verity_digest}' and target store verification failed"
                )
            })?;
        }
    }
    target_repo
        .sync()
        .context("mandatory repo.sync() after candidate product ingest")?;

    let pin_digests = [
        strip_digest_prefix(
            &cand_seed.products.base.erofs_verity_digest,
            "fsverity-sha256:",
        )?
        .to_string(),
        strip_digest_prefix(
            &cand_seed.products.apps.erofs_verity_digest,
            "fsverity-sha256:",
        )?
        .to_string(),
        strip_digest_prefix(
            &cand_seed.products.config.erofs_verity_digest,
            "fsverity-sha256:",
        )?
        .to_string(),
    ];
    let pin_guard = StagePinGuard::publish(cand_seed_sha256, pin_digests)?;

    let verified_i9 = verify_pool_i9_for_candidate_with_repo(
        persist_root,
        boot_identity,
        auth_snapshot,
        &anchor.boot_ctx.base_erofs_verity_digest,
        &cand_seed.products.base.erofs_verity_digest,
        &target_repo,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    verify_mounted_esps_rescue_for_i9(
        layout,
        &verified_i9.rescue_manifest,
        &verified_i9.rescue_manifest_bytes,
    )?;
    verify_bidirectional_i7_for_candidate(
        persist_root,
        auth_snapshot,
        cand_seed,
        &target_repo,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    drop(target_repo);
    Ok((ingested_objects_total, pin_guard))
}

fn emit_stage_output(
    json_mode: bool,
    cand_boot_id: &str,
    cand_seed_sha256: &str,
    revision: u64,
    ingested_objects_total: usize,
    synced_esps: &[String],
) {
    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "staged_boot",
                "boot_id": cand_boot_id,
                "seed_sha256": cand_seed_sha256,
                "authorized_revision": revision,
                "ingested_objects": ingested_objects_total,
                "synced_esps": synced_esps,
            })
        );
    } else {
        println!(
            "staged boot_id={cand_boot_id} seed={cand_seed_sha256} rev={revision} esps={}",
            synced_esps.join(",")
        );
    }
}

fn read_and_verify_bundle_boot_payloads(
    bundle_dir: &Path,
    seed: &loam_core::seed::SeedManifest,
) -> Result<VerifiedStagePayloads> {
    let vmlinuz = read_verified_bundle_file(
        bundle_dir,
        Path::new("vmlinuz"),
        &seed.products.base.kernel_sha256,
    )?;
    let initrd = read_verified_bundle_file(
        bundle_dir,
        Path::new("initrd"),
        &seed.products.base.initrd_sha256,
    )?;
    let microcode = match seed.products.base.microcode_sha256.as_deref() {
        Some(ucode_sha) => Some(read_verified_bundle_file(
            bundle_dir,
            Path::new("microcode.img"),
            ucode_sha,
        )?),
        None => None,
    };
    Ok(VerifiedStagePayloads {
        vmlinuz,
        initrd,
        microcode,
    })
}

fn read_verified_bundle_file(
    bundle_dir: &Path,
    rel_path: &Path,
    expected_prefixed: &str,
) -> Result<Vec<u8>> {
    let expected_hex = strip_digest_prefix(expected_prefixed, "sha256:")?;
    let bytes = read_confined_file_checked_bounded(
        bundle_dir,
        rel_path,
        false,
        false,
        MAX_BOOT_PAYLOAD_BYTES,
    )?
    .with_context(|| format!("bundle missing {}", rel_path.display()))?;
    let actual = sha256_hex(&bytes);
    ensure!(
        actual == expected_hex,
        "bundle {} sha256 mismatch (got {actual}, expected {expected_hex})",
        rel_path.display()
    );
    Ok(bytes)
}

fn persist_staged_seed_and_payloads(
    persist_root: &Path,
    seed_sha256: &str,
    seed_bytes: &[u8],
    boot_id_hex: &str,
    payloads: &VerifiedStagePayloads,
) -> Result<()> {
    write_atomic_durable_under(
        persist_root,
        &Path::new(SEEDS_REL_DIR).join(format!("{seed_sha256}.json")),
        seed_bytes,
        0o444,
    )?;
    let boot_rel = Path::new(BOOT_PAYLOADS_REL_DIR)
        .join("boots")
        .join(boot_id_hex);
    write_atomic_durable_under(
        persist_root,
        &boot_rel.join("vmlinuz"),
        &payloads.vmlinuz,
        0o444,
    )?;
    write_atomic_durable_under(
        persist_root,
        &boot_rel.join("initrd"),
        &payloads.initrd,
        0o444,
    )?;
    if let Some(ucode) = &payloads.microcode {
        write_atomic_durable_under(persist_root, &boot_rel.join("microcode.img"), ucode, 0o444)?;
    }
    Ok(())
}

fn commit_staged_boot_under_tx_locks(
    live_kboot: &str,
    persist_root: &Path,
    expected_rev0: u64,
    cand_boot_id: &str,
    cand_seed_sha256: &str,
    cand_seed: &loam_core::seed::SeedManifest,
) -> Result<AuthorizedDeployments> {
    let _sw_lock = acquire_shared_switch_lock(LOCK_TIMEOUT)?;
    ensure!(
        !is_live_switch_active(Path::new(SWITCH_TX_DIR), live_kboot, true)?,
        "E_LIVE_SWITCH_ACTIVE: cannot stage boot candidate while a live switch transaction is active"
    );
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock: {e}"))?;

    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;
    ensure!(
        authorized.revision == expected_rev0,
        "E_CONCURRENT_REVISION_CHANGE: authorized.json revision drifted from {expected_rev0} to {} during stage",
        authorized.revision
    );
    ensure!(
        cand_seed.policy_epoch >= authorized.min_policy_epoch,
        "candidate policy_epoch {} < min_policy_epoch {}",
        cand_seed.policy_epoch,
        authorized.min_policy_epoch
    );
    authorized.stage_boot(
        cand_boot_id.to_string(),
        StagedBootEntry {
            seed_sha256: cand_seed_sha256.to_string(),
            kernel_sha256: cand_seed.products.base.kernel_sha256.clone(),
            initrd_sha256: cand_seed.products.base.initrd_sha256.clone(),
            microcode_sha256: cand_seed.products.base.microcode_sha256.clone(),
            staged_at_revision: authorized.revision + 1,
        },
    )?;
    write_atomic_durable_under(
        persist_root,
        Path::new(AUTHORIZED_REL_PATH),
        &authorized.to_canonical_bytes()?,
        0o644,
    )?;
    Ok(authorized)
}
