//! Fail-closed full-closure corrupted `seed-store` recovery inside the
//! independent rescue initrd (`loam-boot rescue-rebuild-store`,
//! `M3_SPEC.md` §5.2 & §8 `M3-E7`).
//!
//! Guarantee: 100% of target Seeds (signatures, binding, epoch floor,
//! non-retirement, `boot_id` match, `apps.requires_base == base.abi_id`) AND
//! 100% of referenced EROFS images + external backing objects in `<bundle>`
//! are verified via pure-Rust streaming `FsVerityHasher` while `/persist` is
//! mounted READ-ONLY and BEFORE ANY destructive format or write!

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{Algorithm, Sha256HashValue};
use composefs::repository::{IntegrityPolicy, Repository, RepositoryConfig, VerityState};
use loam_core::boot_auth::{
    AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR, TrialPhase, compute_boot_id,
};
use loam_core::boot_trial::{
    BOOT_FAILED_REL_PATH, BootFailedEntry, BootFailedLog, DISK_LAYOUT_REL_PATH,
};
use loam_core::disk::{BootIdentity, DiskLayout, StoreBackend, host_id_to_le_bytes};
use loam_core::disk_ops::{
    GPT_GUID_EF00_ESP, MDRAID_DEV, assemble_mdraid_store, discover_and_stage_bf00_members,
    discover_zvol_device, enforce_mounted_dir_root_0700, format_ext4_verity_store,
    import_and_verify_pool_by_guid, read_fat32_volume_uuid, run_cmd_stdout,
    scan_gpt_partitions_by_guid,
};
use loam_core::durable::{
    read_confined_file_checked, read_confined_root_owned_file_under,
    write_atomic_durable_no_chmod_under, write_atomic_durable_under,
};
use loam_core::grubenv::{GrubEnv, write_grubenv_atomic};
use loam_core::jcs::to_jcs_bytes;
use loam_core::seed::{AuthPolicy, SeedManifest, TrustExpectation, sha256_hex, verify_seed};
use loam_core::zfs_compat::{
    ZFS_FEATURES_USR_REL, ZfsFeaturesManifest, parse_zpool_get_all_output,
    verify_pool_feature_compatibility,
};
use rustix::fs::CWD;
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};

use crate::bundle::{
    VerifiedBundleImage, bundle_store_dir, ingest_verified_bundle_image, read_bundle_seed_bytes,
    verify_bundle_image_closure,
};
use crate::esp::{build_canonical_esp_expectation, query_zpool_health_and_properties};

const EMBEDDED_TRUST_DIR: &str = "/etc/loam/trust";
const RESCUE_PERSIST_MNT: &str = "/run/loam/rescue-persist";
const RESCUE_TARGET_MNT: &str = "/run/loam/rescue-target";
const RESCUE_IMPORT_DIR: &str = "/run/loam/rescue-import-devs";
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

struct RescueCleanupGuard {
    pool_name: Option<String>,
    stop_mdraid: bool,
    target_mounted: bool,
    persist_mounted: bool,
}

impl Drop for RescueCleanupGuard {
    fn drop(&mut self) {
        if self.target_mounted {
            let _ = unmount(RESCUE_TARGET_MNT, UnmountFlags::DETACH);
        }
        if self.persist_mounted {
            let _ = unmount(RESCUE_PERSIST_MNT, UnmountFlags::DETACH);
        }
        if self.stop_mdraid {
            let _ = Command::new("/usr/bin/mdadm")
                .args(["--stop", MDRAID_DEV])
                .status();
        }
        if let Some(pool) = &self.pool_name {
            let _ = Command::new("/usr/bin/zpool")
                .args(["export", pool])
                .status();
        }
    }
}

pub fn run_rescue_rebuild_store(
    bundle_dir: &Path,
    reconcile_abandoned_trial: bool,
    json_mode: bool,
) -> Result<()> {
    let (pubkey, expectation, boot_identity) = load_embedded_rescue_trust()?;
    fs::create_dir_all("/etc")?;
    fs::write("/etc/hostid", host_id_to_le_bytes(&boot_identity.host_id)?)?;

    let mut cleanup = RescueCleanupGuard {
        pool_name: None,
        stop_mdraid: false,
        target_mounted: false,
        persist_mounted: false,
    };

    import_and_verify_rescue_pool_and_i9(&boot_identity, &mut cleanup)?;

    // Mount /persist READ-ONLY first so zero writes happen if pre-verification fails!
    fs::create_dir_all(RESCUE_PERSIST_MNT)?;
    let persist_ds = format!("{}/safe/persist", boot_identity.pool_name);
    mount(
        persist_ds.as_str(),
        RESCUE_PERSIST_MNT,
        "zfs",
        MountFlags::RDONLY,
        None,
    )
    .with_context(|| format!("mounting {persist_ds} read-only"))?;
    cleanup.persist_mounted = true;

    let persist_root = Path::new(RESCUE_PERSIST_MNT);
    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    ensure!(
        authorized.host == expectation.host && authorized.target == expectation.target,
        "authorized.json host/target ({}/{}) != embedded expect.json ({}/{})",
        authorized.host,
        authorized.target,
        expectation.host,
        expectation.target
    );

    // Compute exact target Seed closure AND 100% pre-verify bundle BEFORE ANY WRITE!
    let target_seed_bindings = compute_target_seed_bindings(&authorized, reconcile_abandoned_trial);
    let verified_closure = preverify_rescue_bundle_closure(
        bundle_dir,
        &authorized,
        &target_seed_bindings,
        &pubkey,
        &expectation,
    )?;

    // === DESTRUCTIVE / WRITE PHASE ONLY AFTER 100% PRE-VERIFICATION PASSED ===
    mount_remount(RESCUE_PERSIST_MNT, MountFlags::empty(), "")
        .context("remounting rescue /persist read-write")?;
    let (reconciled_trial_id, cleared_staged_count) = reconcile_rescue_persist_state(
        persist_root,
        &boot_identity,
        &mut authorized,
        &verified_closure,
        reconcile_abandoned_trial,
        &pubkey,
        &expectation,
    )?;

    let ingested_objects =
        format_and_repopulate_store(bundle_dir, &boot_identity, &verified_closure, &mut cleanup)?;

    unmount(RESCUE_PERSIST_MNT, UnmountFlags::empty()).context("unmounting rescue /persist")?;
    cleanup.persist_mounted = false;
    if cleanup.stop_mdraid {
        let _ = run_cmd_stdout("/usr/bin/mdadm", &["--stop", MDRAID_DEV], "mdadm --stop");
        cleanup.stop_mdraid = false;
    }
    if let Some(pool) = cleanup.pool_name.take() {
        run_cmd_stdout("/usr/bin/zpool", &["export", &pool], "zpool export")?;
    }
    rustix::fs::sync();

    emit_rescue_rebuild_output(
        json_mode,
        &boot_identity,
        &verified_closure,
        ingested_objects,
        reconciled_trial_id.as_deref(),
        cleared_staged_count,
    );
    Ok(())
}

fn load_embedded_rescue_trust() -> Result<([u8; 32], TrustExpectation, BootIdentity)> {
    let trust_dir = Path::new(EMBEDDED_TRUST_DIR);
    let pk_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("pubkey.ed25519"))
        .context("reading embedded rescue /etc/loam/trust/pubkey.ed25519")?;
    let pubkey: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("embedded pubkey.ed25519 must be 32 bytes"))?;
    let exp_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("expect.json"))
        .context("reading embedded rescue /etc/loam/trust/expect.json")?;
    let expectation: TrustExpectation =
        serde_json::from_slice(&exp_bytes).context("parsing embedded expect.json")?;
    let id_bytes = read_confined_root_owned_file_under(trust_dir, Path::new("boot-identity.json"))
        .context("reading embedded rescue /etc/loam/trust/boot-identity.json")?;
    let boot_identity: BootIdentity =
        serde_json::from_slice(&id_bytes).context("parsing embedded boot-identity.json")?;
    boot_identity.validate()?;
    ensure!(
        boot_identity.host == expectation.host && boot_identity.target == expectation.target,
        "embedded boot-identity host/target mismatches expect.json"
    );
    Ok((pubkey, expectation, boot_identity))
}

fn import_and_verify_rescue_pool_and_i9(
    boot_identity: &BootIdentity,
    cleanup: &mut RescueCleanupGuard,
) -> Result<()> {
    let already_imported = Command::new("/usr/bin/zpool")
        .args(["list", "-H", &boot_identity.pool_name])
        .status()
        .is_ok_and(|s| s.success());
    if already_imported {
        let guid = run_cmd_stdout(
            "/usr/bin/zpool",
            &[
                "get",
                "-Hp",
                "-o",
                "value",
                "guid",
                &boot_identity.pool_name,
            ],
            "zpool get guid",
        )?;
        ensure!(
            guid.trim() == boot_identity.pool_guid,
            "already-imported pool '{}' guid '{}' != pinned '{}'",
            boot_identity.pool_name,
            guid.trim(),
            boot_identity.pool_guid
        );
    } else {
        let members = discover_and_stage_bf00_members(
            boot_identity.zfs_part_num,
            &boot_identity.pool_guid,
            Path::new(RESCUE_IMPORT_DIR),
            DISCOVERY_TIMEOUT,
        )?;
        ensure!(
            !members.is_empty(),
            "no validated BF00 ZFS mirror members discovered for pool '{}'",
            boot_identity.pool_name
        );
        import_and_verify_pool_by_guid(
            &boot_identity.pool_name,
            &boot_identity.pool_guid,
            boot_identity.zfs_part_num,
            Path::new(RESCUE_IMPORT_DIR),
            DISCOVERY_TIMEOUT,
        )?;
        cleanup.pool_name = Some(boot_identity.pool_name.clone());
    }

    let (_health, props_text) = query_zpool_health_and_properties(&boot_identity.pool_name)?;
    let parsed_pool = parse_zpool_get_all_output(&props_text)?;
    let feat_bytes = fs::read(Path::new("/usr").join(ZFS_FEATURES_USR_REL))
        .context("reading rescue /usr/share/loam/zfs-features.json")?;
    let rescue_feat: ZfsFeaturesManifest = serde_json::from_slice(&feat_bytes)?;
    rescue_feat.validate()?;
    verify_pool_feature_compatibility(
        &parsed_pool,
        &boot_identity.pool_compatibility,
        &boot_identity.pinned_profile_feature_guids,
        &rescue_feat.supported_rw_features,
        &[("independent rescue", &rescue_feat.supported_rw_features)],
    )?;
    Ok(())
}

fn restore_verified_seed_files_to_persist(
    persist_root: &Path,
    verified_closure: &VerifiedRescueClosure,
) -> Result<()> {
    for (seed_sha, seed_bytes) in &verified_closure.seed_bytes {
        let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{seed_sha}.json"));
        let needs_write = match read_confined_file_checked(persist_root, &seed_rel, true, true) {
            Ok(Some(existing)) => sha256_hex(&existing) != *seed_sha,
            Ok(None) | Err(_) => true,
        };
        if needs_write {
            write_atomic_durable_under(persist_root, &seed_rel, seed_bytes, 0o444)?;
        }
    }
    Ok(())
}

fn reconcile_rescue_persist_state(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    authorized: &mut AuthorizedDeployments,
    verified_closure: &VerifiedRescueClosure,
    reconcile_abandoned_trial: bool,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<(Option<String>, usize)> {
    // S5: Restore missing/corrupt verified Seed JSON files BEFORE rendering
    // canonical ESP expectations so build_canonical_esp_expectation never fails
    // on a missing retained Seed.
    restore_verified_seed_files_to_persist(persist_root, verified_closure)?;

    let mut reconciled_trial_id = None;
    let mut cleared_staged_count = 0usize;
    if reconcile_abandoned_trial {
        if authorized.trial.is_some() || !authorized.staged_boots.is_empty() {
            if let Some(trial) = authorized.trial.clone() {
                if !matches!(trial.phase, TrialPhase::Failed { .. }) {
                    authorized.fail_trial(
                        &trial.trial_id,
                        "abandoned_trial_reconciled_in_rescue".to_string(),
                    )?;
                }
                record_rescue_boot_failed(
                    persist_root,
                    BootFailedEntry {
                        trial_id: trial.trial_id.clone(),
                        boot_id: trial.boot_id,
                        seed_sha256: trial.seed_sha256,
                        kernel_boot_id: trial.kernel_boot_id,
                        reason: "abandoned_trial_reconciled_in_rescue".to_string(),
                        pstore: None,
                    },
                )?;
                authorized.clear_failed_trial(&trial.trial_id)?;
                reconciled_trial_id = Some(trial.trial_id);
            }
            cleared_staged_count = authorized.staged_boots.len();
            if cleared_staged_count > 0 {
                authorized.staged_boots.clear();
                authorized.revision = authorized
                    .revision
                    .checked_add(1)
                    .context("authorized.json revision overflow")?;
                authorized.validate()?;
            }
            write_atomic_durable_under(
                persist_root,
                Path::new(AUTHORIZED_REL_PATH),
                &authorized.to_canonical_bytes()?,
                0o644,
            )?;
        }
        // S5: Always run ESP cleanup on every `--reconcile-abandoned-trial`
        // invocation BEFORE formatting the store so retries after an
        // interrupted ESP cleanup never skip clearing stale grubenv/grub.cfg.
        sync_esps_from_rescue(persist_root, boot_identity, authorized, pubkey, expectation)?;
    }

    Ok((reconciled_trial_id, cleared_staged_count))
}

fn format_and_repopulate_store(
    bundle_dir: &Path,
    boot_identity: &BootIdentity,
    verified_closure: &VerifiedRescueClosure,
    cleanup: &mut RescueCleanupGuard,
) -> Result<usize> {
    let store_dev = match boot_identity.store_backend {
        StoreBackend::Zvol => discover_zvol_device(
            &format!("{}/local/seed-store", boot_identity.pool_name),
            DISCOVERY_TIMEOUT,
        )?,
        StoreBackend::Mdraid1 => {
            cleanup.stop_mdraid = true;
            assemble_mdraid_store(boot_identity, DISCOVERY_TIMEOUT)?
        }
    };
    format_ext4_verity_store(&store_dev, &boot_identity.store_fs_uuid)?;

    fs::create_dir_all(RESCUE_TARGET_MNT)?;
    mount(
        store_dev.as_path(),
        RESCUE_TARGET_MNT,
        "ext4",
        MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
        None,
    )
    .with_context(|| format!("mounting freshly formatted store {}", store_dev.display()))?;
    cleanup.target_mounted = true;
    enforce_mounted_dir_root_0700(Path::new(RESCUE_TARGET_MNT))?;

    let target_repo_path = Path::new(RESCUE_TARGET_MNT).join("repo");
    fs::create_dir_all(&target_repo_path)?;
    let (mut target_repo, _) = Repository::<Sha256HashValue>::init_path(
        CWD,
        &target_repo_path,
        RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()),
    )
    .context("initializing freshly formatted composefs repository")?;
    target_repo.require_verity()?;
    target_repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))?;

    let bundle_store = bundle_store_dir(bundle_dir)?;
    let mut ingested_objects = 0usize;
    for verified_img in &verified_closure.images {
        ingested_objects +=
            ingest_verified_bundle_image(&bundle_store, &target_repo, verified_img)?;
    }
    target_repo
        .sync()
        .context("target repo.sync() after rescue store rebuild")?;
    drop(target_repo);

    unmount(RESCUE_TARGET_MNT, UnmountFlags::empty()).context("unmounting rescue target store")?;
    cleanup.target_mounted = false;
    Ok(ingested_objects)
}

fn emit_rescue_rebuild_output(
    json_mode: bool,
    boot_identity: &BootIdentity,
    verified_closure: &VerifiedRescueClosure,
    ingested_objects: usize,
    reconciled_trial_id: Option<&str>,
    cleared_staged_count: usize,
) {
    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "rescue_rebuilt_store",
                "pool_name": boot_identity.pool_name,
                "store_backend": boot_identity.store_backend.as_str(),
                "store_fs_uuid": boot_identity.store_fs_uuid,
                "seeds_restored": verified_closure.seed_bytes.len(),
                "images_restored": verified_closure.images.len(),
                "objects_restored": ingested_objects,
                "reconciled_trial_id": reconciled_trial_id,
                "cleared_staged_boots": cleared_staged_count,
            })
        );
    } else {
        println!(
            "rescue-rebuild-store: ok seeds={} images={} objects={ingested_objects}",
            verified_closure.seed_bytes.len(),
            verified_closure.images.len()
        );
    }
}

struct VerifiedRescueClosure {
    seed_bytes: BTreeMap<String, Vec<u8>>,
    images: Vec<VerifiedBundleImage>,
}

/// Maps every required `seed_sha256` to the set of `boot_id`s that reference
/// it in `authorized.json` (using the shared `all_authorized_seed_digests()`
/// or `all_retained_seed_digests()` when `--reconcile-abandoned-trial` is set).
fn compute_target_seed_bindings(
    authorized: &AuthorizedDeployments,
    reconcile_abandoned_trial: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let target_digests = if reconcile_abandoned_trial {
        authorized.all_retained_seed_digests()
    } else {
        authorized.all_authorized_seed_digests()
    };

    let mut map: BTreeMap<String, BTreeSet<String>> = target_digests
        .into_iter()
        .map(|d| (d, BTreeSet::new()))
        .collect();

    for slot in authorized.all_retained_slots() {
        if let Some(bids) = map.get_mut(&slot.seed_sha256) {
            bids.insert(slot.boot_id);
        }
    }
    if !reconcile_abandoned_trial {
        for (bid, staged) in &authorized.staged_boots {
            if let Some(bids) = map.get_mut(&staged.seed_sha256) {
                bids.insert(bid.clone());
            }
        }
        if let Some(trial) = &authorized.trial
            && let Some(bids) = map.get_mut(&trial.seed_sha256)
        {
            bids.insert(trial.boot_id.clone());
        }
    }
    map
}

fn preverify_rescue_bundle_closure(
    bundle_dir: &Path,
    authorized: &AuthorizedDeployments,
    target_seed_bindings: &BTreeMap<String, BTreeSet<String>>,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<VerifiedRescueClosure> {
    ensure!(
        !target_seed_bindings.is_empty(),
        "empty authorized Seed closure"
    );
    let store_dir = bundle_store_dir(bundle_dir)?;

    let mut seed_bytes = BTreeMap::new();
    let mut image_digests = BTreeSet::new();
    for (seed_sha256, expected_boot_ids) in target_seed_bindings {
        ensure!(
            !authorized.retired_seeds.contains(seed_sha256),
            "target seed '{seed_sha256}' is in retired_seeds"
        );
        let raw = read_bundle_seed_bytes(bundle_dir, seed_sha256)?;
        let policy = AuthPolicy {
            format: 1,
            min_policy_epoch: authorized.min_policy_epoch,
            authorized_seeds: Some(vec![seed_sha256.clone()]),
        };
        let seed: SeedManifest = verify_seed(&raw, seed_sha256, pubkey, expectation, Some(&policy))
            .map_err(|e| anyhow::anyhow!("verifying bundle seed {seed_sha256}: {e}"))?;
        let computed_boot_id = compute_boot_id(&seed)?;
        for expected_bid in expected_boot_ids {
            ensure!(
                computed_boot_id == *expected_bid,
                "bundle seed {seed_sha256} computes boot_id '{computed_boot_id}' != expected '{expected_bid}'"
            );
        }
        image_digests.insert(seed.products.base.erofs_verity_digest);
        image_digests.insert(seed.products.apps.erofs_verity_digest);
        image_digests.insert(seed.products.config.erofs_verity_digest);
        seed_bytes.insert(seed_sha256.clone(), raw);
    }

    let mut images = Vec::with_capacity(image_digests.len());
    for digest in &image_digests {
        let verified = verify_bundle_image_closure(&store_dir, digest)
            .with_context(|| format!("pre-verifying bundle image closure '{digest}'"))?;
        images.push(verified);
    }

    Ok(VerifiedRescueClosure { seed_bytes, images })
}

fn record_rescue_boot_failed(persist_root: &Path, entry: BootFailedEntry) -> Result<()> {
    let mut log = match read_confined_file_checked(
        persist_root,
        Path::new(BOOT_FAILED_REL_PATH),
        true,
        true,
    )? {
        Some(raw) => serde_json::from_slice(&raw).context("parsing boot-failed.json")?,
        None => BootFailedLog::default(),
    };
    if log.record_idempotent(entry)? {
        write_atomic_durable_under(
            persist_root,
            Path::new(BOOT_FAILED_REL_PATH),
            &to_jcs_bytes(&log)?,
            0o644,
        )?;
    }
    Ok(())
}

fn sync_esps_from_rescue(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    authorized: &AuthorizedDeployments,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<()> {
    let layout_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(DISK_LAYOUT_REL_PATH))
            .context("reading disk-layout.json in rescue")?;
    let layout: DiskLayout = serde_json::from_slice(&layout_raw)?;
    layout.validate()?;

    let exp = build_canonical_esp_expectation(
        persist_root,
        authorized,
        boot_identity,
        pubkey,
        expectation,
    )?;
    let expected_uuids: BTreeSet<String> = layout
        .members
        .iter()
        .map(|m| m.esp_fat_uuid.to_ascii_uppercase())
        .collect();
    let clean_env = GrubEnv::new();

    let candidates = scan_gpt_partitions_by_guid(boot_identity.esp_part_num, &GPT_GUID_EF00_ESP);
    let mut synced = 0usize;
    for (idx, part) in candidates.iter().enumerate() {
        let Ok(uuid) = read_fat32_volume_uuid(part) else {
            continue;
        };
        if !expected_uuids.contains(&uuid) {
            continue;
        }
        let mnt = PathBuf::from(format!("/run/loam/rescue-esp-{idx}"));
        fs::create_dir_all(&mnt)?;
        mount(
            part.as_path(),
            mnt.as_path(),
            "vfat",
            MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV,
            Some(c"umask=0077"),
        )?;
        let res = (|| -> Result<()> {
            fs::create_dir_all(mnt.join("grub"))?;
            write_atomic_durable_no_chmod_under(
                &mnt.join("grub"),
                Path::new("grub.cfg"),
                exp.grub_cfg_text.as_bytes(),
            )?;
            write_grubenv_atomic(&mnt, Path::new("grub/grubenv"), &clean_env)?;
            rustix::fs::sync();
            Ok(())
        })();
        let um = unmount(mnt.as_path(), UnmountFlags::empty());
        res?;
        um?;
        synced += 1;
    }
    if synced == 0 {
        bail!("rescue abandoned-trial reconciliation found zero matching ESPs to clean");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
    use composefs::fsverity::{FsVerityHashValue, compute_verity};
    use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
    use loam_core::boot_auth::StagedBootEntry;
    use loam_core::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedProducts,
        StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
    };
    use std::ffi::OsStr;

    fn test_dir(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("rescue-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_single_obj_erofs(data: &[u8]) -> (Vec<u8>, String, String) {
        let dir_stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let mut tfs = FileSystem::<Sha256HashValue>::new(dir_stat);
        let obj_d = compute_verity::<Sha256HashValue>(data);
        let obj_hex = obj_d.to_hex();
        let leaf = tfs.push_leaf(
            Stat {
                st_mode: 0o644,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: BTreeMap::new(),
            },
            LeafContent::Regular(RegularFile::External(obj_d, data.len() as u64)),
        );
        tfs.root.insert(OsStr::new("f.bin"), Inode::leaf(leaf));
        let erofs = mkfs_erofs(&ValidatedFileSystem::new(tfs).unwrap()).into_vec();
        let erofs_hex = compute_verity::<Sha256HashValue>(&erofs).to_hex();
        (erofs, erofs_hex, obj_hex)
    }

    fn write_erofs_to_store(
        store: &Path,
        erofs: &[u8],
        erofs_hex: &str,
        obj: &[u8],
        obj_hex: &str,
    ) {
        fs::create_dir_all(store.join("images")).unwrap();
        fs::create_dir_all(store.join("objects").join(&obj_hex[..2])).unwrap();
        fs::write(store.join("images").join(erofs_hex), erofs).unwrap();
        fs::write(
            store
                .join("objects")
                .join(&obj_hex[..2])
                .join(&obj_hex[2..]),
            obj,
        )
        .unwrap();
    }

    fn make_test_seed(
        sk: &[u8; 32],
        erofs_hex: &str,
        bc: char,
        host: &str,
    ) -> (SeedManifest, Vec<u8>, String) {
        let h = "a".repeat(64);
        let bch = bc.to_string().repeat(64);
        sign_seed(
            UnsignedSeedManifest {
                format: 1,
                target: "x86_64-linux-gnu".into(),
                host: host.into(),
                policy_epoch: 1,
                products: SeedProducts {
                    base: BaseProduct {
                        erofs_verity_digest: format!("fsverity-sha256:{erofs_hex}"),
                        image_format: EROFS_IMAGE_FORMAT.into(),
                        kernel_sha256: format!("sha256:{h}"),
                        initrd_sha256: format!("sha256:{h}"),
                        abi_id: format!("sha256:{h}"),
                        microcode_sha256: None,
                        cmdline_policy: None,
                    },
                    apps: AppsProduct {
                        erofs_verity_digest: format!("fsverity-sha256:{erofs_hex}"),
                        image_format: EROFS_IMAGE_FORMAT.into(),
                        requires_base: format!("sha256:{h}"),
                        entries: BTreeMap::new(),
                    },
                    config: ConfigProduct {
                        erofs_verity_digest: format!("fsverity-sha256:{erofs_hex}"),
                        image_format: EROFS_IMAGE_FORMAT.into(),
                        boot_critical_digest: format!("sha256:{bch}"),
                    },
                    state: StateProduct {
                        digest: format!("sha256:{h}"),
                    },
                },
                evidence: SeedEvidence {
                    host_git_rev: None,
                    lock_sha256: format!("sha256:{h}"),
                    built_at: "2026-12-31T00:00:00Z".into(),
                },
            },
            sk,
            "k1",
        )
        .unwrap()
    }

    #[test]
    fn rescue_preverification_rejects_incomplete_wrong_host_retired_and_tampered_bundles() {
        let root = test_dir("preverify");
        let bundle = root.join("bundle");
        let store = bundle.join("store");
        fs::create_dir_all(bundle.join("seeds")).unwrap();

        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let exp = TrustExpectation {
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
        };

        let obj1 = vec![0x41u8; 8192];
        let (erofs1, erofs1_hex, obj1_hex) = make_single_obj_erofs(&obj1);
        write_erofs_to_store(&store, &erofs1, &erofs1_hex, &obj1, &obj1_hex);

        let obj2 = vec![0x42u8; 8192];
        let (erofs2, erofs2_hex, obj2_hex) = make_single_obj_erofs(&obj2);
        write_erofs_to_store(&store, &erofs2, &erofs2_hex, &obj2, &obj2_hex);

        let (s1, s1_bytes, s1_sha) = make_test_seed(&sk, &erofs1_hex, 'a', "m1-lab");
        let bid1 = compute_boot_id(&s1).unwrap();
        let (s2, s2_bytes, s2_sha) = make_test_seed(&sk, &erofs2_hex, 'b', "m1-lab");
        let bid2 = compute_boot_id(&s2).unwrap();

        let mut auth =
            AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &bid1, &s1_sha);
        auth.stage_boot(
            bid2,
            StagedBootEntry {
                seed_sha256: s2_sha.clone(),
                kernel_sha256: s2.products.base.kernel_sha256.clone(),
                initrd_sha256: s2.products.base.initrd_sha256.clone(),
                microcode_sha256: None,
                staged_at_revision: 2,
            },
        )
        .unwrap();

        // Write ONLY s1 into bundle -> full closure MUST fail (missing staged s2),
        // while --reconcile-abandoned-trial succeeds (needs only confirmed s1)!
        fs::write(
            bundle.join("seeds").join(format!("{s1_sha}.json")),
            &s1_bytes,
        )
        .unwrap();
        let full_bindings = compute_target_seed_bindings(&auth, false);
        assert!(
            preverify_rescue_bundle_closure(&bundle, &auth, &full_bindings, &pk, &exp).is_err()
        );

        let reconcile_bindings = compute_target_seed_bindings(&auth, true);
        let ok_rec =
            preverify_rescue_bundle_closure(&bundle, &auth, &reconcile_bindings, &pk, &exp)
                .unwrap();
        assert_eq!(ok_rec.seed_bytes.len(), 1);

        // Add s2 -> full closure passes!
        fs::write(
            bundle.join("seeds").join(format!("{s2_sha}.json")),
            &s2_bytes,
        )
        .unwrap();
        let ok_full =
            preverify_rescue_bundle_closure(&bundle, &auth, &full_bindings, &pk, &exp).unwrap();
        assert_eq!(ok_full.seed_bytes.len(), 2);

        // Wrong host expectation -> MUST reject!
        let wrong_exp = TrustExpectation {
            host: "other-host".into(),
            target: "x86_64-linux-gnu".into(),
        };
        assert!(
            preverify_rescue_bundle_closure(&bundle, &auth, &full_bindings, &pk, &wrong_exp)
                .is_err()
        );

        // Mark s2 retired -> MUST reject!
        let mut auth_retired = auth.clone();
        auth_retired.retired_seeds.insert(s2_sha.clone());
        assert!(
            preverify_rescue_bundle_closure(&bundle, &auth_retired, &full_bindings, &pk, &exp)
                .is_err()
        );

        // Tamper backing object -> MUST reject!
        let mut bad_obj = obj2.clone();
        bad_obj[0] ^= 0xFF;
        fs::write(
            store
                .join("objects")
                .join(&obj2_hex[..2])
                .join(&obj2_hex[2..]),
            &bad_obj,
        )
        .unwrap();
        assert!(
            preverify_rescue_bundle_closure(&bundle, &auth, &full_bindings, &pk, &exp).is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rescue_seed_restoration_repairs_missing_and_corrupt_persisted_seeds() {
        let root = test_dir("seed-restore");
        let persist = root.join("persist");
        fs::create_dir_all(persist.join(SEEDS_REL_DIR)).unwrap();

        let (sk, _) = generate_ed25519_keypair().unwrap();
        let obj = vec![0x55u8; 4096];
        let (_, erofs_hex, _) = make_single_obj_erofs(&obj);
        let (_, s1_bytes, s1_sha) = make_test_seed(&sk, &erofs_hex, 'a', "m1-lab");

        let mut closure = VerifiedRescueClosure {
            seed_bytes: BTreeMap::new(),
            images: Vec::new(),
        };
        closure.seed_bytes.insert(s1_sha.clone(), s1_bytes.clone());

        let target = persist.join(SEEDS_REL_DIR).join(format!("{s1_sha}.json"));
        // Corrupt existing seed -> must be repaired before ESP rendering.
        fs::write(&target, b"corrupt-truncated").unwrap();
        restore_verified_seed_files_to_persist(&persist, &closure).unwrap();
        assert_eq!(fs::read(&target).unwrap(), s1_bytes);

        // Missing seed -> must be restored.
        fs::remove_file(&target).unwrap();
        restore_verified_seed_files_to_persist(&persist, &closure).unwrap();
        assert_eq!(fs::read(&target).unwrap(), s1_bytes);

        let _ = fs::remove_dir_all(&root);
    }
}
