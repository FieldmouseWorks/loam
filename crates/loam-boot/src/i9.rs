//! Complete `I9` pool-feature compatibility verification across booted `base`,
//! all retained deployments' verified `base` EROFS images, and authenticated
//! independent `rescue` capabilities & durable payloads (`M3_SPEC.md` §6.4, §7.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_auth::{AuthorizedDeployments, SEEDS_REL_DIR, compute_boot_id};
use loam_core::boot_trial::{
    BOOT_PAYLOADS_REL_DIR, RUN_LOAM_ROOT, RescueManifest, acquire_store_lock,
    verify_rescue_manifest,
};
use loam_core::disk::{BootIdentity, DiskLayout};
use loam_core::durable::{
    BoundedFlock, random_tx_id, read_confined_file_checked_bounded,
    read_confined_root_owned_file_under, sha256_confined_root_owned_file_under_bounded,
};
use loam_core::seed::{AuthPolicy, TrustExpectation, strip_digest_prefix, verify_seed};
use loam_core::zfs_compat::{
    ZFS_FEATURES_USR_REL, ZfsFeaturesManifest, parse_zpool_get_all_output,
    verify_pool_feature_compatibility,
};
use rustix::fs::CWD;
use rustix::mount::{UnmountFlags, unmount};

use crate::esp::{MAX_BOOT_PAYLOAD_BYTES, detect_mounted_esps, query_zpool_health_and_properties};

pub struct VerifiedPoolAndRescue {
    pub pool_health: String,
    pub rescue_manifest: RescueManifest,
    pub rescue_manifest_bytes: Vec<u8>,
}

/// Opens a `composefs` repository with a bounded timeout against external
/// exclusive repository flocks (`M3_SPEC.md` §7.2), enforcing `require_verity()`
/// and `IntegrityPolicy::Explicit(VerityState::Enabled)`.
pub fn open_verified_repo_bounded(
    repo_path: &Path,
    timeout: Duration,
) -> Result<Repository<Sha256HashValue>> {
    let start = Instant::now();
    // Acquire a non-blocking bounded shared flock directly on the repository
    // directory first. Holding LOCK_SH here prevents any concurrent LOCK_EX
    // from stalling composefs's internal flock(LOCK_SH) inside open_path.
    let _dir_shared = BoundedFlock::acquire_shared_dir(repo_path, timeout)
        .map_err(|e| anyhow::anyhow!("bounded shared lock on composefs repo: {e}"))?;

    let remaining = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_millis(50));
    let owned_path = repo_path.to_path_buf();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let res = Repository::<Sha256HashValue>::open_path(CWD, &owned_path);
        let _ = tx.send(res);
    });

    let mut repo = match rx.recv_timeout(remaining) {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            bail!(
                "opening composefs repository '{}': {e:#}",
                repo_path.display()
            );
        }
        Err(_) => {
            bail!(
                "timed out waiting {}ms opening composefs repository '{}'",
                timeout.as_millis(),
                repo_path.display()
            );
        }
    };
    repo.require_verity()
        .context("composefs store repository failed require_verity()")?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .context("setting Explicit(VerityState::Enabled) on composefs store repository")?;
    Ok(repo)
}

/// Verifies the `I9` intersection of RW-supported OpenZFS features across:
/// 1. Booted verified `/usr/share/loam/zfs-features.json`,
/// 2. Authenticated persisted `rescue-manifest.json` AND verified durable
///    rescue payloads (`vmlinuz`, `initrd`, optional `microcode.img`),
/// 3. Every retained deployment slot in `authorized.json` (loading each
///    distinct retained `base` EROFS image's verified `zfs-features.json`
///    under `store.lock`).
///
/// Callers MUST ALSO run [`verify_mounted_esps_rescue_for_i9`] under `esp.lock`
/// before committing promotion so every mounted ESP's installed rescue manifest
/// and payloads are authenticated as well (`M3_SPEC.md` §3.3, §6.4).
#[allow(clippy::too_many_arguments)]
pub fn verify_pool_i9_base_and_persist(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    authorized: &AuthorizedDeployments,
    booted_base_verity_digest: &str,
    store_repo_path: &str,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    lock_timeout: Duration,
) -> Result<VerifiedPoolAndRescue> {
    verify_pool_i9_inner(
        persist_root,
        boot_identity,
        authorized,
        booted_base_verity_digest,
        None,
        RepoAccess::OpenOnDemand {
            store_repo_path,
            lock_timeout,
        },
        pubkey,
        expectation,
    )
}

/// Verifies the complete `I9` intersection for a candidate trial boot
/// (`booted base ∩ candidate base ∩ all retained bases ∩ installed rescue`)
/// using an already-opened verified `Repository` while the caller holds
/// `store.lock` (`M3_SPEC.md` §3.3, §6.4, §7.2).
#[allow(clippy::too_many_arguments)]
pub fn verify_pool_i9_for_candidate_with_repo(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    authorized: &AuthorizedDeployments,
    booted_base_verity_digest: &str,
    candidate_base_verity_digest: &str,
    repo: &Repository<Sha256HashValue>,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<VerifiedPoolAndRescue> {
    verify_pool_i9_inner(
        persist_root,
        boot_identity,
        authorized,
        booted_base_verity_digest,
        Some(candidate_base_verity_digest),
        RepoAccess::Held(repo),
        pubkey,
        expectation,
    )
}

enum RepoAccess<'a> {
    OpenOnDemand {
        store_repo_path: &'a str,
        lock_timeout: Duration,
    },
    Held(&'a Repository<Sha256HashValue>),
}

#[allow(clippy::too_many_arguments)]
fn verify_pool_i9_inner(
    persist_root: &Path,
    boot_identity: &BootIdentity,
    authorized: &AuthorizedDeployments,
    booted_base_verity_digest: &str,
    candidate_base_verity_digest: Option<&str>,
    repo_access: RepoAccess<'_>,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<VerifiedPoolAndRescue> {
    let (health, props_text) = query_zpool_health_and_properties(&boot_identity.pool_name)?;
    let parsed_pool = parse_zpool_get_all_output(&props_text)?;

    let booted_feat_bytes =
        read_confined_root_owned_file_under(Path::new("/usr"), Path::new(ZFS_FEATURES_USR_REL))
            .context("reading /usr/share/loam/zfs-features.json")?;
    let booted_feat: ZfsFeaturesManifest = serde_json::from_slice(&booted_feat_bytes)
        .context("parsing /usr/share/loam/zfs-features.json")?;
    booted_feat.validate()?;

    // 1. Authenticate installed independent rescue manifest AND its durable payloads.
    let (rescue_manifest, rescue_manifest_bytes) =
        authenticate_rescue_for_i9(persist_root, authorized, pubkey, expectation)?;

    // 2. Authenticate every retained deployment Seed and collect distinct base digests.
    let mut retained_bases = collect_retained_slot_bases(
        persist_root,
        authorized,
        booted_base_verity_digest,
        pubkey,
        expectation,
        true,
    )?;
    if let Some(cand_base) = candidate_base_verity_digest {
        if cand_base != booted_base_verity_digest {
            retained_bases
                .extra_base_digests
                .insert(cand_base.to_string());
        }
        retained_bases
            .slot_base_digests
            .push(("candidate base".to_string(), cand_base.to_string()));
    }

    // 3. Load verified ZfsFeaturesManifest from any retained/candidate base
    //    image that differs from the currently booted verified /usr.
    let mut base_features: BTreeMap<String, ZfsFeaturesManifest> = BTreeMap::new();
    base_features.insert(booted_base_verity_digest.to_string(), booted_feat.clone());
    if !retained_bases.extra_base_digests.is_empty() {
        match repo_access {
            RepoAccess::Held(repo) => {
                for digest_str in &retained_bases.extra_base_digests {
                    let feat = read_zfs_features_from_verified_base(repo, digest_str)?;
                    base_features.insert(digest_str.clone(), feat);
                }
            }
            RepoAccess::OpenOnDemand {
                store_repo_path,
                lock_timeout,
            } => {
                let _store_lock = acquire_store_lock(lock_timeout)
                    .context("acquiring store.lock for retained base I9 verification")?;
                let repo = open_verified_repo_bounded(Path::new(store_repo_path), lock_timeout)?;
                for digest_str in &retained_bases.extra_base_digests {
                    let feat = read_zfs_features_from_verified_base(&repo, digest_str)?;
                    base_features.insert(digest_str.clone(), feat);
                }
            }
        }
    }

    // 4. Verify complete I9 intersection across booted base, candidate base,
    //    installed rescue, and every retained deployment.
    let mut required_sets: Vec<(String, &BTreeMap<String, String>)> =
        Vec::with_capacity(2 + retained_bases.slot_base_digests.len());
    required_sets.push((
        "booted base".to_string(),
        &booted_feat.supported_rw_features,
    ));
    required_sets.push((
        "installed rescue".to_string(),
        &rescue_manifest.supported_rw_features,
    ));
    for (label, digest_str) in &retained_bases.slot_base_digests {
        let feat = base_features
            .get(digest_str)
            .with_context(|| format!("missing loaded zfs-features for base '{digest_str}'"))?;
        required_sets.push((label.clone(), &feat.supported_rw_features));
    }
    let borrowed: Vec<(&str, &BTreeMap<String, String>)> = required_sets
        .iter()
        .map(|(l, m)| (l.as_str(), *m))
        .collect();

    verify_pool_feature_compatibility(
        &parsed_pool,
        &boot_identity.pool_compatibility,
        &boot_identity.pinned_profile_feature_guids,
        &booted_feat.supported_rw_features,
        &borrowed,
    )?;
    Ok(VerifiedPoolAndRescue {
        pool_health: health,
        rescue_manifest,
        rescue_manifest_bytes,
    })
}

/// Verifies that every mounted ESP's `/loam/rescue/{rescue-manifest.json,vmlinuz,
/// initrd[,microcode.img]}` matches the authenticated rescue manifest & hashes
/// (`M3_SPEC.md` §3.3, §6.4). Caller must hold `esp.lock`.
pub fn verify_mounted_esps_rescue_for_i9(
    layout: &DiskLayout,
    rescue_manifest: &RescueManifest,
    expected_manifest_bytes: &[u8],
) -> Result<()> {
    let (mounted_esps, _) = detect_mounted_esps(layout)?;
    ensure!(
        !mounted_esps.is_empty(),
        "I9 rescue verification failed: no ESP mountpoints are currently mounted"
    );
    for esp_mp in &mounted_esps {
        let esp_root = Path::new(esp_mp);
        let rescue_rel = Path::new("loam/rescue");
        let esp_manifest_bytes =
            read_confined_root_owned_file_under(esp_root, &rescue_rel.join("rescue-manifest.json"))
                .with_context(|| {
                    format!("reading {esp_mp}/loam/rescue/rescue-manifest.json for I9 gate")
                })?;
        ensure!(
            esp_manifest_bytes == expected_manifest_bytes,
            "mounted ESP {esp_mp}/loam/rescue/rescue-manifest.json diverges from authenticated rescue manifest"
        );
        verify_confined_payload_sha(
            esp_root,
            &rescue_rel.join("vmlinuz"),
            &rescue_manifest.kernel_sha256,
        )?;
        verify_confined_payload_sha(
            esp_root,
            &rescue_rel.join("initrd"),
            &rescue_manifest.initrd_sha256,
        )?;
        if let Some(ucode_sha) = &rescue_manifest.microcode_sha256 {
            verify_confined_payload_sha(esp_root, &rescue_rel.join("microcode.img"), ucode_sha)?;
        }
    }
    Ok(())
}

fn authenticate_rescue_for_i9(
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<(RescueManifest, Vec<u8>)> {
    let rescue_rel_dir = Path::new(BOOT_PAYLOADS_REL_DIR).join("rescue");
    let rescue_manifest_bytes = read_confined_root_owned_file_under(
        persist_root,
        &rescue_rel_dir.join("rescue-manifest.json"),
    )
    .context("reading persisted rescue-manifest.json for I9 gate")?;
    let rescue_manifest = verify_rescue_manifest(
        &rescue_manifest_bytes,
        pubkey,
        expectation,
        authorized.min_rescue_epoch,
    )
    .context("authenticating persisted rescue-manifest.json for I9 gate")?;
    verify_confined_payload_sha(
        persist_root,
        &rescue_rel_dir.join("vmlinuz"),
        &rescue_manifest.kernel_sha256,
    )?;
    verify_confined_payload_sha(
        persist_root,
        &rescue_rel_dir.join("initrd"),
        &rescue_manifest.initrd_sha256,
    )?;
    if let Some(ucode_sha) = &rescue_manifest.microcode_sha256 {
        verify_confined_payload_sha(
            persist_root,
            &rescue_rel_dir.join("microcode.img"),
            ucode_sha,
        )?;
    }
    Ok((rescue_manifest, rescue_manifest_bytes))
}

struct RetainedSlotBases {
    slot_base_digests: Vec<(String, String)>,
    extra_base_digests: BTreeSet<String>,
}

fn collect_retained_slot_bases(
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    booted_base_verity_digest: &str,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    require_root_owned: bool,
) -> Result<RetainedSlotBases> {
    let retained_slots = authorized.all_retained_slots();
    let mut slot_base_digests: Vec<(String, String)> = Vec::with_capacity(retained_slots.len());
    let mut extra_base_digests: BTreeSet<String> = BTreeSet::new();
    // Cache `seed_sha256 -> (computed_boot_id, base_erofs_verity_digest)` so
    // EVERY slot unconditionally validates `computed_boot_id == slot.boot_id`.
    let mut verified_seed_cache: BTreeMap<String, (String, String)> = BTreeMap::new();

    for slot in &retained_slots {
        let (computed_boot_id, base_digest) =
            if let Some(cached) = verified_seed_cache.get(&slot.seed_sha256) {
                cached.clone()
            } else {
                let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{}.json", slot.seed_sha256));
                let seed_bytes = read_confined_file_checked_bounded(
                    persist_root,
                    &seed_rel,
                    require_root_owned,
                    false,
                    16 * 1024 * 1024,
                )?
                .with_context(|| {
                    format!(
                        "reading retained seed {} ({}[{}]) for I9 gate",
                        slot.seed_sha256, slot.boot_id, slot.slot
                    )
                })?;
                let policy = AuthPolicy {
                    format: 1,
                    min_policy_epoch: authorized.min_policy_epoch,
                    authorized_seeds: Some(vec![slot.seed_sha256.clone()]),
                };
                let seed = verify_seed(
                    &seed_bytes,
                    &slot.seed_sha256,
                    pubkey,
                    expectation,
                    Some(&policy),
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "verifying retained seed {} ({}[{}]) for I9 gate: {e}",
                        slot.seed_sha256,
                        slot.boot_id,
                        slot.slot
                    )
                })?;
                let bid = compute_boot_id(&seed)?;
                let bd = seed.products.base.erofs_verity_digest.clone();
                verified_seed_cache.insert(slot.seed_sha256.clone(), (bid.clone(), bd.clone()));
                (bid, bd)
            };

        ensure!(
            computed_boot_id == slot.boot_id,
            "retained seed {} computes boot_id '{computed_boot_id}', expected '{}'",
            slot.seed_sha256,
            slot.boot_id
        );

        if base_digest != booted_base_verity_digest {
            extra_base_digests.insert(base_digest.clone());
        }
        slot_base_digests.push((
            format!("retained {}[{}]", slot.boot_id, slot.slot),
            base_digest,
        ));
    }
    Ok(RetainedSlotBases {
        slot_base_digests,
        extra_base_digests,
    })
}

fn verify_confined_payload_sha(
    root: &Path,
    rel_path: &Path,
    expected_prefixed: &str,
) -> Result<()> {
    let expected_hex = strip_digest_prefix(expected_prefixed, "sha256:")
        .with_context(|| format!("invalid expected sha256 digest '{expected_prefixed}'"))?;
    let actual =
        sha256_confined_root_owned_file_under_bounded(root, rel_path, MAX_BOOT_PAYLOAD_BYTES)
            .with_context(|| {
                format!("verifying rescue payload {}", root.join(rel_path).display())
            })?;
    ensure!(
        actual == expected_hex,
        "rescue payload {} sha256 mismatch (got {actual}, expected {expected_hex})",
        root.join(rel_path).display()
    );
    Ok(())
}

fn read_zfs_features_from_verified_base(
    repo: &Repository<Sha256HashValue>,
    base_erofs_verity_digest: &str,
) -> Result<ZfsFeaturesManifest> {
    repo.require_verity()?;
    let hex = strip_digest_prefix(base_erofs_verity_digest, "fsverity-sha256:")?;
    let digest = Sha256HashValue::from_hex(hex)
        .map_err(|e| anyhow::anyhow!("invalid retained base verity digest '{hex}': {e}"))?;

    struct TempMountGuard(PathBuf);
    impl Drop for TempMountGuard {
        fn drop(&mut self) {
            let _ = unmount(&self.0, UnmountFlags::DETACH);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let token = random_tx_id()?;
    let mnt_dir = Path::new(RUN_LOAM_ROOT).join(format!("i9-base-{}", &token[..12]));
    fs::create_dir_all(&mnt_dir)
        .with_context(|| format!("creating temp I9 mountpoint {}", mnt_dir.display()))?;
    let _guard = TempMountGuard(mnt_dir.clone());

    let mnt_fd = repo
        .mount_digest(&digest, &MountOptions::default())
        .with_context(|| {
            format!("mounting verified retained base image '{base_erofs_verity_digest}'")
        })?;
    mount_at(mnt_fd, CWD, &mnt_dir).with_context(|| {
        format!(
            "attaching verified retained base image at {}",
            mnt_dir.display()
        )
    })?;

    let feat_bytes = read_confined_root_owned_file_under(&mnt_dir, Path::new(ZFS_FEATURES_USR_REL))
        .with_context(|| {
            format!(
                "reading {ZFS_FEATURES_USR_REL} from retained base '{base_erofs_verity_digest}'"
            )
        })?;
    let feat: ZfsFeaturesManifest = serde_json::from_slice(&feat_bytes).with_context(|| {
        format!("parsing {ZFS_FEATURES_USR_REL} from retained base '{base_erofs_verity_digest}'")
    })?;
    feat.validate()?;
    Ok(feat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{FlockOperation, Mode, OFlags, flock, openat};
    use std::fs::File;

    #[test]
    fn open_verified_repo_bounded_times_out_when_exclusive_flock_held() {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let repo_dir = base.join(format!("i9-flock-{}", std::process::id()));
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
        let Err(err) = open_verified_repo_bounded(&repo_dir, Duration::from_millis(120)) else {
            panic!("must time out when external exclusive repo flock is held");
        };
        let elapsed = start.elapsed();
        assert!(
            format!("{err:#}").contains("timed out"),
            "unexpected error: {err:#}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded repo open stalled for {elapsed:?}"
        );

        drop(held);
        let _ = fs::remove_dir_all(&repo_dir);
    }

    #[test]
    fn retained_slot_cache_still_enforces_boot_id_on_every_slot() {
        use loam_core::boot_auth::DeploymentSlots;
        use loam_core::durable::write_atomic_durable_under;
        use loam_core::seed::{
            AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence,
            SeedProducts, StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
        };
        use std::os::unix::fs::PermissionsExt;

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let root = base.join(format!("i9-slot-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();

        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let exp = TrustExpectation {
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
        };
        let h = "a".repeat(64);
        let unsigned = UnsignedSeedManifest {
            format: 1,
            target: "x86_64-linux-gnu".into(),
            host: "m1-lab".into(),
            policy_epoch: 1,
            products: SeedProducts {
                base: BaseProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    kernel_sha256: format!("sha256:{h}"),
                    initrd_sha256: format!("sha256:{h}"),
                    abi_id: format!("sha256:{h}"),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    requires_base: format!("sha256:{h}"),
                    entries: BTreeMap::new(),
                },
                config: ConfigProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    boot_critical_digest: format!("sha256:{h}"),
                },
                state: StateProduct {
                    digest: format!("sha256:{h}"),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: Some("rev1".into()),
                lock_sha256: format!("sha256:{h}"),
                built_at: "2026-12-31T00:00:00Z".into(),
            },
        };
        let (seed, seed_bytes, seed_sha) = sign_seed(unsigned, &sk, "k1").unwrap();
        let real_boot_id = compute_boot_id(&seed).unwrap();
        let bogus_boot_id = format!("sha256:{}", "f".repeat(64));
        assert_ne!(real_boot_id, bogus_boot_id);

        write_atomic_durable_under(
            &root,
            &Path::new(SEEDS_REL_DIR).join(format!("{seed_sha}.json")),
            &seed_bytes,
            0o444,
        )
        .unwrap();

        let mut auth = AuthorizedDeployments::new_initial(
            "m1-lab",
            "x86_64-linux-gnu",
            &real_boot_id,
            &seed_sha,
        );
        auth.previous_boot_id = Some(bogus_boot_id.clone());
        auth.deployments.insert(
            bogus_boot_id,
            DeploymentSlots {
                current_confirmed: seed_sha.clone(),
                previous_confirmed: None,
                pinned_fallback: None,
                confirmed_tx: None,
            },
        );
        auth.validate().unwrap();

        let Err(err) = collect_retained_slot_bases(
            &root,
            &auth,
            &format!("fsverity-sha256:{h}"),
            &pk,
            &exp,
            false,
        ) else {
            panic!("cached seed reused under mismatched deployment boot_id must fail");
        };
        assert!(format!("{err:#}").contains("computes boot_id"));

        let _ = fs::remove_dir_all(&root);
    }
}
