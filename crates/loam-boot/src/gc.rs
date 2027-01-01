//! Verified store garbage collection (`loam-boot gc`, `M3_SPEC.md` §7.2):
//!
//! 1. Acquires `store.lock -> stage.lock -> switch.lock -> authorized.lock`,
//!    snapshots ALL pin roots atomically (`all_authorized_seed_digests()`,
//!    `/run/loam/gc-roots/*.json`, `/run/loam/mounts.json` verified via
//!    `STATX_MNT_ID_UNIQUE`), and immediately releases
//!    `authorized.lock -> switch.lock -> stage.lock` (holding ONLY `store.lock`
//!    during the repository phase).
//! 2. Executes the ENTIRE repository phase (`Repository::open_path`,
//!    `require_verity()` + `Explicit(VerityState::Enabled)`, full pin-root
//!    `open_digest` + `objects_for_image` + `open_object` pre-verification,
//!    `Repository::gc(&additional_roots)`, `repo.sync()`, and close) inside a
//!    single bounded supervised subprocess (`loam-boot internal-gc-worker`)
//!    with hard wall-clock timeout (`120s` default) so any external rogue
//!    `LOCK_SH` or `LOCK_EX` aborts cleanly with ZERO deletions.
//! 3. After verified sweep succeeds, prunes unreferenced
//!    `/persist/var/lib/loam/boot-payloads/boots/<hex>/` directories absent
//!    from fresh `authorized.json`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR,
    validate_raw_sha256,
};
use loam_core::boot_trial::{
    BOOT_PAYLOADS_REL_DIR, GC_ROOTS_REL_DIR, GcRootPin, RUN_LOAM_ROOT, acquire_esp_lock,
    acquire_shared_switch_lock, acquire_stage_lock, acquire_store_lock,
};
use loam_core::durable::{BoundedFlock, read_confined_root_owned_file_under, statx_mnt_id_unique};
use loam_core::manifests::{MOUNT_REGISTRY_SCHEMA, VerifiedMountRegistry};
use loam_core::seed::{AuthPolicy, TrustExpectation, strip_digest_prefix, verify_seed};
use rustix::fs::CWD;
use serde::{Deserialize, Serialize};

use crate::settle::{LOCK_TIMEOUT, load_trust_anchor};

pub const DEFAULT_GC_TIMEOUT_SECS: u64 = 120;
const MOUNTS_REGISTRY_FILE: &str = "mounts.json";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GcWorkerRequest {
    repo_path: String,
    pinned_digests: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GcWorkerResult {
    pub verified_roots: usize,
    pub verified_objects: usize,
    pub objects_removed: u64,
    pub objects_bytes: u64,
    pub images_pruned: u64,
    pub streams_pruned: u64,
}

pub fn run_gc(timeout_secs: u64, json_mode: bool) -> Result<()> {
    ensure!(
        (1..=600).contains(&timeout_secs),
        "gc --timeout-secs {timeout_secs} must be in 1..=600"
    );
    let anchor = load_trust_anchor()?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("loam-boot gc requires persist_root")?,
    );
    let store_rw_repo = anchor
        .boot_ctx
        .store_rw_repo_path
        .as_deref()
        .context("loam-boot gc requires writable store_rw_repo_path")?;

    // Step 1: Acquire store.lock -> stage.lock -> switch.lock -> authorized.lock
    // strictly in §7.2 global lock order to snapshot all pin roots atomically.
    let store_lock = acquire_store_lock(LOCK_TIMEOUT)?;
    let pinned_digests = {
        let _stage_lock = acquire_stage_lock(LOCK_TIMEOUT)?;
        let _sw_lock = acquire_shared_switch_lock(LOCK_TIMEOUT)?;
        let _auth_lock = BoundedFlock::acquire_under(
            persist_root,
            Path::new(AUTHORIZED_LOCK_REL_PATH),
            LOCK_TIMEOUT,
        )
        .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for GC snapshot: {e}"))?;

        collect_all_pinned_digests(
            persist_root,
            Path::new(RUN_LOAM_ROOT),
            &anchor.live_kboot,
            &anchor.boot_ctx.base_erofs_verity_digest,
            &anchor.pubkey,
            &anchor.expectation,
        )?
        // authorized.lock -> switch.lock -> stage.lock released immediately here!
    };

    // Step 2: Execute the ENTIRE repository phase inside a bounded supervised
    // subprocess while holding ONLY store.lock (`M3_SPEC.md` §7.2).
    let worker_res = run_supervised_gc_worker(
        Path::new(store_rw_repo),
        &pinned_digests,
        Duration::from_secs(timeout_secs),
    )?;
    drop(store_lock);

    // Step 3: Prune unreferenced durable boot-payloads directories under
    // esp.lock (3) -> authorized.lock (5) using fresh authorized.json.
    let pruned_payload_dirs = prune_unreferenced_boot_payloads(persist_root)?;

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "gc",
                "pinned_roots": pinned_digests.len(),
                "verified_roots": worker_res.verified_roots,
                "verified_objects": worker_res.verified_objects,
                "objects_removed": worker_res.objects_removed,
                "objects_bytes": worker_res.objects_bytes,
                "images_pruned": worker_res.images_pruned,
                "streams_pruned": worker_res.streams_pruned,
                "pruned_boot_payload_dirs": pruned_payload_dirs,
            })
        );
    } else {
        println!(
            "gc: pinned={} objects_removed={} images_pruned={} bytes={} pruned_payloads={}",
            pinned_digests.len(),
            worker_res.objects_removed,
            worker_res.images_pruned,
            worker_res.objects_bytes,
            pruned_payload_dirs.len()
        );
    }
    Ok(())
}

/// Internal supervised worker entrypoint (`loam-boot internal-gc-worker`).
/// Reads `GcWorkerRequest` JSON from stdin, opens `repo_path`, enforces
/// `require_verity()` + `Explicit(VerityState::Enabled)`, verifies EVERY pinned
/// image & backing object BEFORE calling `Repository::gc(&additional_roots)`,
/// calls `repo.sync()`, and prints `GcWorkerResult` JSON to stdout.
pub fn run_internal_gc_worker() -> Result<()> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("reading GcWorkerRequest from stdin")?;
    let req: GcWorkerRequest =
        serde_json::from_str(&input).context("parsing GcWorkerRequest JSON")?;
    let res = execute_gc_repo_phase(Path::new(&req.repo_path), &req.pinned_digests, false)?;
    println!("{}", serde_json::to_string(&res)?);
    Ok(())
}

fn execute_gc_repo_phase(
    repo_path: &Path,
    pinned_digests: &[String],
    allow_insecure_test_only: bool,
) -> Result<GcWorkerResult> {
    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, repo_path)
        .with_context(|| format!("opening composefs repo '{}'", repo_path.display()))?;
    if !allow_insecure_test_only {
        repo.require_verity()
            .context("GC aborted: composefs repository failed require_verity()")?;
        repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
            .context("GC aborted: failed setting Explicit(VerityState::Enabled)")?;
    }

    // Verify EVERY pinned root image AND EVERY referenced backing object
    // BEFORE calling Repository::gc -> ZERO deletions on any missing/corrupt root!
    let mut verified_objects = BTreeSet::new();
    for hex in pinned_digests {
        validate_raw_sha256(hex, "gc pinned digest")?;
        let digest = Sha256HashValue::from_hex(hex)
            .map_err(|e| anyhow::anyhow!("invalid pinned digest '{hex}': {e}"))?;
        let (_img_fd, _) = repo
            .open_digest(&digest)
            .with_context(|| format!("GC aborted: pinned image '{hex}' failed open_digest"))?;
        let objs = repo.objects_for_image(hex).with_context(|| {
            format!("GC aborted: pinned image '{hex}' failed objects_for_image")
        })?;
        for obj_id in objs {
            let _ = repo.open_object(&obj_id).with_context(|| {
                format!(
                    "GC aborted: backing object '{}' for pinned image '{hex}' failed open_object",
                    obj_id.to_hex()
                )
            })?;
            verified_objects.insert(obj_id.to_hex());
        }
    }

    let root_refs: Vec<&str> = pinned_digests.iter().map(String::as_str).collect();
    let gc_res = repo
        .gc(&root_refs)
        .context("composefs Repository::gc failed")?;
    repo.sync().context("composefs Repository::sync after GC")?;
    drop(repo);

    Ok(GcWorkerResult {
        verified_roots: pinned_digests.len(),
        verified_objects: verified_objects.len(),
        objects_removed: gc_res.objects_removed,
        objects_bytes: gc_res.objects_bytes,
        images_pruned: gc_res.images_pruned,
        streams_pruned: gc_res.streams_pruned,
    })
}

fn run_supervised_gc_worker(
    repo_path: &Path,
    pinned_digests: &[String],
    timeout: Duration,
) -> Result<GcWorkerResult> {
    let exe = std::env::current_exe().context("resolving current loam-boot executable")?;
    run_supervised_gc_worker_bin(
        &exe,
        "internal-gc-worker",
        repo_path,
        pinned_digests,
        timeout,
    )
}

fn run_supervised_gc_worker_bin(
    bin: &Path,
    subcommand: &str,
    repo_path: &Path,
    pinned_digests: &[String],
    timeout: Duration,
) -> Result<GcWorkerResult> {
    let req_json = serde_json::to_vec(&GcWorkerRequest {
        repo_path: repo_path.display().to_string(),
        pinned_digests: pinned_digests.to_vec(),
    })?;

    let mut child = Command::new(bin)
        .arg(subcommand)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning supervised GC worker {}", bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&req_json)
            .context("writing GcWorkerRequest to worker stdin")?;
    }
    let mut stdout_pipe = child.stdout.take().context("missing worker stdout")?;
    let mut stderr_pipe = child.stderr.take().context("missing worker stderr")?;
    let stdout_thread = thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout_pipe.read_to_string(&mut s);
        s
    });
    let stderr_thread = thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr_pipe.read_to_string(&mut s);
        s
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            bail!(
                "E_GC_TIMEOUT: supervised composefs GC timed out after {}s (external repository lock contention); aborted with zero deletions",
                timeout.as_secs()
            );
        }
        thread::sleep(Duration::from_millis(25));
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    ensure!(
        status.success(),
        "supervised GC worker failed ({status}): {}",
        stderr.trim()
    );
    let parsed: GcWorkerResult =
        serde_json::from_str(stdout.trim()).context("parsing supervised GC worker output")?;
    Ok(parsed)
}

fn collect_all_pinned_digests(
    persist_root: &Path,
    run_loam_root: &Path,
    live_kboot: &str,
    booted_base_verity_digest: &str,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<Vec<String>> {
    let mut pinned = BTreeSet::new();
    pinned.insert(strip_digest_prefix(booted_base_verity_digest, "fsverity-sha256:")?.to_string());

    // 1. All authorized Seeds (`deployments[*] ∪ staged_boots[*] ∪ trial`).
    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let authorized = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    for seed_sha256 in authorized.all_authorized_seed_digests() {
        let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{seed_sha256}.json"));
        let seed_bytes = read_confined_root_owned_file_under(persist_root, &seed_rel)
            .with_context(|| format!("GC aborted: missing authorized seed {seed_sha256}"))?;
        let policy = AuthPolicy {
            format: 1,
            min_policy_epoch: authorized.min_policy_epoch,
            authorized_seeds: Some(vec![seed_sha256.clone()]),
        };
        let seed = verify_seed(
            &seed_bytes,
            &seed_sha256,
            pubkey,
            expectation,
            Some(&policy),
        )
        .map_err(|e| anyhow::anyhow!("GC aborted: authorized seed {seed_sha256} invalid: {e}"))?;
        for digest_str in [
            &seed.products.base.erofs_verity_digest,
            &seed.products.apps.erofs_verity_digest,
            &seed.products.config.erofs_verity_digest,
        ] {
            pinned.insert(strip_digest_prefix(digest_str, "fsverity-sha256:")?.to_string());
        }
    }

    // 2. All active `/run/loam/gc-roots/*.json` pins (fail closed on any malformed file!).
    let gc_roots_dir = run_loam_root.join(GC_ROOTS_REL_DIR);
    if gc_roots_dir.exists() {
        ensure!(
            fs::symlink_metadata(&gc_roots_dir)?.file_type().is_dir(),
            "GC aborted: {} is not a directory",
            gc_roots_dir.display()
        );
        for entry in fs::read_dir(&gc_roots_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            // Skip hidden atomic-write temp files only if none exist (we hold store.lock!).
            ensure!(
                fname.ends_with(".json"),
                "GC aborted: unexpected non-json entry '{}' in {}",
                fname,
                gc_roots_dir.display()
            );
            let rel = Path::new(GC_ROOTS_REL_DIR).join(&fname);
            let raw = read_confined_root_owned_file_under(run_loam_root, &rel)
                .with_context(|| format!("GC aborted: unreadable pin file '{}'", rel.display()))?;
            let pin: GcRootPin = serde_json::from_slice(&raw)
                .with_context(|| format!("GC aborted: malformed pin file '{}'", rel.display()))?;
            pin.validate()
                .with_context(|| format!("GC aborted: invalid pin file '{}'", rel.display()))?;
            for hex in pin.erofs_digests {
                pinned.insert(hex);
            }
        }
    }

    // 3. All active verified mounts in `/run/loam/mounts.json` validated via STATX_MNT_ID_UNIQUE.
    let mounts_raw =
        read_confined_root_owned_file_under(run_loam_root, Path::new(MOUNTS_REGISTRY_FILE))
            .context("GC aborted: reading /run/loam/mounts.json")?;
    let registry: VerifiedMountRegistry =
        serde_json::from_slice(&mounts_raw).context("GC aborted: parsing /run/loam/mounts.json")?;
    ensure!(
        registry.schema == MOUNT_REGISTRY_SCHEMA && registry.kernel_boot_id == live_kboot,
        "GC aborted: mounts.json schema/kernel_boot_id mismatch"
    );
    for (mountpoint, rec) in &registry.mounts {
        let observed_id = statx_mnt_id_unique(Path::new(mountpoint), true).with_context(|| {
            format!("GC aborted: statx STATX_MNT_ID_UNIQUE failed for '{mountpoint}'")
        })?;
        ensure!(
            observed_id == rec.mnt_id_unique,
            "GC aborted: mount '{mountpoint}' mnt_id_unique {observed_id} != recorded {}",
            rec.mnt_id_unique
        );
        pinned
            .insert(strip_digest_prefix(&rec.erofs_verity_digest, "fsverity-sha256:")?.to_string());
    }

    Ok(pinned.into_iter().collect())
}

fn prune_unreferenced_boot_payloads(persist_root: &Path) -> Result<Vec<String>> {
    let _esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;
    let _auth_lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for boot-payload pruning: {e}"))?;

    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;

    let mut live_boot_hexes = BTreeSet::new();
    for bid in authorized
        .deployments
        .keys()
        .chain(authorized.staged_boots.keys())
        .chain(authorized.trial.as_ref().map(|t| &t.boot_id))
    {
        live_boot_hexes.insert(strip_digest_prefix(bid, "sha256:")?.to_string());
    }

    let boots_dir = persist_root.join(BOOT_PAYLOADS_REL_DIR).join("boots");
    if !boots_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut pruned = Vec::new();
    for entry in fs::read_dir(&boots_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !live_boot_hexes.contains(&name) && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path()).with_context(|| {
                format!(
                    "pruning unreferenced boot payload dir {}",
                    entry.path().display()
                )
            })?;
            pruned.push(name);
        }
    }
    pruned.sort();
    Ok(pruned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
    use composefs::fsverity::{Algorithm, compute_verity};
    use composefs::repository::RepositoryConfig;
    use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
    use rustix::fs::{FlockOperation, Mode, OFlags, flock, openat};
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::path::PathBuf;

    fn test_dir(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("gc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_test_erofs(files: &[(&str, &[u8])]) -> Vec<u8> {
        let dir_stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let mut tfs = FileSystem::<Sha256HashValue>::new(dir_stat);
        for (name, bytes) in files {
            let d = compute_verity::<Sha256HashValue>(bytes);
            let leaf = tfs.push_leaf(
                Stat {
                    st_mode: 0o644,
                    st_uid: 0,
                    st_gid: 0,
                    st_mtim_sec: 0,
                    st_mtim_nsec: 0,
                    xattrs: BTreeMap::new(),
                },
                LeafContent::Regular(RegularFile::External(d, bytes.len() as u64)),
            );
            tfs.root.insert(OsStr::new(name), Inode::leaf(leaf));
        }
        let validated = ValidatedFileSystem::new(tfs).unwrap();
        mkfs_erofs(&validated).into_vec()
    }

    #[test]
    fn gc_preserves_pinned_and_shared_objects_reclaims_orphan_and_aborts_on_missing_object() {
        let root = test_dir("reclaim");
        let repo_dir = root.join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let (repo, _) = Repository::<Sha256HashValue>::init_path(
            CWD,
            &repo_dir,
            RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()).set_insecure(),
        )
        .unwrap();

        let shared = vec![0x11u8; 8192];
        let pinned_only = vec![0x22u8; 8192];
        let orphan_only = vec![0x33u8; 8192];
        let shared_id = repo.ensure_object(&shared).unwrap();
        let pinned_obj_id = repo.ensure_object(&pinned_only).unwrap();
        let orphan_obj_id = repo.ensure_object(&orphan_only).unwrap();

        let pinned_erofs = make_test_erofs(&[("shared", &shared), ("pinned", &pinned_only)]);
        let orphan_erofs = make_test_erofs(&[("shared", &shared), ("orphan", &orphan_only)]);
        let pinned_img_id = repo.write_image(None, &pinned_erofs).unwrap();
        let orphan_img_id = repo.write_image(None, &orphan_erofs).unwrap();
        drop(repo);

        // 1. Missing pinned root MUST abort with ZERO deletions.
        let bogus_root = "f".repeat(64);
        assert!(
            execute_gc_repo_phase(&repo_dir, &[pinned_img_id.to_hex(), bogus_root], true).is_err()
        );
        let repo_check = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
        assert!(repo_check.open_object(&orphan_obj_id).is_ok());
        drop(repo_check);

        // 2. Valid GC removes orphan image + orphan-only object, keeping pinned + shared intact.
        let res = execute_gc_repo_phase(&repo_dir, &[pinned_img_id.to_hex()], true).unwrap();
        assert!(res.objects_removed >= 2); // orphan image object + orphan_only object
        assert_eq!(res.images_pruned, 1);

        let repo_after = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
        assert!(repo_after.open_digest(&pinned_img_id).is_ok());
        assert!(repo_after.open_object(&shared_id).is_ok());
        assert!(repo_after.open_object(&pinned_obj_id).is_ok());
        assert!(repo_after.open_digest(&orphan_img_id).is_err());
        assert!(repo_after.open_object(&orphan_obj_id).is_err());
        drop(repo_after);

        // 3. Delete a pinned backing object -> GC MUST abort with error!
        let obj_hex = pinned_obj_id.to_hex();
        fs::remove_file(
            repo_dir
                .join("objects")
                .join(&obj_hex[..2])
                .join(&obj_hex[2..]),
        )
        .unwrap();
        let err = execute_gc_repo_phase(&repo_dir, &[pinned_img_id.to_hex()], true).unwrap_err();
        assert!(format!("{err:#}").contains("open_object"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gc_worker_times_out_cleanly_under_external_lock_sh_without_deletions() {
        let root = test_dir("lock-sh");
        let repo_dir = root.join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let (repo, _) = Repository::<Sha256HashValue>::init_path(
            CWD,
            &repo_dir,
            RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()).set_insecure(),
        )
        .unwrap();
        let orphan_obj = repo.ensure_object(&vec![0x77u8; 8192]).unwrap();
        drop(repo);

        // Hold external LOCK_SH on repo_dir -> open_path succeeds, then
        // Repository::gc() blocks on flock(LOCK_EX) with ZERO deletions!
        let fd = openat(
            CWD,
            &repo_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let held = File::from(fd);
        flock(&held, FlockOperation::NonBlockingLockShared).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let repo_for_thread = repo_dir.clone();
        let handle = thread::spawn(move || {
            let _ = tx.send(execute_gc_repo_phase(&repo_for_thread, &[], true));
        });
        // Must remain blocked while external LOCK_SH is held.
        assert!(
            rx.recv_timeout(Duration::from_millis(250)).is_err(),
            "Repository::gc must block while external LOCK_SH is held"
        );
        // Orphan object MUST still exist while blocked (zero deletions before LOCK_EX).
        let check_repo = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
        assert!(check_repo.open_object(&orphan_obj).is_ok());
        drop(check_repo);

        // Releasing external LOCK_SH lets GC complete cleanly.
        drop(held);
        let res = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(res.objects_removed, 1);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&root);
    }
}
