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
//!    that:
//!    - inherits the EXACT same `store.lock` open file description on fd 0 (`S9`),
//!    - arms `PR_SET_PDEATHSIG(SIGKILL)` + `getppid()` check immediately (`S9`),
//!    - is hard-killed (`SIGKILL`) on wall-clock timeout (`120s` default -> `E_GC_TIMEOUT`, 0 deletions).
//! 3. After verified sweep succeeds, prunes unreferenced validated 64-hex
//!    `/persist/var/lib/loam/boot-payloads/boots/<hex>/` directories via
//!    confined `O_DIRECTORY | O_NOFOLLOW` descriptors (`S10`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
use loam_core::durable::{
    BoundedFlock, open_confined_dir_checked, random_tx_id, read_confined_root_owned_file_under,
    statx_mnt_id_unique, write_atomic_durable_under,
};
use loam_core::manifests::{MOUNT_REGISTRY_SCHEMA, VerifiedMountRegistry};
use loam_core::seed::{AuthPolicy, TrustExpectation, strip_digest_prefix, verify_seed};
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, fstat, fsync, openat, statat, unlinkat,
};
use rustix::process::{Signal, getppid, set_parent_process_death_signal};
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

#[derive(Debug, Clone)]
pub struct InternalGcWorkerArgs {
    pub request_file: PathBuf,
    pub supervisor_pid: u32,
    pub store_lock_dev: u64,
    pub store_lock_ino: u64,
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
    };

    // Step 2: Execute the ENTIRE repository phase inside a bounded supervised
    // subprocess that inherits the exact same store.lock fd on stdin and sets
    // PR_SET_PDEATHSIG(SIGKILL) (`M3_SPEC.md` §7.2, `S9`).
    let exe = std::env::current_exe().context("resolving current loam-boot executable")?;
    let worker_res = run_supervised_gc_worker_bin(
        &exe,
        Path::new(RUN_LOAM_ROOT),
        Path::new(store_rw_repo),
        &pinned_digests,
        &store_lock,
        Duration::from_secs(timeout_secs),
    )?;
    drop(store_lock);

    // Step 3: Prune unreferenced validated 64-hex durable boot-payloads dirs
    // under esp.lock (3) -> authorized.lock (5) via confined descriptors (`S10`).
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
/// Arms `PR_SET_PDEATHSIG(SIGKILL)`, verifies `getppid() == supervisor_pid`,
/// verifies fd 0 matches the supervisor's inherited `store.lock` `(dev, ino)`
/// and keeps that open file description alive across the entire sweep (`S9`).
pub fn run_internal_gc_worker(args: &InternalGcWorkerArgs) -> Result<()> {
    // 1. Ensure immediate kernel SIGKILL if supervisor dies, and close the
    //    fork->prctl race by checking live ppid immediately afterward (`S9`).
    set_parent_process_death_signal(Some(Signal::KILL))
        .context("setting PR_SET_PDEATHSIG(SIGKILL) in GC worker")?;
    let observed_ppid = getppid().map(|p| p.as_raw_nonzero().get() as u32);
    ensure!(
        observed_ppid == Some(args.supervisor_pid),
        "GC worker supervisor {} already exited (observed ppid={observed_ppid:?})",
        args.supervisor_pid
    );

    // 2. Pin & verify fd 0 IS the exact inherited store.lock open file description,
    //    keeping it alive across the entire repository sweep!
    let inherited_lock_stdin = io::stdin();
    let lock_st = fstat(inherited_lock_stdin.as_fd())
        .context("fstat inherited store.lock descriptor on fd 0")?;
    ensure!(
        FileType::from_raw_mode(lock_st.st_mode) == FileType::RegularFile
            && lock_st.st_dev == args.store_lock_dev
            && lock_st.st_ino == args.store_lock_ino,
        "GC worker fd 0 ({}:{}) does not match supervisor store.lock ({}:{})",
        lock_st.st_dev,
        lock_st.st_ino,
        args.store_lock_dev,
        args.store_lock_ino
    );

    let req_bytes = fs::read(&args.request_file)
        .with_context(|| format!("reading GC worker request {}", args.request_file.display()))?;
    let req: GcWorkerRequest =
        serde_json::from_slice(&req_bytes).context("parsing GcWorkerRequest JSON")?;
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

struct TempReqGuard(PathBuf);
impl Drop for TempReqGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Production GC worker supervisor: passes the parent's exact `store_lock`
/// open file description to child fd 0 (`S9`) and enforces the hard wall-clock
/// timeout via `SIGKILL` (`M3_SPEC.md` §7.2). Exposed for real-binary
/// lock-contention integration tests (`S14`).
pub fn run_supervised_gc_worker_bin(
    bin: &Path,
    request_dir: &Path,
    repo_path: &Path,
    pinned_digests: &[String],
    store_lock: &BoundedFlock,
    timeout: Duration,
) -> Result<GcWorkerResult> {
    let req_bytes = serde_json::to_vec(&GcWorkerRequest {
        repo_path: repo_path.display().to_string(),
        pinned_digests: pinned_digests.to_vec(),
    })?;
    let token = random_tx_id()?;
    let req_name = format!("gc-worker-req-{}.json", &token[..16]);
    write_atomic_durable_under(request_dir, Path::new(&req_name), &req_bytes, 0o600)?;
    let req_path = request_dir.join(&req_name);
    let _req_guard = TempReqGuard(req_path.clone());

    let (lock_dev, lock_ino) = store_lock.dev_ino()?;
    let lock_dup: File = store_lock.try_clone_file()?;
    let parent_pid = std::process::id();

    let mut cmd = Command::new(bin);
    cmd.args([
        "internal-gc-worker",
        "--request-file",
        req_path.to_string_lossy().as_ref(),
        "--supervisor-pid",
        &parent_pid.to_string(),
        "--store-lock-dev",
        &lock_dev.to_string(),
        "--store-lock-ino",
        &lock_ino.to_string(),
    ])
    .stdin(Stdio::from(lock_dup))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let child = cmd
        .spawn()
        .with_context(|| format!("spawning supervised GC worker {}", bin.display()))?;
    supervise_gc_child(child, timeout)
}

fn supervise_gc_child(mut child: Child, timeout: Duration) -> Result<GcWorkerResult> {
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
                "E_GC_TIMEOUT: supervised composefs GC timed out after {}ms (external repository lock contention); aborted with zero deletions",
                timeout.as_millis()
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
    prune_unreferenced_boot_payloads_confined(persist_root, &live_boot_hexes, true)
}

/// Strictly descriptor-confined boot-payload pruner (`S10`): walks
/// `var/lib/loam/boot-payloads/boots` via `O_DIRECTORY | O_NOFOLLOW` +
/// ownership/mode checks, NEVER follows symlinks, and restricts deletion
/// strictly to unreferenced validated 64-char lowercase hex boot-ID directories.
fn prune_unreferenced_boot_payloads_confined(
    persist_root: &Path,
    live_boot_hexes: &BTreeSet<String>,
    require_root_owned: bool,
) -> Result<Vec<String>> {
    let boots_rel = Path::new(BOOT_PAYLOADS_REL_DIR).join("boots");
    let Some(boots_fd) =
        open_confined_dir_checked(persist_root, &boots_rel, require_root_owned, true)?
    else {
        return Ok(Vec::new());
    };

    let mut candidates = Vec::new();
    let mut dir_iter = Dir::read_from(&boots_fd).context("iterating confined boots/ directory")?;
    for entry_res in &mut dir_iter {
        let entry = entry_res.context("reading boots/ directory entry")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        // S10: ONLY validated 64-hex boot-ID names are eligible for pruning!
        if validate_raw_sha256(&name, "boot payload dir").is_err() {
            continue;
        }
        if !live_boot_hexes.contains(&name) {
            candidates.push(name);
        }
    }
    drop(dir_iter);

    let mut pruned = Vec::new();
    for hex_name in candidates {
        let st = statat(
            boots_fd.as_fd(),
            hex_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .with_context(|| format!("lstat boots/{hex_name}"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            continue;
        }
        let child_fd: OwnedFd = openat(
            boots_fd.as_fd(),
            hex_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening unreferenced boot payload dir boots/{hex_name}"))?;
        remove_confined_flat_payload_dir_contents(&child_fd, &hex_name)?;
        drop(child_fd);
        unlinkat(boots_fd.as_fd(), hex_name.as_str(), AtFlags::REMOVEDIR)
            .with_context(|| format!("rmdir boots/{hex_name}"))?;
        pruned.push(hex_name);
    }
    if !pruned.is_empty() {
        fsync(boots_fd.as_fd()).context("fsync boots/ after payload pruning")?;
    }
    pruned.sort();
    Ok(pruned)
}

fn remove_confined_flat_payload_dir_contents(dir_fd: &OwnedFd, label: &str) -> Result<()> {
    let mut leaves = Vec::new();
    let mut dir_iter = Dir::read_from(dir_fd)
        .with_context(|| format!("iterating unreferenced boot dir {label}"))?;
    for entry_res in &mut dir_iter {
        let entry = entry_res?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        leaves.push(name);
    }
    drop(dir_iter);

    for leaf in leaves {
        let st = statat(dir_fd.as_fd(), leaf.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .with_context(|| format!("lstat {label}/{leaf}"))?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            "refusing to delete non-regular entry '{label}/{leaf}' during boot payload pruning"
        );
        unlinkat(dir_fd.as_fd(), leaf.as_str(), AtFlags::empty())
            .with_context(|| format!("unlinking {label}/{leaf}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
    use composefs::fsverity::{Algorithm, compute_verity};
    use composefs::repository::RepositoryConfig;
    use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
    use rustix::fs::{FlockOperation, flock};
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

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

        let bogus_root = "f".repeat(64);
        assert!(
            execute_gc_repo_phase(&repo_dir, &[pinned_img_id.to_hex(), bogus_root], true).is_err()
        );
        let repo_check = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
        assert!(repo_check.open_object(&orphan_obj_id).is_ok());
        drop(repo_check);

        let res = execute_gc_repo_phase(&repo_dir, &[pinned_img_id.to_hex()], true).unwrap();
        assert!(res.objects_removed >= 2);
        assert_eq!(res.images_pruned, 1);

        let repo_after = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
        assert!(repo_after.open_digest(&pinned_img_id).is_ok());
        assert!(repo_after.open_object(&shared_id).is_ok());
        assert!(repo_after.open_object(&pinned_obj_id).is_ok());
        assert!(repo_after.open_digest(&orphan_img_id).is_err());
        assert!(repo_after.open_object(&orphan_obj_id).is_err());
        drop(repo_after);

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
    #[ignore = "invoked as supervised subprocess helper by gc_supervisor_times_out_under_external_lock_sh"]
    fn gc_lock_sh_worker_helper() {
        let repo_str = std::env::var("LOAM_TEST_GC_LOCK_SH_REPO").expect("repo env");
        set_parent_process_death_signal(Some(Signal::KILL)).unwrap();
        let res = execute_gc_repo_phase(Path::new(&repo_str), &[], true).unwrap();
        println!("{}", serde_json::to_string(&res).unwrap());
    }

    #[test]
    fn gc_supervisor_times_out_and_kills_worker_under_external_lock_sh_with_zero_deletions() {
        let root = test_dir("lock-sh-sup");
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

        // Hold external LOCK_SH -> open_path succeeds, Repository::gc blocks on LOCK_EX!
        let fd = openat(
            CWD,
            &repo_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let held = File::from(fd);
        flock(&held, FlockOperation::NonBlockingLockShared).unwrap();

        // Spawn helper subprocess through the REAL production supervise_gc_child timeout loop!
        let exe = std::env::current_exe().unwrap();
        let child = Command::new(&exe)
            .args([
                "--exact",
                "gc::tests::gc_lock_sh_worker_helper",
                "--ignored",
                "--nocapture",
            ])
            .env("LOAM_TEST_GC_LOCK_SH_REPO", &repo_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let child_pid = child.id();

        let err = supervise_gc_child(child, Duration::from_millis(500)).unwrap_err();
        assert!(
            format!("{err:#}").contains("E_GC_TIMEOUT"),
            "expected E_GC_TIMEOUT, got: {err:#}"
        );
        assert!(
            !Path::new(&format!("/proc/{child_pid}")).exists(),
            "supervised GC worker pid {child_pid} must be terminated and reaped on timeout"
        );

        drop(held);
        let check_repo = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
        assert!(check_repo.open_object(&orphan_obj).is_ok());
        drop(check_repo);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn boot_payload_pruning_rejects_symlinks_and_preserves_non_hex_and_live_dirs() {
        let root = test_dir("prune-s10");
        let persist = root.join("persist");
        let boots = persist.join(BOOT_PAYLOADS_REL_DIR).join("boots");
        let live_hex = "a".repeat(64);
        let stale_hex = "b".repeat(64);
        fs::create_dir_all(boots.join(&live_hex)).unwrap();
        fs::create_dir_all(boots.join(&stale_hex)).unwrap();
        fs::create_dir_all(boots.join("not-a-boot-id")).unwrap();
        fs::write(boots.join(&live_hex).join("vmlinuz"), b"live").unwrap();
        fs::write(boots.join(&stale_hex).join("vmlinuz"), b"stale").unwrap();
        fs::write(boots.join("not-a-boot-id").join("keep.txt"), b"keep").unwrap();

        let live = BTreeSet::from([live_hex.clone()]);
        let pruned = prune_unreferenced_boot_payloads_confined(&persist, &live, false).unwrap();
        assert_eq!(pruned, vec![stale_hex.clone()]);
        assert!(boots.join(&live_hex).is_dir());
        assert!(!boots.join(&stale_hex).exists());
        assert!(boots.join("not-a-boot-id").join("keep.txt").is_file());

        // Redirected symlinked boots/ directory MUST fail without deleting target contents!
        let persist_sym = root.join("persist-sym");
        let outside = root.join("outside-data");
        fs::create_dir_all(outside.join(&stale_hex)).unwrap();
        fs::write(outside.join(&stale_hex).join("important"), b"data").unwrap();
        fs::create_dir_all(persist_sym.join(BOOT_PAYLOADS_REL_DIR)).unwrap();
        symlink(
            &outside,
            persist_sym.join(BOOT_PAYLOADS_REL_DIR).join("boots"),
        )
        .unwrap();
        assert!(prune_unreferenced_boot_payloads_confined(&persist_sym, &live, false).is_err());
        assert!(outside.join(&stale_hex).join("important").is_file());

        let _ = fs::remove_dir_all(&root);
    }
}
