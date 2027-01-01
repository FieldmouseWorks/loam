//! Integration test exercising the REAL production `run_supervised_gc_worker_bin`
//! supervisor against the compiled `loam-boot internal-gc-worker` binary under
//! external `LOCK_EX` contention (`M3_SPEC.md` §7.2, `S9`, `S14`).

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use composefs::fsverity::{Algorithm, Sha256HashValue};
use composefs::repository::{Repository, RepositoryConfig};
use loam_boot::gc::run_supervised_gc_worker_bin;
use loam_core::durable::BoundedFlock;
use rustix::fs::{CWD, FlockOperation, Mode, OFlags, flock, openat};

fn temp_dir(tag: &str) -> PathBuf {
    let base = if Path::new("/data/scratch/loam-m1").is_dir() {
        PathBuf::from("/data/scratch/loam-m1/tmp")
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
    };
    fs::create_dir_all(&base).unwrap();
    let dir = base.join(format!("it-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn supervised_gc_worker_times_out_on_external_lock_ex_with_zero_deletions() {
    let root = temp_dir("gc-lock-ex-sup");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    let (repo, _) = Repository::<Sha256HashValue>::init_path(
        CWD,
        &repo_dir,
        RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()).set_insecure(),
    )
    .unwrap();
    let orphan_obj = repo.ensure_object(&vec![0x99u8; 8192]).unwrap();
    drop(repo);

    // Acquire a real BoundedFlock store.lock (inherited by worker on fd 0 per S9).
    let store_lock =
        BoundedFlock::acquire_under(&root, Path::new("store.lock"), Duration::from_secs(2))
            .unwrap();

    // Hold external LOCK_EX on repo_dir so internal-gc-worker blocks inside open_path.
    let dir_fd = openat(
        CWD,
        &repo_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let held_lock = File::from(dir_fd);
    flock(&held_lock, FlockOperation::NonBlockingLockExclusive).unwrap();

    let bin = Path::new(env!("CARGO_BIN_EXE_loam-boot"));
    let start = Instant::now();
    let err = run_supervised_gc_worker_bin(
        bin,
        &root,
        &repo_dir,
        &[],
        &store_lock,
        Duration::from_millis(500),
    )
    .unwrap_err();
    let elapsed = start.elapsed();

    assert!(
        format!("{err:#}").contains("E_GC_TIMEOUT"),
        "expected E_GC_TIMEOUT, got: {err:#}"
    );
    assert!(
        elapsed >= Duration::from_millis(450) && elapsed < Duration::from_secs(5),
        "unexpected timeout duration: {elapsed:?}"
    );

    // Release external repo lock and confirm store_lock was cleanly retained
    // and orphan object was untouched (zero deletions).
    drop(held_lock);
    drop(store_lock);

    let repo_after = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
    assert!(repo_after.open_object(&orphan_obj).is_ok());

    let _ = fs::remove_dir_all(&root);
}
