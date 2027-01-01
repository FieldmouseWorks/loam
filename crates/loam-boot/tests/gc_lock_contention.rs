//! Integration test proving `loam-boot internal-gc-worker` blocks cleanly
//! under an external `LOCK_EX` on the composefs repository directory and is
//! killed with zero deletions on timeout (`M3_SPEC.md` §7.2).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use composefs::fsverity::{Algorithm, Sha256HashValue};
use composefs::repository::{Repository, RepositoryConfig};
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
fn internal_gc_worker_blocks_on_external_lock_ex_and_aborts_with_zero_deletions() {
    let root = temp_dir("gc-lock-ex");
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

    let bin = env!("CARGO_BIN_EXE_loam-boot");
    let mut child = Command::new(bin)
        .arg("internal-gc-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let req = serde_json::json!({
        "repo_path": repo_dir.display().to_string(),
        "pinned_digests": [],
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(req.to_string().as_bytes())
        .unwrap();

    // Must remain blocked while external LOCK_EX is held.
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "internal-gc-worker unexpectedly exited while LOCK_EX was held"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Kill as parent supervisor does on timeout; verify zero deletions.
    child.kill().unwrap();
    let _ = child.wait();
    drop(held_lock);

    let repo_after = Repository::<Sha256HashValue>::open_path(CWD, &repo_dir).unwrap();
    assert!(repo_after.open_object(&orphan_obj).is_ok());

    let _ = fs::remove_dir_all(&root);
}
