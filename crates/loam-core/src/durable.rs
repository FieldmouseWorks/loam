//! Single owner of durable atomic file replacement, bounded exclusive flock
//! serialization, monotonic timestamps, kernel boot-session identity, and
//! `STATX_MNT_ID_UNIQUE` mount identity (`CANON.md` §8, `M2_SPEC.md` §2).

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    AtFlags, CWD, FileType, FlockOperation, Mode, OFlags, Stat, StatxAttributes, StatxFlags,
    fchmod, flock, fstat, fsync, mkdirat, openat, renameat, statx, unlinkat,
};
use rustix::io::Errno;
use rustix::time::{ClockId, clock_gettime};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Linux UAPI `STATX_MNT_ID_UNIQUE` (`0x0000_4000`, Linux >= 6.8): non-reusable
/// 64-bit mount ID returned in `Statx::stx_mnt_id`.
const STATX_MNT_ID_UNIQUE_BIT: u32 = 0x0000_4000;

#[derive(Debug, Error)]
pub enum LockError {
    #[error("timed out waiting {timeout_ms}ms for exclusive lock '{path}'")]
    Timeout { path: String, timeout_ms: u64 },
    #[error("failed acquiring exclusive lock '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: anyhow::Error,
    },
}

/// Exclusive advisory flock acquired with a bounded wait timeout.
///
/// The lock file is intentionally never unlinked on drop so concurrent waiters
/// always serialize on the same inode.
pub struct BoundedFlock {
    file: File,
}

impl BoundedFlock {
    /// Clones the underlying locked open file description (sharing the exact
    /// same kernel `flock` lock across child process inheritance, `S9`).
    pub fn try_clone_file(&self) -> Result<File> {
        self.file
            .try_clone()
            .context("cloning locked BoundedFlock descriptor")
    }

    /// Returns `(st_dev, st_ino)` of the locked file descriptor.
    pub fn dev_ino(&self) -> Result<(u64, u64)> {
        let st = fstat(self.file.as_fd()).context("fstat BoundedFlock descriptor")?;
        Ok((st.st_dev, st.st_ino))
    }
    /// Acquires an exclusive lock at `rel_path` strictly beneath `root_dir`,
    /// walking intermediate directories with `O_NOFOLLOW` and creating missing
    /// parent directories (`0700`) if needed.
    pub fn acquire_under(
        root_dir: &Path,
        rel_path: &Path,
        timeout: Duration,
    ) -> std::result::Result<Self, LockError> {
        let display = root_dir.join(rel_path).display().to_string();
        let (parent_fd, file_name) = open_parent_dir_under(root_dir, rel_path, true, 0o700)
            .map_err(|source| LockError::Io {
                path: display.clone(),
                source,
            })?;
        Self::acquire_in_dir(parent_fd.as_fd(), &file_name, &display, timeout)
    }

    /// Acquires an exclusive lock on `file_name` directly inside `parent_fd`.
    pub fn acquire_in_dir(
        parent_fd: BorrowedFd<'_>,
        file_name: &str,
        display_path: &str,
        timeout: Duration,
    ) -> std::result::Result<Self, LockError> {
        validate_single_component(file_name).map_err(|source| LockError::Io {
            path: display_path.to_string(),
            source,
        })?;
        let fd = openat(
            parent_fd,
            file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| LockError::Io {
            path: display_path.to_string(),
            source: anyhow::Error::new(e).context("opening lock file"),
        })?;
        let file = File::from(fd);
        Self::flock_bounded(
            file,
            FlockOperation::NonBlockingLockExclusive,
            display_path,
            timeout,
        )
    }

    /// Acquires a bounded shared advisory flock directly on an existing real
    /// directory (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`). Used before opening
    /// a `composefs` `Repository` so an external exclusive repository flock
    /// cannot block callers indefinitely (`M3_SPEC.md` §7.2).
    pub fn acquire_shared_dir(
        dir_path: &Path,
        timeout: Duration,
    ) -> std::result::Result<Self, LockError> {
        let display = dir_path.display().to_string();
        let fd = openat(
            CWD,
            dir_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| LockError::Io {
            path: display.clone(),
            source: anyhow::Error::new(e).context("opening directory for shared flock"),
        })?;
        let file = File::from(fd);
        Self::flock_bounded(
            file,
            FlockOperation::NonBlockingLockShared,
            &display,
            timeout,
        )
    }

    fn flock_bounded(
        file: File,
        op: FlockOperation,
        display_path: &str,
        timeout: Duration,
    ) -> std::result::Result<Self, LockError> {
        let start = Instant::now();
        let mut sleep_ms = 5u64;
        loop {
            match flock(&file, op) {
                Ok(()) => return Ok(Self { file }),
                Err(Errno::WOULDBLOCK | Errno::INTR) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(LockError::Timeout {
                            path: display_path.to_string(),
                            timeout_ms: timeout.as_millis() as u64,
                        });
                    }
                    let remaining = timeout.saturating_sub(elapsed);
                    let nap = Duration::from_millis(sleep_ms).min(remaining);
                    thread::sleep(nap);
                    sleep_ms = (sleep_ms * 2).min(50);
                }
                Err(e) => {
                    return Err(LockError::Io {
                        path: display_path.to_string(),
                        source: anyhow::Error::new(e).context("flock(LOCK_NB)"),
                    });
                }
            }
        }
    }
}

/// Durably and atomically writes `bytes` to `rel_path` strictly beneath
/// `root_dir`: creates missing parent directories without following symlinks,
/// writes an exclusive `O_NOFOLLOW` temp file in the destination directory,
/// applies `mode`, `fsync`s the file, `renameat`s onto the target name, and
/// `fsync`s the parent directory.
pub fn write_atomic_durable_under(
    root_dir: &Path,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    write_atomic_durable_under_with_pre_rename_check(root_dir, rel_path, bytes, mode, || Ok(()))
}

/// Variant of [`write_atomic_durable_under`] that runs `pre_rename_check`
/// AFTER writing, chmodding, and `fsync`ing the temporary file and IMMEDIATELY
/// BEFORE the authoritative `renameat` (`M2_SPEC.md` §6.3 step 6, `S4`). If
/// `pre_rename_check` returns `Err`, the temporary file is unlinked and the
/// previous target remains untouched.
pub fn write_atomic_durable_under_with_pre_rename_check<E, F>(
    root_dir: &Path,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
    pre_rename_check: F,
) -> std::result::Result<(), E>
where
    E: From<anyhow::Error>,
    F: FnOnce() -> std::result::Result<(), E>,
{
    let (parent_fd, file_name) = open_parent_dir_under(root_dir, rel_path, true, 0o755)?;
    write_atomic_durable_in_dir_with_pre_rename_check(
        parent_fd.as_fd(),
        &file_name,
        bytes,
        mode,
        pre_rename_check,
    )
}

/// Durably and atomically writes `bytes` to `file_name` directly inside
/// `parent_fd` (no path separators, no symlinks).
pub fn write_atomic_durable_in_dir(
    parent_fd: BorrowedFd<'_>,
    file_name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    write_atomic_durable_in_dir_with_pre_rename_check(parent_fd, file_name, bytes, mode, || Ok(()))
}

/// Variant of [`write_atomic_durable_under`] for FAT32 ESPs (`vfat`), where
/// POSIX `fchmod` is unsupported (`EPERM`) and permissions are governed by
/// mount `umask=0077`.
pub fn write_atomic_durable_no_chmod_under(
    root_dir: &Path,
    rel_path: &Path,
    bytes: &[u8],
) -> Result<()> {
    let (parent_fd, file_name) = open_parent_dir_under(root_dir, rel_path, true, 0o755)?;
    write_atomic_durable_in_dir_core(parent_fd.as_fd(), &file_name, bytes, None, || Ok(()))
}

/// Core checked atomic durable write running `pre_rename_check` right after
/// temp-file `fsync` and immediately before `renameat` (`S4`).
pub fn write_atomic_durable_in_dir_with_pre_rename_check<E, F>(
    parent_fd: BorrowedFd<'_>,
    file_name: &str,
    bytes: &[u8],
    mode: u32,
    pre_rename_check: F,
) -> std::result::Result<(), E>
where
    E: From<anyhow::Error>,
    F: FnOnce() -> std::result::Result<(), E>,
{
    write_atomic_durable_in_dir_core(parent_fd, file_name, bytes, Some(mode), pre_rename_check)
}

fn write_atomic_durable_in_dir_core<E, F>(
    parent_fd: BorrowedFd<'_>,
    file_name: &str,
    bytes: &[u8],
    mode: Option<u32>,
    pre_rename_check: F,
) -> std::result::Result<(), E>
where
    E: From<anyhow::Error>,
    F: FnOnce() -> std::result::Result<(), E>,
{
    validate_single_component(file_name)?;
    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    let tmp_name = format!(".{file_name}.tmp.{}", hex::encode(rand));

    let tmp_fd = openat(
        parent_fd,
        tmp_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| format!("creating exclusive temp file '{tmp_name}'"))?;

    let mut tmp_file = File::from(tmp_fd);
    let write_res: Result<()> = (|| {
        tmp_file
            .write_all(bytes)
            .with_context(|| format!("writing temp file '{tmp_name}'"))?;
        if let Some(m) = mode {
            fchmod(tmp_file.as_fd(), Mode::from_raw_mode(m & 0o7777))
                .with_context(|| format!("fchmod 0{:o} on '{tmp_name}'", m & 0o7777))?;
        }
        fsync(tmp_file.as_fd()).with_context(|| format!("fsync '{tmp_name}'"))?;
        Ok(())
    })();

    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
        return Err(err.into());
    }

    if let Err(err) = pre_rename_check() {
        let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
        return Err(err);
    }

    if let Err(err) = renameat(parent_fd, tmp_name.as_str(), parent_fd, file_name)
        .with_context(|| format!("renameat '{tmp_name}' -> '{file_name}'"))
    {
        let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
        return Err(err.into());
    }

    fsync(parent_fd).with_context(|| format!("fsync parent directory after '{file_name}'"))?;
    Ok(())
}

const MAX_CONFINED_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Reads a confined regular file at `rel_path` strictly beneath `root_dir`,
/// walking every directory component with `O_DIRECTORY | O_NOFOLLOW`,
/// opening the leaf with `O_NOFOLLOW`, and verifying that `root_dir`, every
/// traversed parent directory, and the regular file itself are owned by root
/// (`uid == 0`) and not group- or world-writable (`(mode & 0o022) == 0`).
pub fn read_confined_root_owned_file_under(root_dir: &Path, rel_path: &Path) -> Result<Vec<u8>> {
    read_confined_root_owned_file_under_bounded(root_dir, rel_path, MAX_CONFINED_READ_BYTES)
}

/// Bounded variant of [`read_confined_root_owned_file_under`] allowing callers
/// handling verified binary boot payloads (kernels, initrds) to specify an
/// explicit maximum byte bound while retaining full `O_NOFOLLOW` + root
/// ownership + non-writable confinement.
pub fn read_confined_root_owned_file_under_bounded(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    read_confined_file_checked_bounded(root_dir, rel_path, true, false, max_bytes)?.with_context(
        || {
            format!(
                "missing required file '{}'",
                root_dir.join(rel_path).display()
            )
        },
    )
}

/// Streams and hashes a confined root-owned regular file strictly beneath
/// `root_dir`, rejecting files larger than `max_bytes` without buffering the
/// entire payload in memory.
pub fn sha256_confined_root_owned_file_under_bounded(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String> {
    sha256_confined_file_checked_bounded(root_dir, rel_path, true, max_bytes)
}

/// Internal streaming confined SHA-256 helper with configurable root-ownership
/// check (production callers always pass `require_root_owned = true`).
pub fn sha256_confined_file_checked_bounded(
    root_dir: &Path,
    rel_path: &Path,
    require_root_owned: bool,
    max_bytes: u64,
) -> Result<String> {
    let mut file =
        open_confined_regular_file_checked(root_dir, rel_path, require_root_owned, false)?
            .with_context(|| {
                format!(
                    "missing required file '{}'",
                    root_dir.join(rel_path).display()
                )
            })?;
    let display = root_dir.join(rel_path).display().to_string();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading confined file '{display}'"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        ensure!(
            total <= max_bytes,
            "confined file '{display}' exceeds {max_bytes} byte limit"
        );
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Optional variant of [`read_confined_root_owned_file_under`] that returns
/// `Ok(None)` ONLY when an intermediate directory or the leaf file does not
/// exist (`ENOENT`), while still failing closed on symlinks (`ELOOP`),
/// non-directories, non-regular files, non-root ownership, or group/world
/// writability.
pub fn read_optional_confined_root_owned_file_under(
    root_dir: &Path,
    rel_path: &Path,
) -> Result<Option<Vec<u8>>> {
    read_confined_file_checked(root_dir, rel_path, true, true)
}

/// Internal confined regular-file reader with configurable root-ownership check
/// (production callers always pass `require_root_owned = true`).
pub fn read_confined_file_checked(
    root_dir: &Path,
    rel_path: &Path,
    require_root_owned: bool,
    allow_not_found: bool,
) -> Result<Option<Vec<u8>>> {
    read_confined_file_checked_bounded(
        root_dir,
        rel_path,
        require_root_owned,
        allow_not_found,
        MAX_CONFINED_READ_BYTES,
    )
}

/// Bounded confined regular-file reader with configurable root-ownership check
/// and explicit maximum byte cap.
pub fn read_confined_file_checked_bounded(
    root_dir: &Path,
    rel_path: &Path,
    require_root_owned: bool,
    allow_not_found: bool,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    let Some(file) = open_confined_regular_file_checked(
        root_dir,
        rel_path,
        require_root_owned,
        allow_not_found,
    )?
    else {
        return Ok(None);
    };
    let display = root_dir.join(rel_path).display().to_string();
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading confined file '{display}'"))?;
    ensure!(
        (buf.len() as u64) <= max_bytes,
        "confined file '{display}' exceeds {max_bytes} byte limit"
    );
    Ok(Some(buf))
}

/// Opens a regular file strictly beneath `root_dir` without following symlinks
/// at any component, pinning the leaf via `O_PATH | O_NOFOLLOW` first (so FIFOs
/// cannot block and device nodes never fire open handlers) before reopening via
/// `/proc/self/fd/<fd>` with `O_NONBLOCK | O_NOCTTY` and verifying `(st_dev, st_ino)`.
pub fn open_confined_regular_file_checked(
    root_dir: &Path,
    rel_path: &Path,
    require_root_owned: bool,
    allow_not_found: bool,
) -> Result<Option<File>> {
    ensure!(
        !rel_path.is_absolute(),
        "relative path '{}' must not be absolute",
        rel_path.display()
    );
    let leaf = rel_path
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("path '{}' has no valid UTF-8 filename", rel_path.display()))?;
    validate_single_component(leaf)?;
    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));

    let mut cur = openat(
        CWD,
        root_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening confined root '{}'", root_dir.display()))?;
    verify_fd_ownership_and_mode(
        cur.as_fd(),
        &root_dir.display().to_string(),
        true,
        require_root_owned,
    )?;

    for comp in parent_rel.components() {
        let seg = match comp {
            std::path::Component::Normal(s) => s
                .to_str()
                .with_context(|| format!("non-UTF8 path segment in '{}'", rel_path.display()))?,
            std::path::Component::CurDir => continue,
            _ => bail!("unsafe path component in '{}'", rel_path.display()),
        };
        validate_single_component(seg)?;
        cur = match openat(
            cur.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if allow_not_found => return Ok(None),
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "opening confined subdir '{seg}' under '{}'",
                    root_dir.display()
                )));
            }
        };
        verify_fd_ownership_and_mode(cur.as_fd(), seg, true, require_root_owned)?;
    }

    // Pin the leaf with O_PATH | O_NOFOLLOW FIRST so a FIFO without a writer
    // cannot hang PID 1 and a device node never triggers its open handler (R2-1).
    let opath_fd = match openat(
        cur.as_fd(),
        leaf,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if allow_not_found => return Ok(None),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "pinning confined file '{}' under '{}'",
                rel_path.display(),
                root_dir.display()
            )));
        }
    };
    let display = root_dir.join(rel_path).display().to_string();
    let opath_st =
        verify_fd_ownership_and_mode(opath_fd.as_fd(), &display, false, require_root_owned)?;

    let proc_fd_path = format!("/proc/self/fd/{}", opath_fd.as_raw_fd());
    let file_fd = openat(
        CWD,
        &proc_fd_path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("reopening verified regular inode '{display}' via {proc_fd_path}"))?;
    let reopened_st =
        verify_fd_ownership_and_mode(file_fd.as_fd(), &display, false, require_root_owned)?;
    ensure!(
        reopened_st.st_dev == opath_st.st_dev && reopened_st.st_ino == opath_st.st_ino,
        "reopened inode mismatch for confined file '{display}'"
    );
    drop(opath_fd);
    Ok(Some(File::from(file_fd)))
}

fn verify_fd_ownership_and_mode(
    fd: BorrowedFd<'_>,
    label: &str,
    expect_dir: bool,
    require_root_owned: bool,
) -> Result<Stat> {
    let st = fstat(fd).with_context(|| format!("fstat '{label}'"))?;
    let ftype = FileType::from_raw_mode(st.st_mode);
    if expect_dir {
        ensure!(
            ftype == FileType::Directory,
            "confined path '{label}' is not a real directory"
        );
    } else {
        ensure!(
            ftype == FileType::RegularFile,
            "confined path '{label}' is not a regular file"
        );
    }
    if require_root_owned {
        ensure!(
            st.st_uid == 0,
            "confined path '{label}' must be owned by root (uid 0), got uid {}",
            st.st_uid
        );
    }
    let perm = st.st_mode & 0o7777;
    ensure!(
        (perm & 0o022) == 0,
        "confined path '{label}' must not be group- or world-writable (mode 0{perm:o})"
    );
    Ok(st)
}

/// Opens an existing directory strictly beneath `root_dir` component-by-component
/// with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, verifying every traversed directory
/// (including `root_dir`) is a real directory, non-group/world-writable, and
/// root-owned when `require_root_owned` is true. Returns `Ok(None)` only when an
/// intermediate segment or final directory does not exist (`ENOENT`) and
/// `allow_not_found` is true.
pub fn open_confined_dir_checked(
    root_dir: &Path,
    rel_dir: &Path,
    require_root_owned: bool,
    allow_not_found: bool,
) -> Result<Option<OwnedFd>> {
    ensure!(
        !rel_dir.is_absolute(),
        "relative path '{}' must not be absolute",
        rel_dir.display()
    );
    let mut cur = match openat(
        CWD,
        root_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if allow_not_found => return Ok(None),
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("opening confined root '{}'", root_dir.display())));
        }
    };
    verify_fd_ownership_and_mode(
        cur.as_fd(),
        &root_dir.display().to_string(),
        true,
        require_root_owned,
    )?;

    for comp in rel_dir.components() {
        let seg = match comp {
            std::path::Component::Normal(s) => s
                .to_str()
                .with_context(|| format!("non-UTF8 path segment in '{}'", rel_dir.display()))?,
            std::path::Component::CurDir => continue,
            _ => bail!("unsafe path component in '{}'", rel_dir.display()),
        };
        validate_single_component(seg)?;
        cur = match openat(
            cur.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if allow_not_found => return Ok(None),
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "opening confined subdir '{seg}' under '{}'",
                    root_dir.display()
                )));
            }
        };
        verify_fd_ownership_and_mode(cur.as_fd(), seg, true, require_root_owned)?;
    }
    Ok(Some(cur))
}

/// Opens `rel_dir` strictly beneath `root_dir` component-by-component with
/// `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, optionally creating missing dirs.
pub fn open_confined_dir_under(
    root_dir: &Path,
    rel_dir: &Path,
    create_missing: bool,
    dir_mode: u32,
) -> Result<OwnedFd> {
    ensure!(
        !rel_dir.is_absolute(),
        "relative path '{}' must not be absolute",
        rel_dir.display()
    );
    let mut cur = openat(
        CWD,
        root_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening confined root '{}'", root_dir.display()))?;

    for comp in rel_dir.components() {
        let seg = match comp {
            std::path::Component::Normal(s) => s
                .to_str()
                .with_context(|| format!("non-UTF8 path segment in '{}'", rel_dir.display()))?,
            std::path::Component::CurDir => continue,
            _ => bail!("unsafe path component in '{}'", rel_dir.display()),
        };
        validate_single_component(seg)?;
        if create_missing {
            match mkdirat(cur.as_fd(), seg, Mode::from_raw_mode(dir_mode & 0o7777)) {
                Ok(()) => {
                    fsync(cur.as_fd())
                        .with_context(|| format!("fsync parent after mkdir '{seg}'"))?;
                }
                Err(Errno::EXIST) => {}
                Err(e) => {
                    return Err(anyhow::Error::new(e).context(format!("mkdirat '{seg}'")));
                }
            }
        }
        cur = openat(
            cur.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| {
            format!(
                "opening confined subdir '{seg}' under '{}'",
                root_dir.display()
            )
        })?;
    }
    Ok(cur)
}

/// Opens the parent directory of `rel_path` strictly beneath `root_dir` with
/// `O_NOFOLLOW` on every component and returns `(parent_fd, leaf_name)`.
pub fn open_parent_dir_under(
    root_dir: &Path,
    rel_path: &Path,
    create_missing: bool,
    dir_mode: u32,
) -> Result<(OwnedFd, String)> {
    ensure!(
        !rel_path.is_absolute(),
        "relative path '{}' must not be absolute",
        rel_path.display()
    );
    let leaf = rel_path
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("path '{}' has no valid UTF-8 filename", rel_path.display()))?;
    validate_single_component(leaf)?;
    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = open_confined_dir_under(root_dir, parent_rel, create_missing, dir_mode)?;
    Ok((parent_fd, leaf.to_string()))
}

fn validate_single_component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\0'),
        "invalid single filename component '{name}'"
    );
    Ok(())
}

/// Generates a fresh 128-bit lowercase hex transaction / trial identifier from
/// the OS CSPRNG (`getrandom`).
pub fn random_tx_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Generates a fresh RFC 4122 v4 lowercase UUID (`8-4-4-4-12` hex) from the OS
/// CSPRNG (`getrandom`).
pub fn random_uuid() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// Returns Linux `CLOCK_MONOTONIC` milliseconds (strictly monotonic within one
/// kernel boot session, immune to wall-clock jumps).
pub fn monotonic_now_ms() -> Result<u64> {
    Ok(monotonic_now_usec()? / 1_000)
}

/// Returns Linux `CLOCK_MONOTONIC` nanoseconds.
pub fn monotonic_now_ns() -> Result<u64> {
    let ts = clock_gettime(ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).context("negative CLOCK_MONOTONIC seconds")?;
    let nsecs = u64::try_from(ts.tv_nsec).context("negative CLOCK_MONOTONIC nanoseconds")?;
    secs.checked_mul(1_000_000_000)
        .and_then(|ns| ns.checked_add(nsecs))
        .context("CLOCK_MONOTONIC nanoseconds overflow")
}

/// Returns Linux `CLOCK_MONOTONIC` microseconds (matching systemd D-Bus
/// `NextElapseUSecMonotonic`).
pub fn monotonic_now_usec() -> Result<u64> {
    let ts = clock_gettime(ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).context("negative CLOCK_MONOTONIC seconds")?;
    let nsecs = u64::try_from(ts.tv_nsec).context("negative CLOCK_MONOTONIC nanoseconds")?;
    secs.checked_mul(1_000_000)
        .and_then(|us| us.checked_add(nsecs / 1_000))
        .context("CLOCK_MONOTONIC microseconds overflow")
}

/// Reads and validates the kernel boot session UUID from
/// `/proc/sys/kernel/random/boot_id`.
pub fn kernel_boot_id() -> Result<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("reading /proc/sys/kernel/random/boot_id")?;
    let trimmed = raw.trim().to_ascii_lowercase();
    validate_uuid(&trimmed)?;
    Ok(trimmed)
}

/// Validates a canonical lowercase 36-char UUID (`8-4-4-4-12`).
pub fn validate_uuid(s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    ensure!(bytes.len() == 36, "expected 36-char UUID, got '{s}'");
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            ensure!(b == b'-', "invalid UUID dash at offset {idx} in '{s}'");
        } else {
            ensure!(
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
                "invalid lowercase hex in UUID '{s}'"
            );
        }
    }
    Ok(())
}

/// Queries the kernel for a non-reusable 64-bit `STATX_MNT_ID_UNIQUE` mount ID
/// (Linux >= 6.8). When `require_mount_root` is true, also asserts
/// `STATX_ATTR_MOUNT_ROOT` so ordinary subdirectories cannot masquerade as
/// mountpoints (`M2_SPEC.md` §3.4, `R2-11`).
pub fn statx_mnt_id_unique(path: &Path, require_mount_root: bool) -> Result<u64> {
    let req_mask = StatxFlags::from_bits_retain(STATX_MNT_ID_UNIQUE_BIT);
    let stx = statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, req_mask)
        .with_context(|| format!("statx(STATX_MNT_ID_UNIQUE) on '{}'", path.display()))?;
    ensure!(
        (stx.stx_mask & STATX_MNT_ID_UNIQUE_BIT) != 0,
        "kernel did not populate STATX_MNT_ID_UNIQUE for '{}' (stx_mask=0x{:x})",
        path.display(),
        stx.stx_mask
    );
    ensure!(
        stx.stx_mnt_id != 0,
        "statx returned zero stx_mnt_id for '{}'",
        path.display()
    );
    if require_mount_root {
        ensure!(
            stx.stx_attributes_mask
                .contains(StatxAttributes::MOUNT_ROOT)
                && stx.stx_attributes.contains(StatxAttributes::MOUNT_ROOT),
            "path '{}' is not a mount root (stx_attributes={:?}, mask={:?})",
            path.display(),
            stx.stx_attributes,
            stx.stx_attributes_mask
        );
    }
    Ok(stx.stx_mnt_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn make_confined_test_dir(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-core-test-tmp")
        };
        fs::create_dir_all(&base).expect("create test base");
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).expect("rand");
        let dir = base.join(format!(
            "durable-{tag}-{}-{}",
            std::process::id(),
            hex::encode(r)
        ));
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn write_atomic_durable_creates_replaces_and_rejects_symlinks() {
        let root = make_confined_test_dir("atomic");
        let rel = Path::new("nested/dir/state.json");
        write_atomic_durable_under(&root, rel, b"{\"v\":1}", 0o640).unwrap();
        let full = root.join(rel);
        assert_eq!(fs::read(&full).unwrap(), b"{\"v\":1}");
        assert_eq!(
            fs::metadata(&full).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Replacement preserves atomicity and mode.
        write_atomic_durable_under(&root, rel, b"{\"v\":2}", 0o644).unwrap();
        assert_eq!(fs::read(&full).unwrap(), b"{\"v\":2}");
        assert_eq!(
            fs::metadata(&full).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // Symlink intermediate directory must be rejected.
        let escape = root.join("sym");
        std::os::unix::fs::symlink(root.join("nested"), &escape).unwrap();
        let err = write_atomic_durable_under(&root, Path::new("sym/out.json"), b"x", 0o644)
            .expect_err("must reject symlink parent");
        assert!(format!("{err:#}").contains("opening confined subdir"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bounded_flock_serializes_and_times_out_without_unlinking_lockfile() {
        let root = make_confined_test_dir("flock");
        let lock_rel = Path::new("locks/switch.lock");
        let guard = BoundedFlock::acquire_under(&root, lock_rel, Duration::from_secs(1)).unwrap();

        let err = BoundedFlock::acquire_under(&root, lock_rel, Duration::from_millis(60))
            .err()
            .expect("second lock must time out");
        assert!(matches!(err, LockError::Timeout { .. }));

        drop(guard);
        assert!(
            root.join(lock_rel).is_file(),
            "lockfile must not be unlinked on drop"
        );
        let _guard2 =
            BoundedFlock::acquire_under(&root, lock_rel, Duration::from_millis(200)).unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn monotonic_clock_boot_id_and_statx_mnt_id_work() {
        let t1 = monotonic_now_ms().unwrap();
        let t2 = monotonic_now_ms().unwrap();
        assert!(t2 >= t1);

        let boot_id = kernel_boot_id().unwrap();
        validate_uuid(&boot_id).unwrap();
        assert!(validate_uuid("not-a-uuid").is_err());

        let root = make_confined_test_dir("statx");
        assert!(
            statx_mnt_id_unique(&root, true).is_err(),
            "ordinary non-mount-root directory must fail require_mount_root check"
        );
        let root_mnt = statx_mnt_id_unique(Path::new("/"), true)
            .expect("root '/' must report a unique mount ID and MOUNT_ROOT on Linux >= 6.8");
        assert!(root_mnt > 0);
        let non_root_mnt = statx_mnt_id_unique(&root, false)
            .expect("ordinary subdir must report a unique mount ID when require_mount_root=false");
        assert!(non_root_mnt > 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn confined_file_reader_rejects_symlinks_writable_modes_and_non_root() {
        let root = make_confined_test_dir("confined-read");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let rel = Path::new("dir/auth.json");
        write_atomic_durable_under(&root, rel, b"{\"ok\":true}", 0o644).unwrap();
        fs::set_permissions(root.join("dir"), fs::Permissions::from_mode(0o755)).unwrap();

        let bytes = read_confined_file_checked(&root, rel, false, false)
            .unwrap()
            .unwrap();
        assert_eq!(bytes, b"{\"ok\":true}");

        // Group/world writable file rejected.
        fs::set_permissions(root.join(rel), fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_confined_file_checked(&root, rel, false, false).is_err());
        fs::set_permissions(root.join(rel), fs::Permissions::from_mode(0o644)).unwrap();

        // Group/world writable parent directory rejected.
        fs::set_permissions(root.join("dir"), fs::Permissions::from_mode(0o775)).unwrap();
        assert!(read_confined_file_checked(&root, rel, false, false).is_err());
        fs::set_permissions(root.join("dir"), fs::Permissions::from_mode(0o755)).unwrap();

        // Leaf symlink rejected even with allow_not_found=true.
        std::os::unix::fs::symlink(root.join(rel), root.join("dir/link.json")).unwrap();
        assert!(
            read_confined_file_checked(&root, Path::new("dir/link.json"), false, true).is_err()
        );

        // Intermediate directory symlink rejected.
        std::os::unix::fs::symlink(root.join("dir"), root.join("symdir")).unwrap();
        assert!(
            read_confined_file_checked(&root, Path::new("symdir/auth.json"), false, true).is_err()
        );

        // Missing file returns None when allow_not_found=true.
        assert_eq!(
            read_confined_file_checked(&root, Path::new("dir/absent.json"), false, true).unwrap(),
            None
        );

        // FIFO without a writer must fail promptly via O_PATH without hanging (R2-1, R3-1).
        let dir_fd = open_confined_dir_under(&root, Path::new("dir"), false, 0o755).unwrap();
        rustix::fs::mknodat(
            dir_fd.as_fd(),
            "trap.fifo",
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let root_for_fifo = root.clone();
        thread::spawn(move || {
            let res =
                read_confined_file_checked(&root_for_fifo, Path::new("dir/trap.fifo"), false, true);
            let _ = tx.send(res);
        });
        let fifo_err = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("FIFO rejection hung past 2s deadline")
            .unwrap_err();
        assert!(format!("{fifo_err:#}").contains("not a regular file"));

        // When running unprivileged, require_root_owned=true rejects non-root owner.
        if !rustix::process::geteuid().is_root() {
            let err = read_confined_root_owned_file_under(&root, rel).unwrap_err();
            assert!(format!("{err:#}").contains("owned by root"));
        }

        // S4: Pre-rename check failure leaves existing target untouched and cleans temp file.
        let aborted: Result<()> = write_atomic_durable_under_with_pre_rename_check(
            &root,
            rel,
            b"{\"rev\":2}",
            0o644,
            || bail!("deadline expired right before rename"),
        );
        assert!(aborted.is_err());
        assert_eq!(fs::read(root.join(rel)).unwrap(), b"{\"ok\":true}");
        let entries: Vec<_> = fs::read_dir(root.join("dir"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".auth.json.tmp."))
            .collect();
        assert!(
            entries.is_empty(),
            "aborted temp file left behind: {entries:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bounded_confined_reader_sha256_and_shared_dir_flock_enforce_bounds() {
        let root = make_confined_test_dir("bounded-read");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let rel = Path::new("payload/blob.bin");
        let data = vec![0x5Au8; 1024 * 128];
        write_atomic_durable_under(&root, rel, &data, 0o644).unwrap();
        fs::set_permissions(root.join("payload"), fs::Permissions::from_mode(0o755)).unwrap();

        // Fails when file exceeds custom byte cap; succeeds when within cap.
        let over_err = read_confined_file_checked_bounded(&root, rel, false, false, 64 * 1024)
            .expect_err("payload larger than custom bound must fail");
        assert!(format!("{over_err:#}").contains("exceeds"));

        let read_back = read_confined_file_checked_bounded(&root, rel, false, false, 256 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(read_back, data);

        // Streaming bounded SHA-256 enforces cap and matches exact digest.
        assert!(sha256_confined_file_checked_bounded(&root, rel, false, 64 * 1024).is_err());
        let got_sha = sha256_confined_file_checked_bounded(&root, rel, false, 256 * 1024).unwrap();
        let expected_sha = hex::encode(Sha256::digest(&data));
        assert_eq!(got_sha, expected_sha);

        // acquire_shared_dir times out when an exclusive flock is held and succeeds after release.
        let lock_dir = root.join("repo-dir");
        fs::create_dir_all(&lock_dir).unwrap();
        let fd = openat(
            CWD,
            &lock_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let ex_file = File::from(fd);
        flock(&ex_file, FlockOperation::NonBlockingLockExclusive).unwrap();
        let err = BoundedFlock::acquire_shared_dir(&lock_dir, Duration::from_millis(80))
            .err()
            .expect("shared dir flock must time out while LOCK_EX is held");
        assert!(matches!(err, LockError::Timeout { .. }));

        drop(ex_file);
        let _sh = BoundedFlock::acquire_shared_dir(&lock_dir, Duration::from_millis(200))
            .expect("shared dir flock must succeed after LOCK_EX release");

        let _ = fs::remove_dir_all(&root);
    }
}
