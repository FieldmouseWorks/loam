use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, SeekFrom as RustixSeekFrom, copy_file_range, fstat, linkat, open,
    openat, seek,
};
use rustix::io::{Errno, FdFlags, dup, fcntl_setfd};

use crate::scratch::{ensure_confined_dir_fd, split_confined_file};

/// An unnamed temporary inode inside a confined scratch directory created via
/// `O_TMPFILE | O_RDWR | O_CLOEXEC`. Because no directory entry ever exists,
/// concurrent renames cannot hijack cleanup and the kernel reclaims the inode
/// automatically when the last descriptor closes (S1, R2-2, R3-2).
pub struct PinnedTempScratchFile {
    file: Option<File>,
}

impl PinnedTempScratchFile {
    /// Creates an unnamed `O_TMPFILE` inode inside `parent_dir` (confined under
    /// `/data/scratch/loam-m1`) and copies sparse data from the already-pinned
    /// `src` descriptor using `SEEK_DATA`/`SEEK_HOLE` + `copy_file_range`.
    pub fn create_sparse_copy_from_fd(src: &File, parent_dir: &Path, label: &str) -> Result<Self> {
        let total_len = src
            .metadata()
            .context("fstat pinned sparse source file")?
            .len();
        let (parent_norm, parent_fd) = ensure_confined_dir_fd(parent_dir)?;
        let mut dst_file = open_unnamed_rw_inode(&parent_fd, &parent_norm, label)?;
        copy_sparse_fd_to_fd(src, &mut dst_file, total_len)
            .with_context(|| format!("copying sparse disk into unnamed inode for '{label}'"))?;
        dst_file
            .sync_all()
            .with_context(|| format!("fsyncing unnamed sparse disk for '{label}'"))?;
        Ok(Self {
            file: Some(dst_file),
        })
    }

    /// Creates an unnamed `O_TMPFILE` R/W inode inside `parent_dir` populated
    /// with `bytes`, fsynced and rewound to offset 0.
    pub fn create_from_bytes(bytes: &[u8], parent_dir: &Path, label: &str) -> Result<Self> {
        let (parent_norm, parent_fd) = ensure_confined_dir_fd(parent_dir)?;
        let mut dst_file = open_unnamed_rw_inode(&parent_fd, &parent_norm, label)?;
        dst_file
            .write_all(bytes)
            .with_context(|| format!("writing unnamed inode for '{label}'"))?;
        dst_file
            .sync_all()
            .with_context(|| format!("fsyncing unnamed inode for '{label}'"))?;
        dst_file
            .seek(SeekFrom::Start(0))
            .with_context(|| format!("rewinding unnamed inode for '{label}'"))?;
        Ok(Self {
            file: Some(dst_file),
        })
    }

    pub fn file(&self) -> Result<&File> {
        self.file
            .as_ref()
            .context("pinned scratch file already sealed read-only")
    }

    pub fn file_mut(&mut self) -> Result<&mut File> {
        self.file
            .as_mut()
            .context("pinned scratch file already sealed read-only")
    }

    /// Opens a fresh independent `O_RDONLY | O_CLOEXEC` open file description
    /// pinned to the exact same inode via `/proc/self/fd/<fd>`.
    pub fn open_readonly_pinned(&self) -> Result<File> {
        open_readonly_inode_fd(self.file()?)
    }

    /// Seals this temporary disk read-only: opens a brand-new `O_RDONLY` open
    /// file description to the same inode and drops the `O_RDWR` handle so any
    /// QEMU OFD write locks on the `O_RDWR` description are released before
    /// launching read-only verifier guests.
    pub fn seal_readonly(&mut self) -> Result<File> {
        let ro = open_readonly_inode_fd(self.file()?)?;
        drop(self.file.take());
        Ok(ro)
    }
}

/// Prepares `data` inside an unnamed `O_TMPFILE` inode in the pinned confined
/// parent directory, fsyncs it, obtains an independent inode-verified
/// `O_RDONLY` handle via `/proc/self/fd/<fd>`, and ONLY AFTER preparation
/// succeeds atomically publishes the directory entry via `linkat` (failing with
/// `EEXIST` if the target already exists and leaving zero partial files or
/// pathname-cleanup races on error) (R2-1, R3-1).
pub fn write_new_pinned_readonly_scratch_file(
    file_path: &Path,
    data: &[u8],
) -> Result<(PathBuf, File)> {
    let (norm, parent, name) = split_confined_file(file_path)?;
    let (parent_norm, parent_fd) = ensure_confined_dir_fd(&parent)?;
    let mut file = open_unnamed_rw_inode(&parent_fd, &parent_norm, &norm.display().to_string())?;
    file.write_all(data)
        .with_context(|| format!("writing unnamed inode for '{}'", norm.display()))?;
    file.sync_all()
        .with_context(|| format!("fsyncing unnamed inode for '{}'", norm.display()))?;
    let ro_file = open_readonly_inode_fd(&file)?;
    let proc_fd = format!("/proc/self/fd/{}", file.as_raw_fd());
    linkat(CWD, &proc_fd, &parent_fd, name, AtFlags::SYMLINK_FOLLOW)
        .with_context(|| format!("publishing unnamed inode to '{}'", norm.display()))?;
    drop(file);
    Ok((norm, ro_file))
}

/// Opens a fresh independent `O_RDONLY | O_CLOEXEC` open file description to
/// the exact same inode as `file` via `/proc/self/fd/<fd>` (zero directory
/// traversal, immune to parent or filename replacement races) and verifies
/// `(st_dev, st_ino)` equality.
pub fn open_readonly_inode_fd(file: &File) -> Result<File> {
    reopen_inode_fd(file, OFlags::RDONLY | OFlags::CLOEXEC, "read-only")
}

/// Opens a fresh independent `O_RDWR | O_CLOEXEC` open file description to the
/// exact same inode as `file` via `/proc/self/fd/<fd>`. Each child QEMU run
/// receives its own open file description so kernel `F_OFD_SETLK` write locks
/// acquired by QEMU are released as soon as that run's descriptors close,
/// allowing sequential boots against the same mutable `O_TMPFILE` disk.
pub fn open_readwrite_inode_fd(file: &File) -> Result<File> {
    reopen_inode_fd(file, OFlags::RDWR | OFlags::CLOEXEC, "read-write")
}

fn reopen_inode_fd(file: &File, flags: OFlags, mode_label: &str) -> Result<File> {
    let proc_fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let fd = open(&proc_fd_path, flags, Mode::empty())
        .with_context(|| format!("opening {mode_label} inode handle via {proc_fd_path}"))?;
    let orig_st = fstat(file).context("fstat pinned scratch file")?;
    let new_st = fstat(&fd).with_context(|| format!("fstat {mode_label} pinned scratch file"))?;
    ensure!(
        orig_st.st_dev == new_st.st_dev && orig_st.st_ino == new_st.st_ino,
        "{mode_label} reopen inode mismatch on pinned scratch file"
    );
    Ok(File::from(fd))
}

/// Duplicates `file` into an inheritable descriptor (`FD_CLOEXEC` cleared) for
/// passing directly to child QEMU via `-add-fd set=N,fd=<raw>` with zero
/// pathname reopens (S1).
pub fn dup_inheritable(file: &File) -> Result<OwnedFd> {
    let dup_fd = dup(file).context("duplicating pinned fd for child inheritance")?;
    fcntl_setfd(&dup_fd, FdFlags::empty())
        .context("clearing FD_CLOEXEC on duplicated fd for QEMU -add-fd")?;
    Ok(dup_fd)
}

fn open_unnamed_rw_inode(parent_fd: &OwnedFd, parent_norm: &Path, label: &str) -> Result<File> {
    let fd = openat(
        parent_fd,
        ".",
        OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| {
        format!(
            "creating required O_TMPFILE unnamed inode for '{label}' in '{}'",
            parent_norm.display()
        )
    })?;
    Ok(File::from(fd))
}

fn copy_sparse_fd_to_fd(src: &File, dst: &mut File, total_len: u64) -> Result<()> {
    let mut pos = 0u64;
    let mut fallback_buf: Option<Vec<u8>> = None;
    while pos < total_len {
        let data_off = match seek(src, RustixSeekFrom::Data(pos)) {
            Ok(off) => off,
            Err(Errno::NXIO) => break,
            Err(err) => return Err(err).context("seeking next sparse data extent"),
        };
        if data_off >= total_len {
            break;
        }
        let hole_off = seek(src, RustixSeekFrom::Hole(data_off))
            .context("seeking end of sparse data extent")?
            .min(total_len);
        let mut off_in = data_off;
        let mut off_out = data_off;
        let mut remaining = hole_off.saturating_sub(data_off);
        while remaining > 0 {
            let chunk = usize::try_from(remaining).unwrap_or(usize::MAX);
            match copy_file_range(src, Some(&mut off_in), &*dst, Some(&mut off_out), chunk) {
                Ok(0) => bail!("unexpected EOF during copy_file_range at offset {off_in}"),
                Ok(n) => remaining -= n as u64,
                Err(Errno::XDEV | Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
                    let buf = fallback_buf.get_or_insert_with(|| vec![0u8; 64 * 1024]);
                    copy_extent_fallback(src, dst, off_in, remaining, buf)?;
                    break;
                }
                Err(err) => return Err(err).context("copy_file_range on sparse disk"),
            }
        }
        pos = hole_off;
    }
    dst.set_len(total_len)
        .context("setting final sparse length")?;
    Ok(())
}

fn copy_extent_fallback(
    src: &File,
    dst: &mut File,
    start: u64,
    mut remaining: u64,
    buf: &mut [u8],
) -> Result<()> {
    let mut reader = src
        .try_clone()
        .context("cloning src fd for fallback copy")?;
    reader.seek(SeekFrom::Start(start))?;
    dst.seek(SeekFrom::Start(start))?;
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        ensure!(n > 0, "unexpected EOF during fallback sparse copy");
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::MANDATED_SCRATCH_ROOT;

    #[test]
    fn unnamed_inode_seals_readonly_without_leaving_dir_entries() {
        // Prefer the mandated confined scratch dir when present (remi); on
        // ephemeral CI runners without `/data/scratch/loam-m1`, open O_TMPFILE
        // directly in the crate directory (creates zero directory entries and
        // never depends on `CARGO_TARGET_DIR`).
        let (dir_path, dir_fd) = if Path::new(MANDATED_SCRATCH_ROOT).is_dir() {
            ensure_confined_dir_fd(&Path::new(MANDATED_SCRATCH_ROOT).join("tmp")).unwrap()
        } else {
            let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let fd = open(
                &p,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            (p, fd)
        };

        let entries_before = std::fs::read_dir(&dir_path).unwrap().count();
        let mut rw = open_unnamed_rw_inode(&dir_fd, &dir_path, "unit-test").unwrap();
        rw.write_all(b"loam-unnamed-payload").unwrap();
        rw.sync_all().unwrap();

        assert_eq!(
            std::fs::read_dir(&dir_path).unwrap().count(),
            entries_before
        );

        let rw_h1 = open_readwrite_inode_fd(&rw).unwrap();
        rustix::fs::flock(&rw_h1, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
        let rw_h2 = open_readwrite_inode_fd(&rw).unwrap();
        assert!(
            rustix::fs::flock(&rw_h2, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .is_err(),
            "independent OFD must observe exclusive lock while first OFD is open"
        );
        drop(rw_h1);
        rustix::fs::flock(&rw_h2, rustix::fs::FlockOperation::NonBlockingLockExclusive).expect(
            "dropping first independent OFD must release its lock while base handle stays open",
        );
        drop(rw_h2);

        let mut pinned = PinnedTempScratchFile { file: Some(rw) };
        let mut ro = pinned.seal_readonly().unwrap();
        assert!(pinned.file().is_err(), "sealed file must drop RW handle");

        let mut read_back = Vec::new();
        ro.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, b"loam-unnamed-payload");
        assert_eq!(
            std::fs::read_dir(&dir_path).unwrap().count(),
            entries_before
        );
    }
}
