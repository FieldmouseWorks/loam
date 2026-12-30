use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, linkat, mkdirat, open, openat, renameat, statat,
    unlinkat,
};
use rustix::io::Errno;

pub const MANDATED_SCRATCH_ROOT: &str = "/data/scratch/loam-m1";

/// Ensures `path` stays strictly inside `/data/scratch/loam-m1`, rejects `..`
/// traversal, and rejects symlinks anywhere along the existing path prefix.
pub fn confine_scratch_path(path: &Path) -> Result<PathBuf> {
    confine_path_under(Path::new(MANDATED_SCRATCH_ROOT), path, true)
}

/// Ensures `dir` is confined inside `/data/scratch/loam-m1`, opens every
/// component with `O_DIRECTORY | O_NOFOLLOW` (creating missing segments via
/// `mkdirat`), and returns both the normalized path and race-free directory fd.
pub fn ensure_confined_dir_fd(dir: &Path) -> Result<(PathBuf, OwnedFd)> {
    ensure_confined_dir_fd_under(Path::new(MANDATED_SCRATCH_ROOT), dir)
}

fn ensure_confined_dir_fd_under(root: &Path, dir: &Path) -> Result<(PathBuf, OwnedFd)> {
    let norm = confine_path_under(root, dir, false)?;
    let mut cur_fd = open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening root directory /")?;

    let mut cur_path = PathBuf::from("/");
    for comp in norm.components() {
        let seg = match comp {
            Component::RootDir => continue,
            Component::Normal(s) => s,
            other => bail!(
                "unexpected path component {other:?} in '{}'",
                norm.display()
            ),
        };
        cur_path.push(seg);
        let next_fd = match openat(
            &cur_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                match mkdirat(&cur_fd, seg, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("mkdirat '{}'", cur_path.display()));
                    }
                }
                openat(
                    &cur_fd,
                    seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| {
                    format!(
                        "opening newly created dir '{}' without symlinks",
                        cur_path.display()
                    )
                })?
            }
            Err(Errno::LOOP | Errno::NOTDIR) => {
                bail!(
                    "symlink or non-directory rejected at '{}'",
                    cur_path.display()
                );
            }
            Err(err) => {
                return Err(err).with_context(|| format!("opening dir '{}'", cur_path.display()));
            }
        };
        cur_fd = next_fd;
    }
    Ok((norm, cur_fd))
}

pub fn ensure_confined_dir(dir: &Path) -> Result<PathBuf> {
    let (norm, _fd) = ensure_confined_dir_fd(dir)?;
    Ok(norm)
}

/// Opens an existing confined directory strictly via `O_DIRECTORY | O_NOFOLLOW`
/// without creating missing segments.
fn open_existing_confined_dir_fd(dir: &Path) -> Result<(PathBuf, OwnedFd)> {
    let norm = confine_path_under(Path::new(MANDATED_SCRATCH_ROOT), dir, false)?;
    let mut cur_fd = open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening root directory /")?;

    let mut cur_path = PathBuf::from("/");
    for comp in norm.components() {
        let seg = match comp {
            Component::RootDir => continue,
            Component::Normal(s) => s,
            other => bail!(
                "unexpected path component {other:?} in '{}'",
                norm.display()
            ),
        };
        cur_path.push(seg);
        cur_fd = openat(
            &cur_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| match err {
            Errno::LOOP | Errno::NOTDIR => {
                anyhow::anyhow!(
                    "symlink or non-directory rejected at '{}'",
                    cur_path.display()
                )
            }
            other => anyhow::Error::new(other).context(format!(
                "opening dir '{}' without symlinks",
                cur_path.display()
            )),
        })?;
    }
    Ok((norm, cur_fd))
}

/// Walks an existing confined directory tree and rejects any symlink anywhere
/// beneath it (protecting external subprocesses like `cargo` from pre-planted
/// symlinks such as `target-initrd/debug` or `cargo-home/registry`).
pub fn reject_symlinks_recursive(dir: &Path) -> Result<()> {
    let (norm, _fd) = open_existing_confined_dir_fd(dir)?;
    walk_no_symlinks(&norm)
}

fn walk_no_symlinks(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading dir '{}'", dir.display()))? {
        let entry = entry.with_context(|| format!("iterating '{}'", dir.display()))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("lstat '{}'", path.display()))?;
        ensure!(
            !meta.file_type().is_symlink(),
            "pre-existing symlink rejected inside scratch at '{}'",
            path.display()
        );
        if meta.file_type().is_dir() {
            walk_no_symlinks(&path)?;
        }
    }
    Ok(())
}

pub(crate) fn split_confined_file(file_path: &Path) -> Result<(PathBuf, PathBuf, &OsStr)> {
    split_confined_file_under(Path::new(MANDATED_SCRATCH_ROOT), file_path)
}

fn split_confined_file_under<'a>(
    root_dir: &Path,
    file_path: &'a Path,
) -> Result<(PathBuf, PathBuf, &'a OsStr)> {
    let norm = normalize_absolute_no_traversal(file_path)?;
    let root = normalize_absolute_no_traversal(root_dir)?;
    ensure!(
        norm.starts_with(&root) && norm != root,
        "file path '{}' escapes mandated scratch root '{}'",
        file_path.display(),
        root.display()
    );
    let parent = norm
        .parent()
        .context("scratch file path missing parent")?
        .to_path_buf();
    let name = file_path
        .file_name()
        .context("scratch file path missing filename")?;
    Ok((norm, parent, name))
}

/// Ensures `file_path` is strictly confined inside `/data/scratch/loam-m1`,
/// its parent prefix has no symlinks, and if it exists it is a regular file.
pub fn confine_scratch_file(file_path: &Path) -> Result<PathBuf> {
    let (norm, parent, _name) = split_confined_file(file_path)?;
    reject_symlinks_on_existing_prefix(&parent)?;
    match fs::symlink_metadata(&norm) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink escape rejected at file '{}'",
                norm.display()
            );
            ensure!(
                meta.file_type().is_file(),
                "expected regular file at '{}'",
                norm.display()
            );
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting file '{}'", norm.display()));
        }
    }
    Ok(norm)
}

/// Atomically creates a brand-new unique subdirectory inside `parent_dir`
/// using `mkdirat` on the `O_DIRECTORY | O_NOFOLLOW`-pinned parent descriptor.
pub fn create_exclusive_confined_subdir(parent_dir: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        !name.is_empty()
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains('\0')
            && name != "."
            && name != "..",
        "unsafe directory name '{name}'"
    );
    let (parent_norm, parent_fd) = ensure_confined_dir_fd(parent_dir)?;
    mkdirat(&parent_fd, name, Mode::from_raw_mode(0o755))
        .with_context(|| format!("mkdirat '{}/{name}'", parent_norm.display()))?;
    let _child_fd = openat(
        &parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("verifying new subdir '{}/{name}'", parent_norm.display()))?;
    Ok(parent_norm.join(name))
}

/// Pinned exclusive temporary file inside a `O_DIRECTORY | O_NOFOLLOW` parent
/// directory, supporting race-free `read`, `commit_as` (`renameat`), and
/// `cleanup` (`unlinkat`) without ever re-traversing parent paths.
pub struct ConfinedTempFile {
    parent_fd: OwnedFd,
    tmp_name: String,
    tmp_path: PathBuf,
}

impl ConfinedTempFile {
    pub fn create(parent_dir: &Path, tmp_name: String) -> Result<(Self, File)> {
        ensure!(
            !tmp_name.is_empty()
                && !tmp_name.contains('/')
                && !tmp_name.contains('\\')
                && !tmp_name.contains('\0')
                && tmp_name != "."
                && tmp_name != "..",
            "unsafe temp filename '{tmp_name}'"
        );
        let (parent_norm, parent_fd) = ensure_confined_dir_fd(parent_dir)?;
        let tmp_path = parent_norm.join(&tmp_name);
        let fd = openat(
            &parent_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .with_context(|| format!("exclusively creating '{}'", tmp_path.display()))?;
        Ok((
            Self {
                parent_fd,
                tmp_name,
                tmp_path,
            },
            File::from(fd),
        ))
    }

    pub fn open_readonly(&self) -> Result<File> {
        let fd = openat(
            &self.parent_fd,
            &self.tmp_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening '{}' read-only", self.tmp_path.display()))?;
        Ok(File::from(fd))
    }

    pub fn commit_as(self, target_name: &OsStr) -> Result<()> {
        renameat(
            &self.parent_fd,
            &self.tmp_name,
            &self.parent_fd,
            target_name,
        )
        .inspect_err(|_| {
            let _ = unlinkat(&self.parent_fd, &self.tmp_name, AtFlags::empty());
        })?;
        Ok(())
    }

    pub fn cleanup(self) {
        let _ = unlinkat(&self.parent_fd, &self.tmp_name, AtFlags::empty());
    }
}

/// Atomically creates a brand-new regular file via `openat` (`O_DIRECTORY | O_NOFOLLOW`
/// chain on every parent segment, then `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`).
pub fn create_exclusive_scratch_file(file_path: &Path) -> Result<(PathBuf, File)> {
    let (norm, parent, name) = split_confined_file(file_path)?;
    let (_parent_norm, parent_fd) = ensure_confined_dir_fd(&parent)?;
    let fd = openat(
        &parent_fd,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .with_context(|| format!("exclusively creating '{}' via openat", norm.display()))?;
    Ok((norm, File::from(fd)))
}

/// Opens an existing scratch file read-only via `openat` (`O_DIRECTORY | O_NOFOLLOW`
/// chain on every parent segment, then `O_RDONLY | O_NOFOLLOW`).
pub fn open_readonly_scratch_file(file_path: &Path) -> Result<File> {
    let (norm, parent, name) = split_confined_file(file_path)?;
    let (_parent_norm, parent_fd) = open_existing_confined_dir_fd(&parent)?;
    let fd = openat(
        &parent_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening '{}' read-only via openat", norm.display()))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("fstat '{}'", norm.display()))?;
    ensure!(
        meta.is_file(),
        "expected regular file at '{}'",
        norm.display()
    );
    Ok(file)
}

/// Opens an existing scratch file read-write via `openat` (`O_DIRECTORY | O_NOFOLLOW`
/// chain on every parent segment, then `O_RDWR | O_NOFOLLOW`).
pub fn open_rdwr_scratch_file(file_path: &Path) -> Result<File> {
    let (norm, parent, name) = split_confined_file(file_path)?;
    let (_parent_norm, parent_fd) = open_existing_confined_dir_fd(&parent)?;
    let fd = openat(
        &parent_fd,
        name,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening '{}' read-write via openat", norm.display()))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("fstat '{}'", norm.display()))?;
    ensure!(
        meta.is_file(),
        "expected regular file at '{}'",
        norm.display()
    );
    Ok(file)
}

/// Writes bytes atomically to a brand-new exclusive scratch file (`openat` `O_EXCL | O_NOFOLLOW`).
pub fn write_new_scratch_file(file_path: &Path, data: &[u8]) -> Result<PathBuf> {
    write_new_scratch_file_with_mode(file_path, data, 0o600)
}

/// Writes bytes atomically to a brand-new exclusive scratch file and applies
/// the exact POSIX permission mode directly on the open file descriptor via
/// `fchmod` (immune to umask and path replacement races).
pub fn write_new_scratch_file_with_mode(
    file_path: &Path,
    data: &[u8],
    mode: u32,
) -> Result<PathBuf> {
    let (norm, mut file) = create_exclusive_scratch_file(file_path)?;
    file.write_all(data)
        .with_context(|| format!("writing '{}'", norm.display()))?;
    fchmod(&file, Mode::from_raw_mode(mode & 0o7777))
        .with_context(|| format!("fchmod {:04o} on '{}'", mode & 0o7777, norm.display()))?;
    file.sync_all()
        .with_context(|| format!("fsyncing '{}'", norm.display()))?;
    Ok(norm)
}

/// Writes bytes atomically to a confined scratch file using an exclusive
/// temporary file created via `openat(O_EXCL | O_NOFOLLOW)` inside the pinned
/// parent directory descriptor, synced, and committed via `renameat` (immune
/// to parent-directory replacement races and preserves any existing target on
/// error) (S8).
pub fn write_atomic_scratch_file(file_path: &Path, data: &[u8]) -> Result<PathBuf> {
    let mut committed = write_atomic_scratch_file_group(&[(file_path, data)])?;
    Ok(committed.remove(0))
}

/// Stages and `fsync`s ALL files in `entries` to exclusive temporary files
/// inside their pinned confined parent directories BEFORE committing any target
/// via `renameat`. Before each replacement, any pre-existing regular target is
/// preserved via a same-directory hardlink backup so a failure on any later
/// entry restores every previously replaced file and unlinks newly created ones
/// (S8).
pub fn write_atomic_scratch_file_group(entries: &[(&Path, &[u8])]) -> Result<Vec<PathBuf>> {
    write_atomic_file_group_under(Path::new(MANDATED_SCRATCH_ROOT), entries)
}

struct StagedAtomicEntry {
    norm: PathBuf,
    parent_fd: OwnedFd,
    tmp_name: String,
    backup_name: Option<String>,
    final_name: String,
}

fn write_atomic_file_group_under(root: &Path, entries: &[(&Path, &[u8])]) -> Result<Vec<PathBuf>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut staged = stage_atomic_entries(root, entries, pid, nanos)?;
    commit_atomic_entries(&mut staged, pid, nanos)?;
    Ok(staged.into_iter().map(|item| item.norm).collect())
}

fn stage_atomic_entries(
    root: &Path,
    entries: &[(&Path, &[u8])],
    pid: u32,
    nanos: u128,
) -> Result<Vec<StagedAtomicEntry>> {
    let mut seen = BTreeSet::<PathBuf>::new();
    let mut staged: Vec<StagedAtomicEntry> = Vec::with_capacity(entries.len());
    let stage_res: Result<()> = (|| {
        for (idx, (file_path, data)) in entries.iter().enumerate() {
            let (norm, parent, name) = split_confined_file_under(root, file_path)?;
            ensure!(
                seen.insert(norm.clone()),
                "duplicate atomic destination '{}'",
                norm.display()
            );
            let final_name = name
                .to_str()
                .context("non-UTF-8 confined filename")?
                .to_string();
            let (_parent_norm, parent_fd) = ensure_confined_dir_fd_under(root, &parent)?;
            let tmp_name = format!(".loam-atomic.{pid}.{nanos}.{idx}.tmp");
            let fd = openat(
                &parent_fd,
                &tmp_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .with_context(|| format!("creating atomic temp file for '{}'", norm.display()))?;
            let write_res: Result<()> = (|| {
                let mut file = File::from(fd);
                file.write_all(data).with_context(|| {
                    format!("writing atomic temp file for '{}'", norm.display())
                })?;
                file.sync_all().with_context(|| {
                    format!("fsyncing atomic temp file for '{}'", norm.display())
                })?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = unlinkat(&parent_fd, &tmp_name, AtFlags::empty());
                return Err(err);
            }
            staged.push(StagedAtomicEntry {
                norm,
                parent_fd,
                tmp_name,
                backup_name: None,
                final_name,
            });
        }
        Ok(())
    })();

    if let Err(err) = stage_res {
        for item in &staged {
            let _ = unlinkat(&item.parent_fd, &item.tmp_name, AtFlags::empty());
        }
        return Err(err);
    }
    Ok(staged)
}

fn commit_atomic_entries(staged: &mut [StagedAtomicEntry], pid: u32, nanos: u128) -> Result<()> {
    let mut committed_count = 0usize;
    let commit_res: Result<()> = (|| {
        for (idx, item) in staged.iter_mut().enumerate() {
            match statat(&item.parent_fd, &item.final_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    ensure!(
                        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                        "refusing atomic replacement of non-regular path '{}'",
                        item.norm.display()
                    );
                    let backup_name = format!(".loam-backup.{pid}.{nanos}.{idx}.tmp");
                    linkat(
                        &item.parent_fd,
                        &item.final_name,
                        &item.parent_fd,
                        &backup_name,
                        AtFlags::empty(),
                    )
                    .with_context(|| {
                        format!(
                            "preserving previous '{}' before atomic replacement",
                            item.norm.display()
                        )
                    })?;
                    item.backup_name = Some(backup_name);
                }
                Err(Errno::NOENT) => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "inspecting '{}' before atomic replacement",
                            item.norm.display()
                        )
                    });
                }
            }
            if let Err(err) = renameat(
                &item.parent_fd,
                &item.tmp_name,
                &item.parent_fd,
                &item.final_name,
            ) {
                if let Some(bak) = item.backup_name.take() {
                    let _ = unlinkat(&item.parent_fd, &bak, AtFlags::empty());
                }
                return Err(err)
                    .with_context(|| format!("atomically committing '{}'", item.norm.display()));
            }
            committed_count = idx + 1;
        }
        Ok(())
    })();

    if let Err(err) = commit_res {
        for rem in &staged[committed_count..] {
            let _ = unlinkat(&rem.parent_fd, &rem.tmp_name, AtFlags::empty());
        }
        for prev in staged[..committed_count].iter_mut().rev() {
            if let Some(bak) = prev.backup_name.take() {
                let _ = renameat(&prev.parent_fd, &bak, &prev.parent_fd, &prev.final_name);
            } else {
                let _ = unlinkat(&prev.parent_fd, &prev.final_name, AtFlags::empty());
            }
        }
        return Err(err);
    }

    for item in staged.iter_mut() {
        if let Some(bak) = item.backup_name.take() {
            let _ = unlinkat(&item.parent_fd, &bak, AtFlags::empty());
        }
    }
    Ok(())
}

/// Publishes a newly initialized scratch file `src` to `dst` without replacing
/// any existing file at `dst` (`linkat` returns `EEXIST` if `dst` already
/// exists), then unlinks `src` via pinned `unlinkat` (R2-2).
pub fn publish_new_scratch_file_no_replace(src: &Path, dst: &Path) -> Result<PathBuf> {
    let (norm_src, src_parent, src_name) = split_confined_file(src)?;
    let (_sp, src_dir_fd) = open_existing_confined_dir_fd(&src_parent)?;
    let (norm_dst, dst_parent, dst_name) = split_confined_file(dst)?;
    let (_dp, dst_dir_fd) = ensure_confined_dir_fd(&dst_parent)?;
    linkat(
        &src_dir_fd,
        src_name,
        &dst_dir_fd,
        dst_name,
        AtFlags::empty(),
    )
    .with_context(|| {
        format!(
            "publishing new scratch file '{}' -> '{}' without replacing existing",
            norm_src.display(),
            norm_dst.display()
        )
    })?;
    let _ = unlinkat(&src_dir_fd, src_name, AtFlags::empty());
    Ok(norm_dst)
}

/// Unlinks a confined regular scratch file via pinned `unlinkat` (ignores `ENOENT`).
pub fn unlink_confined_scratch_file(path: &Path) -> Result<()> {
    let (norm, parent, name) = split_confined_file(path)?;
    let (_p, parent_fd) = match open_existing_confined_dir_fd(&parent) {
        Ok(v) => v,
        Err(err) if err.downcast_ref::<Errno>() == Some(&Errno::NOENT) => return Ok(()),
        Err(err) => return Err(err),
    };
    match unlinkat(&parent_fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(err).with_context(|| format!("unlinking '{}'", norm.display())),
    }
}

/// Copies a verified source file into a brand-new exclusive scratch destination
/// using `openat` `O_NOFOLLOW` chains on both ends.
pub fn copy_to_new_scratch_file(src: &Path, dst: &Path) -> Result<PathBuf> {
    let mut reader = open_readonly_scratch_file(src)?;
    let (norm_dst, mut writer) = create_exclusive_scratch_file(dst)?;
    let res: Result<()> = (|| {
        std::io::copy(&mut reader, &mut writer)
            .with_context(|| format!("copying '{}' -> '{}'", src.display(), norm_dst.display()))?;
        writer
            .sync_all()
            .with_context(|| format!("fsyncing '{}'", norm_dst.display()))?;
        Ok(())
    })();
    if let Err(err) = res {
        drop(writer);
        let _ = unlink_confined_scratch_file(&norm_dst);
        return Err(err);
    }
    Ok(norm_dst)
}

/// Hardlinks an existing verified scratch file to a brand-new confined scratch
/// destination using `linkat` over `O_DIRECTORY | O_NOFOLLOW`-pinned descriptors.
pub fn hardlink_to_new_scratch_file(src: &Path, dst: &Path) -> Result<PathBuf> {
    let (norm_src, src_parent, src_name) = split_confined_file(src)?;
    let (_src_p, src_dir_fd) = open_existing_confined_dir_fd(&src_parent)?;
    // Verify source is a regular file without following symlinks.
    let src_file = open_readonly_scratch_file(&norm_src)?;
    drop(src_file);

    let (norm_dst, dst_parent, dst_name) = split_confined_file(dst)?;
    let (_dst_p, dst_dir_fd) = ensure_confined_dir_fd(&dst_parent)?;
    linkat(
        &src_dir_fd,
        src_name,
        &dst_dir_fd,
        dst_name,
        AtFlags::empty(),
    )
    .with_context(|| {
        format!(
            "linkat '{}' -> '{}'",
            norm_src.display(),
            norm_dst.display()
        )
    })?;
    Ok(norm_dst)
}

/// Reads a regular supplemental fixture file confined strictly beneath
/// `base_dir` via `openat` (`O_DIRECTORY | O_NOFOLLOW` on every segment and
/// `O_RDONLY | O_NOFOLLOW` on the leaf), rejecting absolute paths, `..`,
/// symlinks, and non-regular files.
pub fn read_confined_fixture_file(base_dir: &Path, rel_path: &str) -> Result<Vec<u8>> {
    use std::io::Read;

    let base_dir = if base_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base_dir
    };
    let rel = loam_core::app_ref::validate_confined_rel_path(rel_path, "fixture path")?;
    let mut dir_fd = open(
        base_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening fixture base dir '{}'", base_dir.display()))?;

    let comps: Vec<&OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => Ok(s),
            other => bail!("unexpected fixture path component {other:?}"),
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!comps.is_empty(), "empty fixture path '{rel_path}'");

    for dir_seg in &comps[..comps.len() - 1] {
        dir_fd = openat(
            &dir_fd,
            *dir_seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| {
            format!(
                "opening confined fixture subdir '{}' under '{}'",
                dir_seg.to_string_lossy(),
                base_dir.display()
            )
        })?;
    }
    let leaf = comps[comps.len() - 1];
    let fd = openat(
        &dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| {
        format!(
            "opening confined fixture file '{}' under '{}' without symlinks",
            rel_path,
            base_dir.display()
        )
    })?;
    let mut file = File::from(fd);
    let meta = file.metadata()?;
    ensure!(
        meta.is_file(),
        "fixture path '{rel_path}' under '{}' is not a regular file",
        base_dir.display()
    );
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

pub fn confine_path_under(root: &Path, path: &Path, check_filesystem: bool) -> Result<PathBuf> {
    let norm_root = normalize_absolute_no_traversal(root)?;
    let norm_path = normalize_absolute_no_traversal(path)?;
    ensure!(
        norm_path.starts_with(&norm_root),
        "path '{}' escapes mandated scratch root '{}'",
        path.display(),
        norm_root.display()
    );
    if check_filesystem {
        reject_symlinks_on_existing_prefix(&norm_path)?;
    }
    Ok(norm_path)
}

fn normalize_absolute_no_traversal(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "scratch path '{}' must be absolute",
        path.display()
    );
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push(comp.as_os_str()),
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                ensure!(
                    !s.contains('\0'),
                    "scratch path '{}' contains NUL byte",
                    path.display()
                );
                out.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "scratch path '{}' must not contain '..' traversal",
                    path.display()
                );
            }
            Component::Prefix(_) => {
                bail!("unsupported path prefix in '{}'", path.display());
            }
        }
    }
    Ok(out)
}

fn reject_symlinks_on_existing_prefix(path: &Path) -> Result<()> {
    let mut cursor = PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        if cursor == Path::new("/") {
            continue;
        }
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "symlink escape rejected at '{}'",
                    cursor.display()
                );
                ensure!(
                    meta.file_type().is_dir(),
                    "non-directory component '{}' in scratch path '{}'",
                    cursor.display(),
                    path.display()
                );
            }
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting path component '{}'", cursor.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confines_paths_and_rejects_escapes() {
        let root = Path::new("/data/scratch/loam-m1");
        assert_eq!(
            confine_path_under(root, Path::new("/data/scratch/loam-m1"), false).unwrap(),
            Path::new("/data/scratch/loam-m1")
        );
        assert_eq!(
            confine_path_under(root, Path::new("/data/scratch/loam-m1/cache"), false).unwrap(),
            Path::new("/data/scratch/loam-m1/cache")
        );
        assert!(confine_path_under(root, Path::new("/tmp/evil"), false).is_err());
        assert!(confine_path_under(root, Path::new("/data/scratch/loam-m1-other"), false).is_err());
        assert!(
            confine_path_under(root, Path::new("/data/scratch/loam-m1/../other"), false).is_err()
        );
        assert!(confine_path_under(root, Path::new("relative/cache"), false).is_err());
    }

    #[test]
    fn read_confined_fixture_rejects_traversal_and_absolute_paths() {
        let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
        let ok = read_confined_fixture_file(&fixtures_dir, "arch-boxes.asc").unwrap();
        assert!(!ok.is_empty());
        // Empty parent dir (as returned by Path::new("Cargo.toml").parent()) normalizes to `.`.
        let cargo_toml = read_confined_fixture_file(Path::new(""), "Cargo.toml").unwrap();
        assert!(!cargo_toml.is_empty());
        assert!(read_confined_fixture_file(&fixtures_dir, "/etc/passwd").is_err());
        assert!(read_confined_fixture_file(&fixtures_dir, "../Cargo.toml").is_err());
    }

    #[test]
    fn atomic_file_group_restores_previous_outputs_when_later_commit_fails() {
        struct DirCleanup(PathBuf);
        impl Drop for DirCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let target_dir = std::env::current_exe()
            .expect("test binary path")
            .parent()
            .expect("test binary has parent directory")
            .canonicalize()
            .expect("test binary directory exists");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let test_root = target_dir.join(format!("loam-atomic-test-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&test_root).unwrap();
        let _cleanup = DirCleanup(test_root.clone());

        let att = test_root.join("build-attestation.json");
        let fresh = test_root.join("newly-created.json");
        let report_dir = test_root.join("build-report.json");
        let seed = test_root.join("seed.json");
        fs::write(&att, b"old-attestation").unwrap();
        fs::create_dir(&report_dir).unwrap();
        fs::write(&seed, b"old-seed").unwrap();

        // Committing entry 0 (existing) and entry 1 (new) succeeds, then entry 2
        // fails because `build-report.json` is an existing directory. Previous
        // outputs MUST be restored and the newly created file removed (S8).
        let err = write_atomic_file_group_under(
            &test_root,
            &[
                (&att, b"new-attestation"),
                (&fresh, b"ephemeral"),
                (&report_dir, b"new-report"),
                (&seed, b"new-seed"),
            ],
        )
        .expect_err("directory destination must fail atomic group commit");
        assert!(
            err.to_string().contains("non-regular"),
            "unexpected error: {err:#}"
        );

        assert_eq!(fs::read(&att).unwrap(), b"old-attestation");
        assert!(!fresh.exists(), "newly created entry must be rolled back");
        assert!(report_dir.is_dir(), "pre-existing directory must remain");
        assert_eq!(fs::read(&seed).unwrap(), b"old-seed");

        // Zero temp or backup files may remain behind.
        let leftover: Vec<String> = fs::read_dir(&test_root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".loam-"))
            .collect();
        assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");

        // Happy path: removing the blocking directory allows the whole group to
        // replace existing files and create new ones cleanly.
        fs::remove_dir(&report_dir).unwrap();
        write_atomic_file_group_under(
            &test_root,
            &[
                (&att, b"new-attestation"),
                (&report_dir, b"new-report"),
                (&seed, b"new-seed"),
            ],
        )
        .expect("happy-path atomic group commit");
        assert_eq!(fs::read(&att).unwrap(), b"new-attestation");
        assert_eq!(fs::read(&report_dir).unwrap(), b"new-report");
        assert_eq!(fs::read(&seed).unwrap(), b"new-seed");
        let leftover: Vec<String> = fs::read_dir(&test_root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".loam-"))
            .collect();
        assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
    }
}
