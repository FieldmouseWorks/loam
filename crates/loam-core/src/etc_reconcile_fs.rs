use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, fstat, fsync, mkdirat, openat,
    readlinkat, renameat_with, statat, symlinkat, unlinkat,
};
use rustix::io::Errno;

use crate::durable::{
    open_confined_dir_under, read_confined_file_checked, write_atomic_durable_under,
};
use crate::etc_reconcile::{
    ETC_OPS_SCHEMA, EtcManifest, EtcTxOpsJournal, InodeIdentity, MANAGED_ETC_FILENAME,
    MANAGED_ETC_SCHEMA, ManagedEtcInventory, ManagedEtcRecord,
};
use crate::etc_reconcile_crash::etc_crash_point;
use crate::jcs::{reject_duplicate_json_keys, to_jcs_bytes};
use crate::seed::sha256_hex;
use crate::units_manifest::validate_live_etc_rel_path;

/// Verifies every entry in `manifest` against its exact recorded owned
/// `InodeIdentity` and expected symlink target before constructing the
/// committed `ManagedEtcInventory` (`S2`). Never adopts an unrecorded inode.
pub(crate) fn build_verified_inventory(
    etc_root: &Path,
    manifest: &EtcManifest,
    target_prefix: &str,
    generation_seed: &str,
    expected_inodes: &BTreeMap<String, InodeIdentity>,
    owned_dirs: &BTreeMap<String, InodeIdentity>,
) -> Result<ManagedEtcInventory> {
    let mut inv = ManagedEtcInventory {
        schema: MANAGED_ETC_SCHEMA,
        entries: BTreeMap::new(),
        owned_dirs: BTreeMap::new(),
    };
    for (rel, entry) in &manifest.entries {
        let expected_inode = expected_inodes.get(rel).copied().with_context(|| {
            format!("E_UNMANAGED_ETC_COLLISION: missing recorded ownership inode for /etc/{rel}")
        })?;
        let target = EtcManifest::expected_target(target_prefix, &entry.config_rel_path);
        let (parent_fd, leaf) = open_etc_parent_dir(etc_root, rel, false)?;
        ensure!(
            matches_symlink_identity(parent_fd.as_fd(), &leaf, &target, expected_inode)?,
            "E_UNMANAGED_ETC_COLLISION: /etc/{rel} does not match recorded owned target/inode at inventory commit"
        );
        inv.entries.insert(
            rel.clone(),
            ManagedEtcRecord {
                target_symlink: target,
                config_sha256: entry.sha256.clone(),
                st_dev: expected_inode.st_dev,
                st_ino: expected_inode.st_ino,
                generation_seed: generation_seed.to_string(),
            },
        );
    }
    for (dir_rel, expected_inode) in owned_dirs {
        if live_dir_matches_inode(etc_root, dir_rel, *expected_inode)? {
            inv.owned_dirs.insert(dir_rel.clone(), *expected_inode);
        }
    }
    Ok(inv)
}

fn live_dir_matches_inode(etc_root: &Path, dir_rel: &str, expected: InodeIdentity) -> Result<bool> {
    let mut cur = openat(
        CWD,
        etc_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening etc root '{}'", etc_root.display()))?;
    for comp in Path::new(dir_rel).components() {
        let Component::Normal(seg) = comp else {
            return Ok(false);
        };
        match openat(
            cur.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => cur = fd,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(false),
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("verifying owned dir '/etc/{dir_rel}'"))
                );
            }
        }
    }
    let st = fstat(cur.as_fd()).context("fstat owned dir")?;
    Ok(FileType::from_raw_mode(st.st_mode) == FileType::Directory
        && st.st_dev == expected.st_dev
        && st.st_ino == expected.st_ino)
}

pub(crate) fn load_managed_etc_inventory_impl(
    state_dir: &Path,
    require_root_owned: bool,
) -> Result<ManagedEtcInventory> {
    let Some(raw) = read_confined_file_checked(
        state_dir,
        Path::new(MANAGED_ETC_FILENAME),
        require_root_owned,
        true,
    )?
    else {
        return Ok(ManagedEtcInventory::default());
    };
    reject_duplicate_json_keys(&raw)?;
    let inv: ManagedEtcInventory =
        serde_json::from_slice(&raw).context("parsing managed-etc.json")?;
    ensure!(
        inv.schema == MANAGED_ETC_SCHEMA,
        "unsupported managed-etc.json schema {}",
        inv.schema
    );
    Ok(inv)
}

pub(crate) fn save_managed_etc_inventory_impl(
    state_dir: &Path,
    inv: &ManagedEtcInventory,
) -> Result<()> {
    etc_crash_point("before_save_managed_etc_inventory")?;
    write_atomic_durable_under(
        state_dir,
        Path::new(MANAGED_ETC_FILENAME),
        &to_jcs_bytes(inv)?,
        0o600,
    )?;
    etc_crash_point("after_save_managed_etc_inventory")
}

pub(crate) fn save_tx_ops_journal(state_dir: &Path, journal: &EtcTxOpsJournal) -> Result<()> {
    let rel = PathBuf::from(format!("tx-{}", journal.tx_id)).join("ops.json");
    write_atomic_durable_under(state_dir, &rel, &to_jcs_bytes(journal)?, 0o600)?;
    etc_crash_point("after_save_tx_ops_journal")
}

pub(crate) fn load_tx_ops_journal(state_dir: &Path, tx_id: &str) -> Result<EtcTxOpsJournal> {
    load_optional_tx_ops_journal(state_dir, tx_id, false)?.with_context(|| {
        format!(
            "missing etc tx journal tx-{tx_id}/ops.json under '{}'",
            state_dir.display()
        )
    })
}

pub(crate) fn load_optional_tx_ops_journal(
    state_dir: &Path,
    tx_id: &str,
    require_root_owned: bool,
) -> Result<Option<EtcTxOpsJournal>> {
    let rel = PathBuf::from(format!("tx-{tx_id}")).join("ops.json");
    let Some(raw) = read_confined_file_checked(state_dir, &rel, require_root_owned, true)? else {
        return Ok(None);
    };
    reject_duplicate_json_keys(&raw)?;
    let parsed: EtcTxOpsJournal = serde_json::from_slice(&raw).context("parsing etc ops.json")?;
    ensure!(parsed.schema == ETC_OPS_SCHEMA && parsed.tx_id == tx_id);
    Ok(Some(parsed))
}

pub(crate) fn load_tx_manifest(state_dir: &Path, tx_id: &str, name: &str) -> Result<EtcManifest> {
    let rel = PathBuf::from(format!("tx-{tx_id}")).join(name);
    let raw = read_confined_file_checked(state_dir, &rel, false, false)?
        .with_context(|| format!("missing etc tx manifest {}", rel.display()))?;
    reject_duplicate_json_keys(&raw)?;
    let m: EtcManifest = serde_json::from_slice(&raw).with_context(|| format!("parsing {name}"))?;
    m.validate()?;
    Ok(m)
}

pub(crate) fn verify_live_owned_link(
    etc_root: &Path,
    rel: &str,
    expected_target: &str,
    expected_inode: InodeIdentity,
) -> Result<()> {
    let (parent_fd, leaf) = open_etc_parent_dir(etc_root, rel, false)?;
    ensure!(
        matches_symlink_identity(parent_fd.as_fd(), &leaf, expected_target, expected_inode)?,
        "E_UNMANAGED_ETC_COLLISION: /etc/{rel} does not match recorded owned target/inode"
    );
    Ok(())
}

pub(crate) fn open_etc_parent_dir(
    etc_root: &Path,
    rel: &str,
    create_missing: bool,
) -> Result<(OwnedFd, String)> {
    validate_live_etc_rel_path(rel)?;
    let p = Path::new(rel);
    let leaf = p
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("invalid leaf in '{rel}'"))?
        .to_string();
    let parent_rel = p.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = open_confined_dir_under(etc_root, parent_rel, create_missing, 0o755)?;
    Ok((parent_fd, leaf))
}

/// Opens (and creates if absent) parent directories for `/etc/{rel}` without
/// following symlinks, recording `(rel_dir, InodeIdentity)` into `created_dirs`
/// ONLY for directories actually created by Loam (`S16`). Returns `true` if any
/// new directory was created.
pub(crate) fn ensure_etc_parent_dir_tracked(
    etc_root: &Path,
    rel: &str,
    created_dirs: &mut BTreeMap<String, InodeIdentity>,
) -> Result<(OwnedFd, String, bool)> {
    validate_live_etc_rel_path(rel)?;
    let p = Path::new(rel);
    let leaf = p
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("invalid leaf in '{rel}'"))?
        .to_string();
    let parent_rel = p.parent().unwrap_or_else(|| Path::new(""));

    let mut cur = openat(
        CWD,
        etc_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening etc root '{}'", etc_root.display()))?;
    let mut cur_rel = PathBuf::new();
    let mut created_any = false;
    let dir_mode = Mode::from_raw_mode(0o755);

    for comp in parent_rel.components() {
        let Component::Normal(seg) = comp else {
            bail!("invalid parent component in /etc/{rel}");
        };
        cur_rel.push(seg);
        let seg_str = seg
            .to_str()
            .with_context(|| format!("non-UTF-8 segment in /etc/{rel}"))?;
        let mut created_here = false;
        let next = match openat(
            cur.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                match mkdirat(cur.as_fd(), seg, dir_mode) {
                    Ok(()) => {
                        fsync(cur.as_fd())?;
                        created_here = true;
                        created_any = true;
                    }
                    Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(anyhow::Error::new(e)
                            .context(format!("mkdirat '/etc/{}'", cur_rel.display())));
                    }
                }
                openat(
                    cur.as_fd(),
                    seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .with_context(|| format!("reopening created dir '/etc/{}'", cur_rel.display()))?
            }
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("opening parent dir '/etc/{}'", cur_rel.display())));
            }
        };
        if created_here {
            let st = fstat(next.as_fd())
                .with_context(|| format!("fstat created dir '/etc/{seg_str}'"))?;
            created_dirs.insert(
                cur_rel.to_string_lossy().into_owned(),
                InodeIdentity {
                    st_dev: st.st_dev,
                    st_ino: st.st_ino,
                },
            );
        }
        cur = next;
    }

    Ok((cur, leaf, created_any))
}

pub(crate) fn try_open_etc_parent_dir(
    etc_root: &Path,
    rel: &str,
) -> Result<Option<(OwnedFd, String)>> {
    validate_live_etc_rel_path(rel)?;
    let p = Path::new(rel);
    let leaf = p
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("invalid leaf in '{rel}'"))?
        .to_string();
    let parent_rel = p.parent().unwrap_or_else(|| Path::new(""));

    let mut cur = openat(
        CWD,
        etc_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening etc root '{}'", etc_root.display()))?;
    for comp in parent_rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        match openat(
            cur.as_fd(),
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => cur = fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("walking parent dir of /etc/{rel}"))
                );
            }
        }
    }
    Ok(Some((cur, leaf)))
}

pub(crate) fn prune_dir_trash_slot(tx_id: &str, parent_key: &str) -> String {
    let h = sha256_hex(parent_key.as_bytes());
    format!("prunedir-{tx_id}-{}", &h[..16])
}

pub(crate) fn stage_dir_trash_slot(tx_id: &str, parent_key: &str) -> String {
    let h = sha256_hex(parent_key.as_bytes());
    format!("stagedir-{tx_id}-{}", &h[..16])
}

fn ancestor_rel_paths_top_down(rel: &str) -> Vec<String> {
    let parent_rel = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));
    let mut cur = PathBuf::new();
    let mut out = Vec::new();
    for comp in parent_rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            out.push(cur.to_string_lossy().into_owned());
        }
    }
    out
}

/// Reconciles any outstanding `prunedir-*` displacement slots for ancestors of
/// `/etc/{rel}` in **ancestor-first (top-down)** order (`R3-1`). Unmanaged
/// displaced directories are always restored atomically back to `/etc` and fail
/// closed. Owned displaced directories are either restored (`restore_if_owned =
/// true`, e.g. reverse Remove / Remap) or finished unlinking (`false`, pruning).
pub(crate) fn reconcile_prunedir_slots_ancestor_first(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    rel: &str,
    restore_if_owned: bool,
) -> Result<()> {
    let tx_id = journal.tx_id.clone();
    for anc in ancestor_rel_paths_top_down(rel) {
        let slot = prune_dir_trash_slot(&tx_id, &anc);
        if lstat_inode_in_dir(trash_fd, &slot)?.is_none() {
            continue;
        }
        let anc_path = Path::new(&anc);
        let Some(name) = anc_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let grand = anc_path.parent().unwrap_or_else(|| Path::new(""));
        let grand_fd = open_confined_dir_under(etc_root, grand, false, 0o755).with_context(|| {
            format!(
                "E_UNMANAGED_ETC_COLLISION: stranded displaced directory slot '{slot}' exists but parent of /etc/{anc} is missing"
            )
        })?;
        let matches_owned = match journal.owned_dirs.get(&anc).copied() {
            Some(expected) => is_dir_entry_matching_inode(trash_fd, &slot, expected)? == Some(true),
            None => false,
        };
        if !matches_owned {
            restore_displaced_dir_slot(
                trash_fd,
                &slot,
                grand_fd.as_fd(),
                name,
                &anc,
                &format!("/etc/{anc} changed outside loam ownership"),
            )?;
            bail!(
                "E_UNMANAGED_ETC_COLLISION: restored displaced unmanaged entry from '{slot}' to /etc/{anc}"
            );
        }
        if restore_if_owned {
            restore_displaced_dir_slot(
                trash_fd,
                &slot,
                grand_fd.as_fd(),
                name,
                &anc,
                &format!("restoring owned parent /etc/{anc} during reverse replay"),
            )?;
        } else if finish_unlinking_displaced_dir(trash_fd, &slot, grand_fd.as_fd(), name, &anc)? {
            journal.owned_dirs.remove(&anc);
            save_tx_ops_journal(state_dir, journal)?;
        }
    }
    Ok(())
}

/// Ensures parent directories for `/etc/{rel}` during a live transaction by:
/// 1. Reconciling any stranded `prunedir-*` slots ancestor-first (`R3-1`), and
/// 2. Staging each newly created directory in private `trash_fd`, persisting
///    its `(st_dev, st_ino)` in `journal.owned_dirs` BEFORE `renameat2(NOREPLACE)`
///    into `/etc` (`R2-6`), eliminating any crash window between creation and
///    durable ownership tracking.
pub(crate) fn ensure_etc_parent_dir_journaled(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    rel: &str,
) -> Result<(OwnedFd, String)> {
    validate_live_etc_rel_path(rel)?;
    reconcile_prunedir_slots_ancestor_first(etc_root, state_dir, trash_fd, journal, rel, true)?;

    let p = Path::new(rel);
    let leaf = p
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("invalid leaf in '{rel}'"))?
        .to_string();
    let parent_rel = p.parent().unwrap_or_else(|| Path::new(""));
    let tx_id = journal.tx_id.clone();

    let mut cur = openat(
        CWD,
        etc_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening etc root '{}'", etc_root.display()))?;
    let mut cur_rel = PathBuf::new();

    for comp in parent_rel.components() {
        let Component::Normal(seg) = comp else {
            bail!("invalid parent component in /etc/{rel}");
        };
        cur_rel.push(seg);
        let cur_rel_str = cur_rel.to_string_lossy().into_owned();
        let stage_slot = stage_dir_trash_slot(&tx_id, &cur_rel_str);
        cur = open_or_stage_publish_dir(
            cur.as_fd(),
            seg,
            &cur_rel_str,
            &stage_slot,
            trash_fd,
            state_dir,
            journal,
        )?;
    }
    Ok((cur, leaf))
}

fn open_or_stage_publish_dir(
    parent_fd: BorrowedFd<'_>,
    seg: &std::ffi::OsStr,
    cur_rel_str: &str,
    stage_slot: &str,
    trash_fd: BorrowedFd<'_>,
    state_dir: &Path,
    journal: &mut EtcTxOpsJournal,
) -> Result<OwnedFd> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent_fd, seg, dir_flags, Mode::empty()) {
        Ok(fd) => {
            let _ = unlinkat(trash_fd, stage_slot, AtFlags::REMOVEDIR);
            return Ok(fd);
        }
        Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(
                anyhow::Error::new(e).context(format!("opening parent dir '/etc/{cur_rel_str}'"))
            );
        }
    }

    // Stage directory inside private trash_fd and persist its inode in `owned_dirs`
    // BEFORE publishing into `/etc` via `renameat2(NOREPLACE)` (`R2-6`).
    let reuse_staged = journal
        .owned_dirs
        .get(cur_rel_str)
        .copied()
        .is_some_and(|exp| {
            is_dir_entry_matching_inode(trash_fd, stage_slot, exp)
                .ok()
                .flatten()
                == Some(true)
        });
    if !reuse_staged {
        let _ = unlinkat(trash_fd, stage_slot, AtFlags::REMOVEDIR);
        mkdirat(trash_fd, stage_slot, Mode::from_raw_mode(0o755))
            .with_context(|| format!("staging dir '{stage_slot}' for /etc/{cur_rel_str}"))?;
        fsync(trash_fd)?;
        etc_crash_point("dir_stage_after_mkdir")?;
        let inode = lstat_inode_in_dir(trash_fd, stage_slot)?
            .with_context(|| format!("lstat staged dir '{stage_slot}'"))?;
        journal.owned_dirs.insert(cur_rel_str.to_string(), inode);
        save_tx_ops_journal(state_dir, journal)?;
    }

    match renameat_with(trash_fd, stage_slot, parent_fd, seg, RenameFlags::NOREPLACE) {
        Ok(()) => {
            fsync(parent_fd)?;
            fsync(trash_fd)?;
            etc_crash_point("dir_stage_after_publish_rename")?;
        }
        Err(Errno::EXIST) => {
            // Concurrent creation won; discard our staged dir and do NOT claim ownership.
            let _ = unlinkat(trash_fd, stage_slot, AtFlags::REMOVEDIR);
            journal.owned_dirs.remove(cur_rel_str);
            save_tx_ops_journal(state_dir, journal)?;
        }
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("publishing staged dir '/etc/{cur_rel_str}'")));
        }
    }

    openat(parent_fd, seg, dir_flags, Mode::empty())
        .with_context(|| format!("opening published dir '/etc/{cur_rel_str}'"))
}

fn is_dir_entry_matching_inode(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    expected: InodeIdentity,
) -> Result<Option<bool>> {
    match statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(
            FileType::from_raw_mode(st.st_mode) == FileType::Directory
                && st.st_dev == expected.st_dev
                && st.st_ino == expected.st_ino,
        )),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context(format!("lstat '{name}'"))),
    }
}

fn is_dir_fd_empty(dir_fd: OwnedFd, expected: InodeIdentity) -> Result<bool> {
    let st = fstat(dir_fd.as_fd()).context("fstat directory before prune displacement")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_dev != expected.st_dev
        || st.st_ino != expected.st_ino
    {
        return Ok(false);
    }
    let dir = Dir::new(dir_fd).context("opening directory stream for emptiness check")?;
    for entry in dir {
        let entry = entry.context("reading directory entry during emptiness check")?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

fn restore_displaced_dir_slot(
    trash_fd: BorrowedFd<'_>,
    slot: &str,
    grand_fd: BorrowedFd<'_>,
    name: &str,
    parent_key: &str,
    reason: &str,
) -> Result<()> {
    renameat_with(trash_fd, slot, grand_fd, name, RenameFlags::NOREPLACE).with_context(|| {
        format!(
            "E_UNMANAGED_ETC_COLLISION: {reason} and restoring displaced directory from stranded trash slot '{slot}' to /etc/{parent_key} failed"
        )
    })?;
    fsync(grand_fd).with_context(|| {
        format!(
            "E_UNMANAGED_ETC_COLLISION: {reason} and fsync after restoring trash slot '{slot}' to /etc/{parent_key} failed"
        )
    })?;
    etc_crash_point("restore_displaced_dir_after_rename")
}

/// Removes empty ancestor directories of `/etc/{rel}` ONLY when each directory
/// is recorded in `journal.owned_dirs` with a matching live `(st_dev, st_ino)`
/// (`S16`), first reconciling any stranded `prunedir-*` slots ancestor-first
/// (`R3-1`) and cleaning up leftover `stagedir-*` slots, then displacing and
/// validating each owned directory before `unlinkat(REMOVEDIR)` and persisting
/// `owned_dirs` after each pruned level.
pub(crate) fn prune_owned_empty_etc_parents(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    rel: &str,
) -> Result<()> {
    reconcile_prunedir_slots_ancestor_first(etc_root, state_dir, trash_fd, journal, rel, false)?;
    let tx_id = journal.tx_id.clone();
    for anc in ancestor_rel_paths_top_down(rel) {
        let stage_slot = stage_dir_trash_slot(&tx_id, &anc);
        let _ = unlinkat(trash_fd, stage_slot.as_str(), AtFlags::REMOVEDIR);
    }

    let mut cur = Path::new(rel).parent();
    while let Some(parent) = cur {
        if parent.as_os_str().is_empty() {
            break;
        }
        let parent_key = parent.to_string_lossy().into_owned();
        let Some(&expected_inode) = journal.owned_dirs.get(&parent_key) else {
            cur = parent.parent();
            continue;
        };
        let Some(name) = parent.file_name().and_then(|s| s.to_str()) else {
            break;
        };
        let grand = parent.parent().unwrap_or_else(|| Path::new(""));
        if !prune_single_owned_parent(
            etc_root,
            grand,
            name,
            &parent_key,
            expected_inode,
            trash_fd,
            &tx_id,
        )? {
            break;
        }
        journal.owned_dirs.remove(&parent_key);
        save_tx_ops_journal(state_dir, journal)?;
        cur = parent.parent();
    }
    Ok(())
}

fn prune_single_owned_parent(
    etc_root: &Path,
    grand: &Path,
    name: &str,
    parent_key: &str,
    expected_inode: InodeIdentity,
    trash_fd: BorrowedFd<'_>,
    tx_id: &str,
) -> Result<bool> {
    let slot = prune_dir_trash_slot(tx_id, parent_key);
    let grand_fd = match open_confined_dir_under(etc_root, grand, false, 0o755) {
        Ok(fd) => fd,
        Err(_) => {
            // Ancestor-first reconciliation already ran above; if `grand` is absent
            // and `slot` is absent, this child is already gone — continue climbing!
            if lstat_inode_in_dir(trash_fd, &slot)?.is_some() {
                bail!(
                    "E_UNMANAGED_ETC_COLLISION: stranded displaced directory slot '{slot}' exists but parent of /etc/{parent_key} is missing"
                );
            }
            return Ok(true);
        }
    };

    // Reconcile any pre-existing displaced directory in `prunedir-*` first.
    if let Some(matches_owned) = is_dir_entry_matching_inode(trash_fd, &slot, expected_inode)? {
        if !matches_owned {
            restore_displaced_dir_slot(
                trash_fd,
                &slot,
                grand_fd.as_fd(),
                name,
                parent_key,
                &format!("/etc/{parent_key} changed outside loam ownership"),
            )?;
            bail!(
                "E_UNMANAGED_ETC_COLLISION: restored displaced unmanaged entry from '{slot}' to /etc/{parent_key}"
            );
        }
        return finish_unlinking_displaced_dir(trash_fd, &slot, grand_fd.as_fd(), name, parent_key);
    }

    match is_dir_entry_matching_inode(grand_fd.as_fd(), name, expected_inode)? {
        None => return Ok(true),
        Some(false) => return Ok(false),
        Some(true) => {}
    }

    let dir_fd = match openat(
        grand_fd.as_fd(),
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(true),
        Err(Errno::NOTDIR | Errno::LOOP) => return Ok(false),
        Err(e) => {
            return Err(
                anyhow::Error::new(e).context(format!("opening /etc/{parent_key} before prune"))
            );
        }
    };
    if !is_dir_fd_empty(dir_fd, expected_inode)? {
        return Ok(false);
    }

    // Displace into root-private trash BEFORE validating identity and rmdir (S16).
    match renameat_with(
        grand_fd.as_fd(),
        name,
        trash_fd,
        slot.as_str(),
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            fsync(grand_fd.as_fd())?;
            fsync(trash_fd)?;
            etc_crash_point("prune_dir_after_displace")?;
        }
        Err(Errno::NOENT) => return Ok(true),
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("displacing /etc/{parent_key} into '{slot}'")));
        }
    }

    if is_dir_entry_matching_inode(trash_fd, &slot, expected_inode)? != Some(true) {
        restore_displaced_dir_slot(
            trash_fd,
            &slot,
            grand_fd.as_fd(),
            name,
            parent_key,
            &format!("/etc/{parent_key} replaced outside loam ownership"),
        )?;
        bail!(
            "E_UNMANAGED_ETC_COLLISION: /etc/{parent_key} changed outside loam ownership; restored displaced entry from '{slot}'"
        );
    }

    finish_unlinking_displaced_dir(trash_fd, &slot, grand_fd.as_fd(), name, parent_key)
}

fn finish_unlinking_displaced_dir(
    trash_fd: BorrowedFd<'_>,
    slot: &str,
    grand_fd: BorrowedFd<'_>,
    name: &str,
    parent_key: &str,
) -> Result<bool> {
    match unlinkat(trash_fd, slot, AtFlags::REMOVEDIR) {
        Ok(()) => {
            fsync(trash_fd)?;
            fsync(grand_fd)?;
            etc_crash_point("prune_dir_after_rmdir")?;
            Ok(true)
        }
        Err(Errno::NOTEMPTY | Errno::EXIST) => {
            restore_displaced_dir_slot(
                trash_fd,
                slot,
                grand_fd,
                name,
                parent_key,
                &format!("/etc/{parent_key} became non-empty during prune"),
            )?;
            Ok(false)
        }
        Err(e) => Err(anyhow::Error::new(e).context(format!(
            "removing verified displaced directory from trash slot '{slot}' for /etc/{parent_key}"
        ))),
    }
}

pub(crate) fn lstat_inode_in_dir(
    dir_fd: BorrowedFd<'_>,
    name: &str,
) -> Result<Option<InodeIdentity>> {
    match statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(InodeIdentity {
            st_dev: st.st_dev,
            st_ino: st.st_ino,
        })),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context(format!("lstat '{name}'"))),
    }
}

pub(crate) fn readlink_if_symlink(dir_fd: BorrowedFd<'_>, name: &str) -> Result<Option<String>> {
    match statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
            let link = readlinkat(dir_fd, name, Vec::new())
                .with_context(|| format!("readlinkat '{name}'"))?;
            Ok(Some(link.to_string_lossy().into_owned()))
        }
        Ok(_) | Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context(format!("lstat '{name}'"))),
    }
}

pub(crate) fn matches_symlink_identity(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    expected_target: &str,
    expected_inode: InodeIdentity,
) -> Result<bool> {
    let Some(inode) = lstat_inode_in_dir(dir_fd, name)? else {
        return Ok(false);
    };
    if inode != expected_inode {
        return Ok(false);
    }
    Ok(readlink_if_symlink(dir_fd, name)?.as_deref() == Some(expected_target))
}

/// Inspects a deterministic trash displacement slot (`disp-*` or `revdisp-*`)
/// BEFORE checking the destination (`S3`). If the slot holds our own displaced
/// owned symlink, unlinks it cleanly; otherwise restores the unmanaged entry
/// atomically to `/etc/{rel}` (propagating restoration failures) and bails.
pub(crate) fn reconcile_trash_displacement_slot(
    parent_fd: BorrowedFd<'_>,
    leaf: &str,
    trash_fd: BorrowedFd<'_>,
    slot_name: &str,
    rel: &str,
    expected_target: &str,
    expected_inode: Option<InodeIdentity>,
) -> Result<bool> {
    if lstat_inode_in_dir(trash_fd, slot_name)?.is_none() {
        return Ok(false);
    }
    if let Some(ino) = expected_inode
        && matches_symlink_identity(trash_fd, slot_name, expected_target, ino)?
    {
        unlinkat(trash_fd, slot_name, AtFlags::empty())
            .with_context(|| format!("unlinking verified displaced trash entry '{slot_name}'"))?;
        fsync(trash_fd)?;
        etc_crash_point("reconcile_trash_after_unlink_owned")?;
        return Ok(true);
    }
    renameat_with(trash_fd, slot_name, parent_fd, leaf, RenameFlags::NOREPLACE).with_context(
        || format!("restoring displaced unmanaged entry from '{slot_name}' to /etc/{rel}"),
    )?;
    fsync(parent_fd)?;
    bail!(
        "E_UNMANAGED_ETC_COLLISION: restored displaced unmanaged entry from '{slot_name}' to /etc/{rel}"
    );
}

pub(crate) fn ensure_reverse_staged_symlink(
    trash_fd: BorrowedFd<'_>,
    rev_stage_name: &str,
    target: &str,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
    state_dir: &Path,
) -> Result<InodeIdentity> {
    if let Some(inode) = journal.ops[idx].reverse_stage_inode
        && matches_symlink_identity(trash_fd, rev_stage_name, target, inode)?
    {
        return Ok(inode);
    }
    let _ = unlinkat(trash_fd, rev_stage_name, AtFlags::empty());
    symlinkat(target, trash_fd, rev_stage_name)
        .with_context(|| format!("staging restored symlink '{rev_stage_name}' -> '{target}'"))?;
    fsync(trash_fd)?;
    etc_crash_point("rev_stage_after_symlink")?;
    let inode = lstat_inode_in_dir(trash_fd, rev_stage_name)?
        .with_context(|| format!("lstat staged restored symlink '{rev_stage_name}'"))?;
    journal.ops[idx].reverse_stage_inode = Some(inode);
    save_tx_ops_journal(state_dir, journal)?;
    Ok(inode)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ensure_staged_symlink(
    parent_fd: BorrowedFd<'_>,
    leaf: &str,
    trash_fd: BorrowedFd<'_>,
    stage_name: &str,
    target: &str,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
    state_dir: &Path,
) -> Result<InodeIdentity> {
    if let Some(inode) = journal.ops[idx].stage_inode
        && (matches_symlink_identity(trash_fd, stage_name, target, inode)?
            || matches_symlink_identity(parent_fd, leaf, target, inode)?)
    {
        return Ok(inode);
    }
    let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
    symlinkat(target, trash_fd, stage_name)
        .with_context(|| format!("staging symlink '{stage_name}' -> '{target}'"))?;
    fsync(trash_fd)?;
    etc_crash_point("fwd_stage_after_symlink")?;
    let inode = lstat_inode_in_dir(trash_fd, stage_name)?
        .with_context(|| format!("lstat staged symlink '{stage_name}'"))?;
    journal.ops[idx].stage_inode = Some(inode);
    save_tx_ops_journal(state_dir, journal)?;
    Ok(inode)
}

pub(crate) fn displace_and_validate_owned(
    parent_fd: BorrowedFd<'_>,
    leaf: &str,
    trash_fd: BorrowedFd<'_>,
    disp_name: &str,
    rel: &str,
    expected_target: &str,
    expected_inode: InodeIdentity,
) -> Result<()> {
    if lstat_inode_in_dir(trash_fd, disp_name)?.is_none() {
        match renameat_with(parent_fd, leaf, trash_fd, disp_name, RenameFlags::NOREPLACE) {
            Ok(()) => {
                fsync(parent_fd)?;
                fsync(trash_fd)?;
                etc_crash_point("displace_after_rename")?;
            }
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("displacing /etc/{rel} to {disp_name}"))
                );
            }
        }
    }
    if !matches_symlink_identity(trash_fd, disp_name, expected_target, expected_inode)? {
        renameat_with(trash_fd, disp_name, parent_fd, leaf, RenameFlags::NOREPLACE).with_context(
            || {
                format!(
                    "E_UNMANAGED_ETC_COLLISION: /etc/{rel} changed outside loam ownership and restoring displaced entry from stranded trash slot '{disp_name}' failed"
                )
            },
        )?;
        fsync(parent_fd).with_context(|| {
            format!(
                "E_UNMANAGED_ETC_COLLISION: /etc/{rel} changed outside loam ownership and fsync after restoring trash slot '{disp_name}' failed"
            )
        })?;
        bail!(
            "E_UNMANAGED_ETC_COLLISION: /etc/{rel} changed outside loam ownership; restored displaced entry from '{disp_name}'"
        );
    }
    Ok(())
}
