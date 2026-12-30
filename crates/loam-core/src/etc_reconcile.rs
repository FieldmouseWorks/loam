//! Journaled, inode-verifiable, race-free live `/etc` symlink reconciler
//! (`M2_SPEC.md` §5.3, `R3-5`, `R3-6`, `R3-7`).
//!
//! All live-managed `/etc` files are projected as symlinks targeting
//! `/run/loam/current/config/<config_rel>`. Stable links are never rewritten.
//! Ownership requires exact membership in `managed-etc.json` (or an active
//! transaction's `ops.json`) AND matching `(st_dev, st_ino)` + `readlink`.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{AtFlags, RenameFlags, fsync, renameat_with, symlinkat, unlinkat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::durable::{open_confined_dir_under, write_atomic_durable_under};
use crate::etc_reconcile_fs::{
    build_verified_inventory, displace_and_validate_owned, ensure_etc_parent_dir_journaled,
    ensure_etc_parent_dir_tracked, ensure_reverse_staged_symlink, ensure_staged_symlink,
    load_managed_etc_inventory_impl, load_optional_tx_ops_journal, load_tx_manifest,
    load_tx_ops_journal, lstat_inode_in_dir, matches_symlink_identity,
    prune_owned_empty_etc_parents, reconcile_trash_displacement_slot,
    save_managed_etc_inventory_impl, save_tx_ops_journal, try_open_etc_parent_dir,
    verify_live_owned_link,
};
use crate::jcs::to_jcs_bytes;
use crate::units_manifest::validate_live_etc_rel_path;

pub const ETC_MANIFEST_SCHEMA: u32 = 1;
pub const MANAGED_ETC_SCHEMA: u32 = 1;
pub const ETC_OPS_SCHEMA: u32 = 1;
pub const ETC_TRASH_DIR_NAME: &str = ".loam-etc-trash";
pub const MANAGED_ETC_FILENAME: &str = "managed-etc.json";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EtcManifestEntry {
    pub config_rel_path: String,
    pub mode: u32,
    pub sha256: String,
}

/// Authoritative live `/etc` manifest rendered at `<config>/etc-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EtcManifest {
    pub schema: u32,
    pub entries: BTreeMap<String, EtcManifestEntry>,
}

impl EtcManifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == ETC_MANIFEST_SCHEMA,
            "unsupported etc-manifest.json schema {}",
            self.schema
        );
        for (etc_rel, entry) in &self.entries {
            validate_live_etc_rel_path(etc_rel)?;
            ensure!(
                !entry.config_rel_path.is_empty()
                    && !entry.config_rel_path.starts_with('/')
                    && !entry.config_rel_path.contains("..")
                    && !entry.config_rel_path.contains("//"),
                "unsafe config_rel_path '{}' for /etc/{etc_rel}",
                entry.config_rel_path
            );
            ensure!(
                entry.sha256.len() == 64
                    && entry
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid sha256 '{}' for /etc/{etc_rel}",
                entry.sha256
            );
        }
        Ok(())
    }

    pub fn expected_target(target_prefix: &str, config_rel_path: &str) -> String {
        format!(
            "{}/{}",
            target_prefix.trim_end_matches('/'),
            config_rel_path
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InodeIdentity {
    pub st_dev: u64,
    pub st_ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedEtcRecord {
    pub target_symlink: String,
    pub config_sha256: String,
    pub st_dev: u64,
    pub st_ino: u64,
    pub generation_seed: String,
}

/// Authoritative inventory at `/run/loam/etc-state/managed-etc.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedEtcInventory {
    pub schema: u32,
    pub entries: BTreeMap<String, ManagedEtcRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub owned_dirs: BTreeMap<String, InodeIdentity>,
}

impl Default for ManagedEtcInventory {
    fn default() -> Self {
        Self {
            schema: MANAGED_ETC_SCHEMA,
            entries: BTreeMap::new(),
            owned_dirs: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EtcOpStatus {
    Pending,
    Applied,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EtcOpKind {
    Add {
        new_target: String,
    },
    Remove {
        old_target: String,
        old_inode: InodeIdentity,
    },
    Remap {
        old_target: String,
        old_inode: InodeIdentity,
        new_target: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EtcJournalOp {
    pub index: usize,
    pub rel: String,
    pub op: EtcOpKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_inode: Option<InodeIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_stage_inode: Option<InodeIdentity>,
    pub status: EtcOpStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EtcTxOpsJournal {
    pub schema: u32,
    pub tx_id: String,
    pub target_prefix: String,
    pub prev_seed: String,
    pub cand_seed: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stable_inodes: BTreeMap<String, InodeIdentity>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub owned_dirs: BTreeMap<String, InodeIdentity>,
    pub ops: Vec<EtcJournalOp>,
}

/// Projects initial live-managed `/etc` symlinks at boot (called by `loam-init`
/// before `switch_root`) and seeds `<state_dir>/managed-etc.json` with verified
/// `(st_dev, st_ino)` identities and Loam-created parent directories
/// (`M2_SPEC.md` §3.4 & §5.3, `S16`).
pub fn init_boot_etc_symlinks(
    etc_root: &Path,
    state_dir: &Path,
    manifest: &EtcManifest,
    target_prefix: &str,
    generation_seed: &str,
) -> Result<ManagedEtcInventory> {
    manifest.validate()?;
    let _ = open_confined_dir_under(etc_root, Path::new(ETC_TRASH_DIR_NAME), true, 0o700)?;
    let mut inv = ManagedEtcInventory::default();

    for (rel, entry) in &manifest.entries {
        let target = EtcManifest::expected_target(target_prefix, &entry.config_rel_path);
        let (parent_fd, leaf, _) =
            ensure_etc_parent_dir_tracked(etc_root, rel, &mut inv.owned_dirs)?;
        symlinkat(target.as_str(), parent_fd.as_fd(), leaf.as_str())
            .with_context(|| format!("creating boot /etc/{rel} -> {target}"))?;
        fsync(parent_fd.as_fd())?;
        let inode = lstat_inode_in_dir(parent_fd.as_fd(), &leaf)?
            .with_context(|| format!("lstat newly created /etc/{rel}"))?;
        inv.entries.insert(
            rel.clone(),
            ManagedEtcRecord {
                target_symlink: target,
                config_sha256: entry.sha256.clone(),
                st_dev: inode.st_dev,
                st_ino: inode.st_ino,
                generation_seed: generation_seed.to_string(),
            },
        );
    }

    save_managed_etc_inventory(state_dir, &inv)?;
    Ok(inv)
}

/// Plans a live `/etc` transaction between `prev_manifest` and `cand_manifest`
/// against `current_inv` (skipping stable links completely while recording
/// their verified inode identities for commit verification, `S2`), and durably
/// writes `tx-<tx_id>/{prev-manifest.json, cand-manifest.json, ops.json}`.
#[allow(clippy::too_many_arguments)]
pub fn plan_etc_tx(
    etc_root: &Path,
    state_dir: &Path,
    tx_id: &str,
    target_prefix: &str,
    prev_seed: &str,
    cand_seed: &str,
    prev_manifest: &EtcManifest,
    cand_manifest: &EtcManifest,
    current_inv: &ManagedEtcInventory,
) -> Result<EtcTxOpsJournal> {
    prev_manifest.validate()?;
    cand_manifest.validate()?;
    let mut ops = Vec::new();
    let mut stable_inodes = BTreeMap::new();
    let mut all_rels: Vec<&String> = prev_manifest
        .entries
        .keys()
        .chain(cand_manifest.entries.keys())
        .collect();
    all_rels.sort();
    all_rels.dedup();

    for rel in all_rels {
        plan_single_etc_rel(
            etc_root,
            rel,
            target_prefix,
            prev_manifest.entries.get(rel),
            cand_manifest.entries.get(rel),
            current_inv,
            &mut stable_inodes,
            &mut ops,
        )?;
    }

    let journal = EtcTxOpsJournal {
        schema: ETC_OPS_SCHEMA,
        tx_id: tx_id.to_string(),
        target_prefix: target_prefix.to_string(),
        prev_seed: prev_seed.to_string(),
        cand_seed: cand_seed.to_string(),
        stable_inodes,
        owned_dirs: current_inv.owned_dirs.clone(),
        ops,
    };
    let tx_rel = PathBuf::from(format!("tx-{tx_id}"));
    write_atomic_durable_under(
        state_dir,
        &tx_rel.join("prev-manifest.json"),
        &to_jcs_bytes(prev_manifest)?,
        0o600,
    )?;
    write_atomic_durable_under(
        state_dir,
        &tx_rel.join("cand-manifest.json"),
        &to_jcs_bytes(cand_manifest)?,
        0o600,
    )?;
    save_tx_ops_journal(state_dir, &journal)?;
    Ok(journal)
}

#[allow(clippy::too_many_arguments)]
fn plan_single_etc_rel(
    etc_root: &Path,
    rel: &str,
    target_prefix: &str,
    prev_e: Option<&EtcManifestEntry>,
    cand_e: Option<&EtcManifestEntry>,
    current_inv: &ManagedEtcInventory,
    stable_inodes: &mut BTreeMap<String, InodeIdentity>,
    ops: &mut Vec<EtcJournalOp>,
) -> Result<()> {
    match (prev_e, cand_e) {
        (Some(p), Some(c)) if p.config_rel_path == c.config_rel_path => {
            let expected = EtcManifest::expected_target(target_prefix, &p.config_rel_path);
            let rec = current_inv.entries.get(rel).with_context(|| {
                format!("E_UNMANAGED_ETC_COLLISION: /etc/{rel} missing from managed-etc.json")
            })?;
            let inode = InodeIdentity {
                st_dev: rec.st_dev,
                st_ino: rec.st_ino,
            };
            verify_live_owned_link(etc_root, rel, &expected, inode)?;
            stable_inodes.insert(rel.to_string(), inode);
        }
        (None, Some(c)) => {
            let new_target = EtcManifest::expected_target(target_prefix, &c.config_rel_path);
            ensure!(
                !current_inv.entries.contains_key(rel),
                "E_UNMANAGED_ETC_COLLISION: /etc/{rel} already in managed-etc.json"
            );
            if let Some((parent_fd, leaf)) = try_open_etc_parent_dir(etc_root, rel)?
                && lstat_inode_in_dir(parent_fd.as_fd(), &leaf)?.is_some()
            {
                bail!("E_UNMANAGED_ETC_COLLISION: unmanaged entry already exists at /etc/{rel}");
            }
            ops.push(EtcJournalOp {
                index: ops.len(),
                rel: rel.to_string(),
                op: EtcOpKind::Add { new_target },
                stage_inode: None,
                reverse_stage_inode: None,
                status: EtcOpStatus::Pending,
            });
        }
        (Some(p), None) => {
            let old_target = EtcManifest::expected_target(target_prefix, &p.config_rel_path);
            let rec = current_inv.entries.get(rel).with_context(|| {
                format!("E_UNMANAGED_ETC_COLLISION: /etc/{rel} missing from managed-etc.json")
            })?;
            let old_inode = InodeIdentity {
                st_dev: rec.st_dev,
                st_ino: rec.st_ino,
            };
            verify_live_owned_link(etc_root, rel, &old_target, old_inode)?;
            ops.push(EtcJournalOp {
                index: ops.len(),
                rel: rel.to_string(),
                op: EtcOpKind::Remove {
                    old_target,
                    old_inode,
                },
                stage_inode: None,
                reverse_stage_inode: None,
                status: EtcOpStatus::Pending,
            });
        }
        (Some(p), Some(c)) => {
            let old_target = EtcManifest::expected_target(target_prefix, &p.config_rel_path);
            let new_target = EtcManifest::expected_target(target_prefix, &c.config_rel_path);
            let rec = current_inv.entries.get(rel).with_context(|| {
                format!("E_UNMANAGED_ETC_COLLISION: /etc/{rel} missing from managed-etc.json")
            })?;
            let old_inode = InodeIdentity {
                st_dev: rec.st_dev,
                st_ino: rec.st_ino,
            };
            verify_live_owned_link(etc_root, rel, &old_target, old_inode)?;
            ops.push(EtcJournalOp {
                index: ops.len(),
                rel: rel.to_string(),
                op: EtcOpKind::Remap {
                    old_target,
                    old_inode,
                    new_target,
                },
                stage_inode: None,
                reverse_stage_inode: None,
                status: EtcOpStatus::Pending,
            });
        }
        (None, None) => {}
    }
    Ok(())
}

/// Applies forward `/etc` reconciliation (`prev -> cand`) crash-idempotently
/// and commits `managed-etc.json` on completion (`S2`, `S16`, `R3-5`, `R3-6`, `R3-7`).
pub fn apply_etc_forward(
    etc_root: &Path,
    state_dir: &Path,
    tx_id: &str,
) -> Result<ManagedEtcInventory> {
    let mut journal = load_tx_ops_journal(state_dir, tx_id)?;
    let cand_manifest = load_tx_manifest(state_dir, tx_id, "cand-manifest.json")?;
    let trash_fd = open_confined_dir_under(etc_root, Path::new(ETC_TRASH_DIR_NAME), true, 0o700)?;

    for i in 0..journal.ops.len() {
        apply_single_op_forward(etc_root, state_dir, trash_fd.as_fd(), &mut journal, i)?;
    }

    let mut expected_inodes = journal.stable_inodes.clone();
    for op in &journal.ops {
        if matches!(op.op, EtcOpKind::Add { .. } | EtcOpKind::Remap { .. }) {
            let inode = op.stage_inode.with_context(|| {
                format!(
                    "E_UNMANAGED_ETC_COLLISION: missing stage_inode for forward op '/etc/{}'",
                    op.rel
                )
            })?;
            expected_inodes.insert(op.rel.clone(), inode);
        }
    }

    let new_inv = build_verified_inventory(
        etc_root,
        &cand_manifest,
        &journal.target_prefix,
        &journal.cand_seed,
        &expected_inodes,
        &journal.owned_dirs,
    )?;
    save_managed_etc_inventory(state_dir, &new_inv)?;
    Ok(new_inv)
}

/// Applies reverse `/etc` reconciliation (`cand -> prev`) crash-idempotently
/// across both destination and deterministic trash slots, preserving unmanaged
/// content and committing `managed-etc.json` on completion (`S2`, `S3`, `S16`).
pub fn apply_etc_reverse(
    etc_root: &Path,
    state_dir: &Path,
    tx_id: &str,
) -> Result<ManagedEtcInventory> {
    let mut journal = load_tx_ops_journal(state_dir, tx_id)?;
    let prev_manifest = load_tx_manifest(state_dir, tx_id, "prev-manifest.json")?;
    let trash_fd = open_confined_dir_under(etc_root, Path::new(ETC_TRASH_DIR_NAME), true, 0o700)?;

    for i in (0..journal.ops.len()).rev() {
        apply_single_op_reverse(etc_root, state_dir, trash_fd.as_fd(), &mut journal, i)?;
    }
    save_tx_ops_journal(state_dir, &journal)?;

    let mut expected_inodes = journal.stable_inodes.clone();
    for op in &journal.ops {
        match &op.op {
            EtcOpKind::Remove { old_inode, .. } | EtcOpKind::Remap { old_inode, .. } => {
                expected_inodes
                    .insert(op.rel.clone(), op.reverse_stage_inode.unwrap_or(*old_inode));
            }
            EtcOpKind::Add { .. } => {}
        }
    }

    let restored_inv = build_verified_inventory(
        etc_root,
        &prev_manifest,
        &journal.target_prefix,
        &journal.prev_seed,
        &expected_inodes,
        &journal.owned_dirs,
    )?;
    save_managed_etc_inventory(state_dir, &restored_inv)?;
    Ok(restored_inv)
}

fn apply_single_op_forward(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
) -> Result<()> {
    if journal.ops[idx].status == EtcOpStatus::Applied {
        return Ok(());
    }
    let tx_id = journal.tx_id.clone();
    let rel = journal.ops[idx].rel.clone();
    let stage_name = format!("stage-{tx_id}-{idx}");
    let disp_name = format!("disp-{tx_id}-{idx}");

    match journal.ops[idx].op.clone() {
        EtcOpKind::Add { new_target } => apply_add_forward(
            etc_root,
            state_dir,
            trash_fd,
            journal,
            idx,
            &rel,
            &stage_name,
            &new_target,
        ),
        EtcOpKind::Remove {
            old_target,
            old_inode,
        } => {
            let Some((parent_fd, leaf)) = try_open_etc_parent_dir(etc_root, &rel)? else {
                if lstat_inode_in_dir(trash_fd, &disp_name)?.is_none() {
                    prune_owned_empty_etc_parents(etc_root, state_dir, trash_fd, journal, &rel)?;
                    journal.ops[idx].status = EtcOpStatus::Applied;
                    return save_tx_ops_journal(state_dir, journal);
                }
                bail!(
                    "displaced trash entry '{disp_name}' exists but parent of /etc/{rel} is missing"
                );
            };
            displace_and_validate_owned(
                parent_fd.as_fd(),
                &leaf,
                trash_fd,
                &disp_name,
                &rel,
                &old_target,
                old_inode,
            )?;
            let _ = unlinkat(trash_fd, disp_name.as_str(), AtFlags::empty());
            fsync(trash_fd)?;
            prune_owned_empty_etc_parents(etc_root, state_dir, trash_fd, journal, &rel)?;
            journal.ops[idx].status = EtcOpStatus::Applied;
            save_tx_ops_journal(state_dir, journal)
        }
        EtcOpKind::Remap {
            old_target,
            old_inode,
            new_target,
        } => apply_remap_forward(
            etc_root,
            state_dir,
            trash_fd,
            journal,
            idx,
            &rel,
            &stage_name,
            &disp_name,
            &old_target,
            old_inode,
            &new_target,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_add_forward(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
    rel: &str,
    stage_name: &str,
    new_target: &str,
) -> Result<()> {
    let stage_inode =
        ensure_staged_symlink(trash_fd, stage_name, new_target, journal, idx, state_dir)?;
    let (parent_fd, leaf) =
        ensure_etc_parent_dir_journaled(etc_root, state_dir, trash_fd, journal, rel)?;
    match renameat_with(
        trash_fd,
        stage_name,
        parent_fd.as_fd(),
        leaf.as_str(),
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            fsync(parent_fd.as_fd())?;
            journal.ops[idx].status = EtcOpStatus::Applied;
            save_tx_ops_journal(state_dir, journal)
        }
        Err(Errno::EXIST) => {
            if matches_symlink_identity(parent_fd.as_fd(), &leaf, new_target, stage_inode)? {
                let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
                journal.ops[idx].status = EtcOpStatus::Applied;
                save_tx_ops_journal(state_dir, journal)
            } else {
                let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
                bail!("E_UNMANAGED_ETC_COLLISION: unmanaged entry collided at /etc/{rel}");
            }
        }
        Err(Errno::NOENT)
            if matches_symlink_identity(parent_fd.as_fd(), &leaf, new_target, stage_inode)? =>
        {
            journal.ops[idx].status = EtcOpStatus::Applied;
            save_tx_ops_journal(state_dir, journal)
        }
        Err(e) => {
            Err(anyhow::Error::new(e).context(format!("renameat2(NOREPLACE) Add /etc/{rel}")))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_remap_forward(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
    rel: &str,
    stage_name: &str,
    disp_name: &str,
    old_target: &str,
    old_inode: InodeIdentity,
    new_target: &str,
) -> Result<()> {
    let stage_inode =
        ensure_staged_symlink(trash_fd, stage_name, new_target, journal, idx, state_dir)?;
    let (parent_fd, leaf) =
        ensure_etc_parent_dir_journaled(etc_root, state_dir, trash_fd, journal, rel)?;
    if !matches_symlink_identity(parent_fd.as_fd(), &leaf, new_target, stage_inode)? {
        if let Err(err) = displace_and_validate_owned(
            parent_fd.as_fd(),
            &leaf,
            trash_fd,
            disp_name,
            rel,
            old_target,
            old_inode,
        ) {
            let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
            return Err(err);
        }
        if let Err(e) = renameat_with(
            trash_fd,
            stage_name,
            parent_fd.as_fd(),
            leaf.as_str(),
            RenameFlags::NOREPLACE,
        ) {
            let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
            renameat_with(
                trash_fd,
                disp_name,
                parent_fd.as_fd(),
                leaf.as_str(),
                RenameFlags::NOREPLACE,
            )
            .with_context(|| {
                format!(
                    "renameat2(NOREPLACE) Remap /etc/{rel} failed ({e}) and restoring '{disp_name}' also failed"
                )
            })?;
            fsync(parent_fd.as_fd()).with_context(|| {
                format!(
                    "renameat2(NOREPLACE) Remap /etc/{rel} failed ({e}) and fsync after restoring '{disp_name}' failed"
                )
            })?;
            return Err(
                anyhow::Error::new(e).context(format!("renameat2(NOREPLACE) Remap /etc/{rel}"))
            );
        }
        fsync(parent_fd.as_fd())?;
    }
    let _ = unlinkat(trash_fd, disp_name, AtFlags::empty());
    fsync(trash_fd)?;
    journal.ops[idx].status = EtcOpStatus::Applied;
    save_tx_ops_journal(state_dir, journal)
}

fn apply_single_op_reverse(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
) -> Result<()> {
    let tx_id = journal.tx_id.clone();
    let rel = journal.ops[idx].rel.clone();
    let stage_name = format!("stage-{tx_id}-{idx}");
    let rev_stage_name = format!("revstage-{tx_id}-{idx}");
    let disp_name = format!("disp-{tx_id}-{idx}");
    let stage_inode = journal.ops[idx].stage_inode;

    match journal.ops[idx].op.clone() {
        EtcOpKind::Add { new_target } => {
            reverse_add_op(
                etc_root,
                state_dir,
                trash_fd,
                journal,
                &rel,
                &stage_name,
                &disp_name,
                stage_inode,
                &new_target,
            )?;
            journal.ops[idx].status = EtcOpStatus::Pending;
            Ok(())
        }
        EtcOpKind::Remove {
            old_target,
            old_inode,
        } => {
            let (parent_fd, leaf) =
                ensure_etc_parent_dir_journaled(etc_root, state_dir, trash_fd, journal, &rel)?;
            restore_previous_owned_entry(
                parent_fd.as_fd(),
                &leaf,
                trash_fd,
                &disp_name,
                &rev_stage_name,
                &rel,
                &old_target,
                old_inode,
                journal,
                idx,
                state_dir,
            )?;
            journal.ops[idx].status = EtcOpStatus::Pending;
            Ok(())
        }
        EtcOpKind::Remap {
            old_target,
            old_inode,
            new_target,
        } => {
            reverse_remap_op(
                etc_root,
                state_dir,
                trash_fd,
                journal,
                idx,
                &tx_id,
                &rel,
                &stage_name,
                &rev_stage_name,
                &disp_name,
                stage_inode,
                &old_target,
                old_inode,
                &new_target,
            )?;
            journal.ops[idx].status = EtcOpStatus::Pending;
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reverse_add_op(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    rel: &str,
    stage_name: &str,
    disp_name: &str,
    stage_inode: Option<InodeIdentity>,
    new_target: &str,
) -> Result<()> {
    // S3: Inspect deterministic `disp-*` slot FIRST before inspecting destination!
    if lstat_inode_in_dir(trash_fd, disp_name)?.is_some() {
        let (parent_fd, leaf) =
            ensure_etc_parent_dir_journaled(etc_root, state_dir, trash_fd, journal, rel)?;
        reconcile_trash_displacement_slot(
            parent_fd.as_fd(),
            &leaf,
            trash_fd,
            disp_name,
            rel,
            new_target,
            stage_inode,
        )?;
    }
    if let Some(expected_inode) = stage_inode
        && let Some((parent_fd, leaf)) = try_open_etc_parent_dir(etc_root, rel)?
        && matches_symlink_identity(parent_fd.as_fd(), &leaf, new_target, expected_inode)?
    {
        displace_and_validate_owned(
            parent_fd.as_fd(),
            &leaf,
            trash_fd,
            disp_name,
            rel,
            new_target,
            expected_inode,
        )?;
        unlinkat(trash_fd, disp_name, AtFlags::empty())
            .with_context(|| format!("unlinking displaced '{disp_name}'"))?;
        fsync(trash_fd)?;
    }
    let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
    // R2-6 & R3-1: ALWAYS reconcile stranded `prunedir-*` slots ancestor-first
    // and prune empty owned parents after reverse Add convergence.
    prune_owned_empty_etc_parents(etc_root, state_dir, trash_fd, journal, rel)
}

#[allow(clippy::too_many_arguments)]
fn reverse_remap_op(
    etc_root: &Path,
    state_dir: &Path,
    trash_fd: BorrowedFd<'_>,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
    tx_id: &str,
    rel: &str,
    stage_name: &str,
    rev_stage_name: &str,
    disp_name: &str,
    stage_inode: Option<InodeIdentity>,
    old_target: &str,
    old_inode: InodeIdentity,
    new_target: &str,
) -> Result<()> {
    let (parent_fd, leaf) =
        ensure_etc_parent_dir_journaled(etc_root, state_dir, trash_fd, journal, rel)?;
    let rev_disp = format!("revdisp-{tx_id}-{idx}");
    // S3: Inspect and reconcile `revdisp-*` FIRST before inspecting destination!
    reconcile_trash_displacement_slot(
        parent_fd.as_fd(),
        &leaf,
        trash_fd,
        &rev_disp,
        rel,
        new_target,
        stage_inode,
    )?;
    if lstat_inode_in_dir(trash_fd, disp_name)?.is_some()
        && !matches_symlink_identity(trash_fd, disp_name, old_target, old_inode)?
    {
        let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
        renameat_with(
            trash_fd,
            disp_name,
            parent_fd.as_fd(),
            leaf.as_str(),
            RenameFlags::NOREPLACE,
        )
        .with_context(|| {
            format!("restoring displaced unmanaged entry from '{disp_name}' to /etc/{rel}")
        })?;
        fsync(parent_fd.as_fd())?;
        bail!("E_UNMANAGED_ETC_COLLISION: restored displaced unmanaged entry at /etc/{rel}");
    }
    if let Some(expected_stage) = stage_inode
        && matches_symlink_identity(parent_fd.as_fd(), &leaf, new_target, expected_stage)?
    {
        displace_and_validate_owned(
            parent_fd.as_fd(),
            &leaf,
            trash_fd,
            &rev_disp,
            rel,
            new_target,
            expected_stage,
        )?;
        unlinkat(trash_fd, rev_disp.as_str(), AtFlags::empty())
            .with_context(|| format!("unlinking verified '{rev_disp}'"))?;
        fsync(trash_fd)?;
    }
    restore_previous_owned_entry(
        parent_fd.as_fd(),
        &leaf,
        trash_fd,
        disp_name,
        rev_stage_name,
        rel,
        old_target,
        old_inode,
        journal,
        idx,
        state_dir,
    )?;
    let _ = unlinkat(trash_fd, stage_name, AtFlags::empty());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn restore_previous_owned_entry(
    parent_fd: BorrowedFd<'_>,
    leaf: &str,
    trash_fd: BorrowedFd<'_>,
    disp_name: &str,
    rev_stage_name: &str,
    rel: &str,
    old_target: &str,
    old_inode: InodeIdentity,
    journal: &mut EtcTxOpsJournal,
    idx: usize,
    state_dir: &Path,
) -> Result<()> {
    if lstat_inode_in_dir(trash_fd, disp_name)?.is_some() {
        let is_owned = matches_symlink_identity(trash_fd, disp_name, old_target, old_inode)?;
        renameat_with(trash_fd, disp_name, parent_fd, leaf, RenameFlags::NOREPLACE)
            .with_context(|| format!("restoring '{disp_name}' to /etc/{rel}"))?;
        fsync(parent_fd)?;
        ensure!(
            is_owned,
            "E_UNMANAGED_ETC_COLLISION: restored displaced unmanaged entry at /etc/{rel}"
        );
        return Ok(());
    }
    // S2: Only accept a recreated link whose inode matches our journaled
    // `reverse_stage_inode`; NEVER adopt an unknown inode by target match alone.
    if let Some(rev_inode) = journal.ops[idx].reverse_stage_inode
        && matches_symlink_identity(parent_fd, leaf, old_target, rev_inode)?
    {
        let _ = unlinkat(trash_fd, rev_stage_name, AtFlags::empty());
        return Ok(());
    }
    // Only accept `old_inode` in place when the forward op never reached
    // `Applied` (and no reverse recreation has occurred): once `Applied`,
    // `old_inode` was already unlinked so any matching inode number on ext4
    // is a recycled unmanaged entry.
    if journal.ops[idx].status == EtcOpStatus::Pending
        && journal.ops[idx].reverse_stage_inode.is_none()
        && matches_symlink_identity(parent_fd, leaf, old_target, old_inode)?
    {
        return Ok(());
    }
    if lstat_inode_in_dir(parent_fd, leaf)?.is_some() {
        bail!(
            "E_UNMANAGED_ETC_COLLISION: unexpected unmanaged entry at /etc/{rel} during reverse replay"
        );
    }
    // Original disp was already unlinked; stage + journal reverse_stage_inode
    // BEFORE atomic NOREPLACE install (S2).
    let rev_inode = ensure_reverse_staged_symlink(
        trash_fd,
        rev_stage_name,
        old_target,
        journal,
        idx,
        state_dir,
    )?;
    match renameat_with(
        trash_fd,
        rev_stage_name,
        parent_fd,
        leaf,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            fsync(parent_fd)?;
            Ok(())
        }
        Err(Errno::EXIST | Errno::NOENT)
            if matches_symlink_identity(parent_fd, leaf, old_target, rev_inode)? =>
        {
            let _ = unlinkat(trash_fd, rev_stage_name, AtFlags::empty());
            Ok(())
        }
        Err(Errno::EXIST) => {
            let _ = unlinkat(trash_fd, rev_stage_name, AtFlags::empty());
            bail!(
                "E_UNMANAGED_ETC_COLLISION: unmanaged entry collided during reverse restore of /etc/{rel}"
            );
        }
        Err(e) => {
            Err(anyhow::Error::new(e).context(format!("installing restored symlink /etc/{rel}")))
        }
    }
}

pub fn load_managed_etc_inventory(
    state_dir: &Path,
    require_root_owned: bool,
) -> Result<ManagedEtcInventory> {
    load_managed_etc_inventory_impl(state_dir, require_root_owned)
}

/// Returns `true` ONLY if `/etc` transaction `tx_id` has no journaled mutations:
/// either `tx-<tx_id>/ops.json` is genuinely absent (`ENOENT` on confined
/// no-follow read), or it parses cleanly and every planned op is still `Pending`
/// with no staged/reverse-staged inodes (`R2-8`, `R3-5`). Fails closed (`false`)
/// on permission/symlink/corrupt-journal errors.
pub fn is_etc_tx_untouched(state_dir: &Path, tx_id: &str, require_root_owned: bool) -> bool {
    match load_optional_tx_ops_journal(state_dir, tx_id, require_root_owned) {
        Ok(None) => true,
        Ok(Some(journal)) => journal.ops.iter().all(|op| {
            op.status == EtcOpStatus::Pending
                && op.stage_inode.is_none()
                && op.reverse_stage_inode.is_none()
        }),
        Err(_) => false,
    }
}

pub fn save_managed_etc_inventory(state_dir: &Path, inv: &ManagedEtcInventory) -> Result<()> {
    save_managed_etc_inventory_impl(state_dir, inv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};

    fn test_dirs(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-core-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).unwrap();
        let root = base.join(format!(
            "etc-{tag}-{}-{}",
            std::process::id(),
            hex::encode(r)
        ));
        let etc = root.join("etc");
        let state = root.join("etc-state");
        fs::create_dir_all(&etc).unwrap();
        fs::create_dir_all(&state).unwrap();
        (root, etc, state)
    }

    fn manifest(items: &[(&str, &str)]) -> EtcManifest {
        let mut entries = BTreeMap::new();
        for (rel, cfg_rel) in items {
            entries.insert(
                (*rel).to_string(),
                EtcManifestEntry {
                    config_rel_path: (*cfg_rel).to_string(),
                    mode: 0o644,
                    sha256: "a".repeat(64),
                },
            );
        }
        EtcManifest {
            schema: ETC_MANIFEST_SCHEMA,
            entries,
        }
    }

    #[test]
    fn stable_links_untouched_and_forward_reverse_commit_inventory() {
        let (root, etc, state) = test_dirs("basic");
        let prefix = "/run/loam/current/config";
        let m1 = manifest(&[
            ("loam/boot.json", "boot.json"),
            ("loam/old.conf", "etc/loam/old.conf"),
            ("loam/remap.conf", "etc/loam/v1.conf"),
        ]);
        let inv1 = init_boot_etc_symlinks(&etc, &state, &m1, prefix, "seed1").unwrap();
        let stable_ino = inv1.entries["loam/boot.json"].st_ino;

        let m2 = manifest(&[
            ("loam/boot.json", "boot.json"),
            ("loam/new.conf", "etc/loam/new.conf"),
            ("loam/remap.conf", "etc/loam/v2.conf"),
        ]);
        plan_etc_tx(
            &etc, &state, "tx1", prefix, "seed1", "seed2", &m1, &m2, &inv1,
        )
        .unwrap();
        let inv2 = apply_etc_forward(&etc, &state, "tx1").unwrap();

        // Stable link kept exact same inode (never rewritten!).
        assert_eq!(inv2.entries["loam/boot.json"].st_ino, stable_ino);
        assert!(etc.join("loam/new.conf").symlink_metadata().is_ok());
        assert!(etc.join("loam/old.conf").symlink_metadata().is_err());
        assert_eq!(
            fs::read_link(etc.join("loam/remap.conf")).unwrap(),
            Path::new("/run/loam/current/config/etc/loam/v2.conf")
        );

        // R3-7: forward committed managed-etc.json so a second switch recognizes loam/new.conf.
        let reloaded = load_managed_etc_inventory(&state, false).unwrap();
        assert_eq!(reloaded, inv2);

        // Reverse restores old.conf, remaps back to v1, removes new.conf, and commits inventory.
        let inv_rev = apply_etc_reverse(&etc, &state, "tx1").unwrap();
        assert_eq!(inv_rev.entries["loam/boot.json"].st_ino, stable_ino);
        assert!(etc.join("loam/new.conf").symlink_metadata().is_err());
        assert!(etc.join("loam/old.conf").symlink_metadata().is_ok());
        assert_eq!(
            fs::read_link(etc.join("loam/remap.conf")).unwrap(),
            Path::new("/run/loam/current/config/etc/loam/v1.conf")
        );
        assert_eq!(load_managed_etc_inventory(&state, false).unwrap(), inv_rev);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn identical_target_unmanaged_symlink_refused_and_never_deleted_on_reverse() {
        let (root, etc, state) = test_dirs("collision");
        let prefix = "/run/loam/current/config";
        let m1 = manifest(&[("loam/boot.json", "boot.json")]);
        let inv1 = init_boot_etc_symlinks(&etc, &state, &m1, prefix, "seed1").unwrap();

        let m2 = manifest(&[
            ("loam/boot.json", "boot.json"),
            ("loam/custom.conf", "etc/loam/custom.conf"),
        ]);
        plan_etc_tx(
            &etc, &state, "tx2", prefix, "seed1", "seed2", &m1, &m2, &inv1,
        )
        .unwrap();

        // Race an unmanaged symlink with the EXACT identical target after preflight (R3-6)!
        let target = "/run/loam/current/config/etc/loam/custom.conf";
        symlink(target, etc.join("loam/custom.conf")).unwrap();
        let unmanaged_ino = fs::symlink_metadata(etc.join("loam/custom.conf"))
            .unwrap()
            .ino();

        // Forward Add MUST reject with E_UNMANAGED_ETC_COLLISION.
        let err = apply_etc_forward(&etc, &state, "tx2").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));

        // Reverse replay MUST NOT delete the unmanaged identical-target symlink (R3-6)!
        apply_etc_reverse(&etc, &state, "tx2").unwrap();
        let still_there = fs::symlink_metadata(etc.join("loam/custom.conf"))
            .expect("unmanaged identical-target symlink must survive reverse replay");
        assert_eq!(still_there.ino(), unmanaged_ino);

        // S2a / R2-7: Replacing a stable link with an identical-target unmanaged symlink
        // after preflight must NOT be adopted during forward inventory commit. Keep the
        // original inode alive via rename so inode reuse can never mask the test.
        let m_stable = manifest(&[("loam/boot.json", "boot.json")]);
        plan_etc_tx(
            &etc, &state, "tx2b", prefix, "seed1", "seed2", &m_stable, &m_stable, &inv1,
        )
        .unwrap();
        let orig_boot_ino = inv1.entries["loam/boot.json"].st_ino;
        fs::rename(etc.join("loam/boot.json"), root.join("orig-boot.json")).unwrap();
        symlink(
            "/run/loam/current/config/boot.json",
            etc.join("loam/boot.json"),
        )
        .unwrap();
        let replaced_boot_ino = fs::symlink_metadata(etc.join("loam/boot.json"))
            .unwrap()
            .ino();
        assert_ne!(replaced_boot_ino, orig_boot_ino);
        let err = apply_etc_forward(&etc, &state, "tx2b").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));

        // S2b: Reverse recreation must refuse an identical-target unmanaged symlink
        // whose inode is not our journaled `reverse_stage_inode`!
        let (root2, etc2, state2) = test_dirs("rev-unmanaged-same-target");
        let m_a = manifest(&[("loam/rem.conf", "etc/loam/rem.conf")]);
        let m_b = manifest(&[]);
        let inv_a = init_boot_etc_symlinks(&etc2, &state2, &m_a, prefix, "seed1").unwrap();
        plan_etc_tx(
            &etc2, &state2, "txr", prefix, "seed1", "seed2", &m_a, &m_b, &inv_a,
        )
        .unwrap();
        apply_etc_forward(&etc2, &state2, "txr").unwrap();
        fs::create_dir_all(etc2.join("loam")).unwrap();
        symlink(
            "/run/loam/current/config/etc/loam/rem.conf",
            etc2.join("loam/rem.conf"),
        )
        .unwrap();
        let err = apply_etc_reverse(&etc2, &state2, "txr").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn reverse_reconciles_stranded_trash_slots_and_preserves_unowned_parent_dirs() {
        let (root, etc, state) = test_dirs("s3-s16");
        let prefix = "/run/loam/current/config";

        // S16: Pre-existing admin directory `/etc/admin-pre` must NOT be pruned
        // when Loam removes a link inside it, whereas Loam-created `/etc/loam-owned` IS pruned.
        fs::create_dir_all(etc.join("admin-pre")).unwrap();
        let m1 = manifest(&[
            ("admin-pre/cfg.conf", "etc/admin-pre/cfg.conf"),
            ("loam-owned/cfg.conf", "etc/loam-owned/cfg.conf"),
        ]);
        let inv1 = init_boot_etc_symlinks(&etc, &state, &m1, prefix, "seed1").unwrap();
        assert!(!inv1.owned_dirs.contains_key("admin-pre"));
        assert!(inv1.owned_dirs.contains_key("loam-owned"));

        let m2 = manifest(&[]);
        plan_etc_tx(
            &etc, &state, "txp", prefix, "seed1", "seed2", &m1, &m2, &inv1,
        )
        .unwrap();
        let inv2 = apply_etc_forward(&etc, &state, "txp").unwrap();
        assert!(
            etc.join("admin-pre").is_dir(),
            "admin-created parent dir must NOT be pruned"
        );
        assert!(
            !etc.join("loam-owned").exists(),
            "loam-created empty parent dir should be pruned"
        );
        assert!(inv2.owned_dirs.is_empty());

        // S3a: Stranded unmanaged entry in `disp-*` during reverse Add (destination absent)
        // must be restored back to destination and fail closed.
        let m_add = manifest(&[("admin-pre/added.conf", "etc/admin-pre/added.conf")]);
        plan_etc_tx(
            &etc, &state, "txa", prefix, "seed2", "seed3", &m2, &m_add, &inv2,
        )
        .unwrap();
        fs::write(
            etc.join(ETC_TRASH_DIR_NAME).join("disp-txa-0"),
            b"stranded-add-unmanaged",
        )
        .unwrap();
        let err = apply_etc_reverse(&etc, &state, "txa").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));
        assert_eq!(
            fs::read(etc.join("admin-pre/added.conf")).unwrap(),
            b"stranded-add-unmanaged"
        );

        // S3b: Stranded unmanaged entry in `revdisp-*` during reverse Remap (destination absent)
        // must be restored back to destination and fail closed.
        let (root2, etc2, state2) = test_dirs("s3-revdisp");
        let mr1 = manifest(&[("loam/r.conf", "etc/loam/r1.conf")]);
        let mr2 = manifest(&[("loam/r.conf", "etc/loam/r2.conf")]);
        let inv_r1 = init_boot_etc_symlinks(&etc2, &state2, &mr1, prefix, "seed1").unwrap();
        plan_etc_tx(
            &etc2, &state2, "txrm", prefix, "seed1", "seed2", &mr1, &mr2, &inv_r1,
        )
        .unwrap();
        apply_etc_forward(&etc2, &state2, "txrm").unwrap();
        fs::remove_file(etc2.join("loam/r.conf")).unwrap();
        fs::write(
            etc2.join(ETC_TRASH_DIR_NAME).join("revdisp-txrm-0"),
            b"stranded-revdisp-unmanaged",
        )
        .unwrap();
        let err = apply_etc_reverse(&etc2, &state2, "txrm").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));
        assert_eq!(
            fs::read(etc2.join("loam/r.conf")).unwrap(),
            b"stranded-revdisp-unmanaged"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn displaced_unmanaged_entry_restored_and_mid_remap_crash_recovers() {
        let (root, etc, state) = test_dirs("crash");
        let prefix = "/run/loam/current/config";
        let m1 = manifest(&[("loam/remap.conf", "etc/loam/v1.conf")]);
        let inv1 = init_boot_etc_symlinks(&etc, &state, &m1, prefix, "seed1").unwrap();
        let m2 = manifest(&[("loam/remap.conf", "etc/loam/v2.conf")]);
        plan_etc_tx(
            &etc, &state, "tx3", prefix, "seed1", "seed2", &m1, &m2, &inv1,
        )
        .unwrap();

        // Simulate crash mid-Remap AFTER displacing prev into trash/disp-tx3-0
        // and BEFORE moving stage into /etc/loam/remap.conf (R3-5)!
        fs::rename(
            etc.join("loam/remap.conf"),
            etc.join(ETC_TRASH_DIR_NAME).join("disp-tx3-0"),
        )
        .unwrap();
        assert!(etc.join("loam/remap.conf").symlink_metadata().is_err());

        // Reverse replay recovers the missing destination directly from trash/disp-tx3-0!
        let restored = apply_etc_reverse(&etc, &state, "tx3").unwrap();
        assert_eq!(
            restored.entries["loam/remap.conf"].st_ino,
            inv1.entries["loam/remap.conf"].st_ino
        );

        // Now simulate unmanaged replacement after plan_etc_tx (R3-5): displace-validate-restore
        // must fail AND restore the unmanaged file intact at /etc/loam/remap.conf.
        plan_etc_tx(
            &etc, &state, "tx4", prefix, "seed1", "seed2", &m1, &m2, &restored,
        )
        .unwrap();
        fs::remove_file(etc.join("loam/remap.conf")).unwrap();
        fs::write(etc.join("loam/remap.conf"), b"admin-owned-content").unwrap();
        let err = apply_etc_forward(&etc, &state, "tx4").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));
        assert_eq!(
            fs::read(etc.join("loam/remap.conf")).unwrap(),
            b"admin-owned-content"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn displace_restore_error_propagates_stranded_slot_name() {
        let prefix = "/run/loam/current/config";
        // S3: If restoration back to `/etc/{rel}` fails (e.g. a conflicting entry
        // appeared at `/etc/{rel}` while displaced), displace_and_validate_owned
        // MUST propagate the failure naming the stranded `disp-*` slot.
        let (root_s3, etc_s3, state_s3) = test_dirs("s3-restore-err");
        let ms3 = manifest(&[("loam/s3.conf", "etc/loam/s3.conf")]);
        let inv_s3 = init_boot_etc_symlinks(&etc_s3, &state_s3, &ms3, prefix, "seed1").unwrap();
        plan_etc_tx(
            &etc_s3,
            &state_s3,
            "txs3",
            prefix,
            "seed1",
            "seed2",
            &ms3,
            &manifest(&[]),
            &inv_s3,
        )
        .unwrap();
        fs::write(
            etc_s3.join(ETC_TRASH_DIR_NAME).join("disp-txs3-0"),
            b"unmanaged-in-trash",
        )
        .unwrap();
        let err = apply_etc_forward(&etc_s3, &state_s3, "txs3").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("disp-txs3-0"),
            "expected stranded slot name: {msg}"
        );
        let _ = fs::remove_dir_all(&root_s3);
    }

    #[test]
    fn reverse_add_prunes_parents_after_crashes_and_restores_stranded_slots() {
        let prefix = "/run/loam/current/config";

        // R2-6 & S16: Reverse Add interrupted (a) after creating owned parent dir
        // before installing staged link, and (b) after unlinking `disp-*` before
        // pruning owned parent dir; plus S16 displaced unmanaged dir in `prunedir-*`
        // must be restored and fail closed.
        let (root_r26, etc_r26, state_r26) = test_dirs("r26-s16");
        let inv_empty =
            init_boot_etc_symlinks(&etc_r26, &state_r26, &manifest(&[]), prefix, "s1").unwrap();
        let m_nested = manifest(&[("loam-new/sub/a.conf", "etc/loam-new/sub/a.conf")]);
        plan_etc_tx(
            &etc_r26,
            &state_r26,
            "txr26a",
            prefix,
            "s1",
            "s2",
            &manifest(&[]),
            &m_nested,
            &inv_empty,
        )
        .unwrap();
        // R2-6: `ensure_etc_parent_dir_journaled` durably persists `owned_dirs`
        // BEFORE publishing staged dirs into `/etc`, so an immediate crash right
        // after parent creation (with zero manual journal save) still prunes cleanly!
        let mut j = load_tx_ops_journal(&state_r26, "txr26a").unwrap();
        let trash_fd =
            open_confined_dir_under(&etc_r26, Path::new(ETC_TRASH_DIR_NAME), true, 0o700).unwrap();
        let _ = ensure_etc_parent_dir_journaled(
            &etc_r26,
            &state_r26,
            trash_fd.as_fd(),
            &mut j,
            "loam-new/sub/a.conf",
        )
        .unwrap();
        drop(j);
        let inv_after_a = apply_etc_reverse(&etc_r26, &state_r26, "txr26a").unwrap();
        assert!(!etc_r26.join("loam-new").exists());
        assert!(inv_after_a.owned_dirs.is_empty());

        // Crash point (b): forward applied, then reverse displaced & unlinked `disp-*`
        // (leaving destination & disp-* both absent) before pruning owned parent dir.
        plan_etc_tx(
            &etc_r26,
            &state_r26,
            "txr26b",
            prefix,
            "s1",
            "s2",
            &manifest(&[]),
            &m_nested,
            &inv_after_a,
        )
        .unwrap();
        apply_etc_forward(&etc_r26, &state_r26, "txr26b").unwrap();
        fs::remove_file(etc_r26.join("loam-new/sub/a.conf")).unwrap();
        let inv_after_b = apply_etc_reverse(&etc_r26, &state_r26, "txr26b").unwrap();
        assert!(!etc_r26.join("loam-new").exists());
        assert!(inv_after_b.owned_dirs.is_empty());

        // S16 & R3-3: Pre-existing unmanaged directory in `prunedir-*` slot must be restored
        // to `/etc/<parent>` and fail closed instead of being rmdir'd. Keep original inode alive!
        plan_etc_tx(
            &etc_r26,
            &state_r26,
            "txs16",
            prefix,
            "s1",
            "s2",
            &manifest(&[]),
            &m_nested,
            &inv_after_b,
        )
        .unwrap();
        apply_etc_forward(&etc_r26, &state_r26, "txs16").unwrap();
        fs::remove_file(etc_r26.join("loam-new/sub/a.conf")).unwrap();
        let orig_sub_ino = fs::symlink_metadata(etc_r26.join("loam-new/sub"))
            .unwrap()
            .ino();
        fs::rename(etc_r26.join("loam-new/sub"), root_r26.join("orig-sub")).unwrap();
        let slot = crate::etc_reconcile_fs::prune_dir_trash_slot("txs16", "loam-new/sub");
        let admin_dir = etc_r26.join(ETC_TRASH_DIR_NAME).join(&slot);
        fs::create_dir(&admin_dir).unwrap();
        let admin_ino = fs::symlink_metadata(&admin_dir).unwrap().ino();
        assert_ne!(admin_ino, orig_sub_ino);
        let err = apply_etc_reverse(&etc_r26, &state_r26, "txs16").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));
        assert_eq!(
            fs::symlink_metadata(etc_r26.join("loam-new/sub"))
                .unwrap()
                .ino(),
            admin_ino
        );

        let _ = fs::remove_dir_all(&root_r26);
    }

    #[test]
    fn ancestor_first_reconciliation_handles_stranded_ancestor_prunedir_in_both_directions() {
        let prefix = "/run/loam/current/config";
        // R3-1a: Crash after pruning child `a/b` (unpersisted) and displacing ancestor `a`
        // into `prunedir(a)` -> forward/reverse prune replay reconciles `a` ancestor-first.
        let (root_a, etc_a, state_a) = test_dirs("r31-prune");
        let m_ab = manifest(&[("a/b/c.conf", "etc/a/b/c.conf")]);
        let inv_ab = init_boot_etc_symlinks(&etc_a, &state_a, &m_ab, prefix, "s1").unwrap();
        plan_etc_tx(
            &etc_a,
            &state_a,
            "txr31a",
            prefix,
            "s1",
            "s2",
            &m_ab,
            &manifest(&[]),
            &inv_ab,
        )
        .unwrap();
        fs::remove_file(etc_a.join("a/b/c.conf")).unwrap();
        fs::remove_dir(etc_a.join("a/b")).unwrap();
        let anc_slot = crate::etc_reconcile_fs::prune_dir_trash_slot("txr31a", "a");
        fs::rename(
            etc_a.join("a"),
            etc_a.join(ETC_TRASH_DIR_NAME).join(&anc_slot),
        )
        .unwrap();
        let inv_done = apply_etc_forward(&etc_a, &state_a, "txr31a").unwrap();
        assert!(!etc_a.join("a").exists());
        assert!(!etc_a.join(ETC_TRASH_DIR_NAME).join(&anc_slot).exists());
        assert!(inv_done.owned_dirs.is_empty());

        // R3-1b: Reverse Remove with stranded unmanaged directory in ancestor `prunedir(a)`
        // MUST restore the unmanaged directory and fail closed instead of recreating `a`!
        let (root_b, etc_b, state_b) = test_dirs("r31-rev");
        let inv_b = init_boot_etc_symlinks(&etc_b, &state_b, &m_ab, prefix, "s1").unwrap();
        plan_etc_tx(
            &etc_b,
            &state_b,
            "txr31b",
            prefix,
            "s1",
            "s2",
            &m_ab,
            &manifest(&[]),
            &inv_b,
        )
        .unwrap();
        fs::remove_file(etc_b.join("a/b/c.conf")).unwrap();
        fs::remove_dir(etc_b.join("a/b")).unwrap();
        let orig_a_ino = fs::symlink_metadata(etc_b.join("a")).unwrap().ino();
        fs::rename(etc_b.join("a"), root_b.join("orig-a")).unwrap();
        let anc_slot_b = crate::etc_reconcile_fs::prune_dir_trash_slot("txr31b", "a");
        let admin_a = etc_b.join(ETC_TRASH_DIR_NAME).join(&anc_slot_b);
        fs::create_dir(&admin_a).unwrap();
        let admin_a_ino = fs::symlink_metadata(&admin_a).unwrap().ino();
        assert_ne!(admin_a_ino, orig_a_ino);
        let err = apply_etc_reverse(&etc_b, &state_b, "txr31b").unwrap_err();
        assert!(format!("{err:#}").contains("E_UNMANAGED_ETC_COLLISION"));
        assert_eq!(
            fs::symlink_metadata(etc_b.join("a")).unwrap().ino(),
            admin_a_ino
        );

        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
    }
}
