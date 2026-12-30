//! Schema types for the live `/etc` symlink reconciler (`M2_SPEC.md` §5.3).

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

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
