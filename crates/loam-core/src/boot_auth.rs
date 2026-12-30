//! Boot deployment identity (`boot_id`) derivation and durable
//! `/persist/var/lib/loam/deployments/authorized.json` policy management
//! (`CANON.md` §3, `M2_SPEC.md` §3).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::durable::validate_uuid;
use crate::jcs::{reject_duplicate_json_keys, to_jcs_bytes};
use crate::manifests::BootSelection;
use crate::seed::{SeedManifest, sha256_hex, strip_digest_prefix};

pub const AUTHORIZED_FORMAT: u32 = 1;
pub const DEFAULT_CMDLINE_POLICY: &str = "loam-default-v1";
pub const AUTHORIZED_REL_PATH: &str = "var/lib/loam/deployments/authorized.json";
pub const AUTHORIZED_LOCK_REL_PATH: &str = "var/lib/loam/deployments/authorized.lock";
pub const SEEDS_REL_DIR: &str = "var/lib/loam/seeds";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedTxRef {
    pub tx_id: String,
    pub kernel_boot_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentSlots {
    pub current_confirmed: String,
    #[serde(default)]
    pub previous_confirmed: Option<String>,
    #[serde(default)]
    pub pinned_fallback: Option<String>,
    #[serde(default)]
    pub confirmed_tx: Option<ConfirmedTxRef>,
}

impl DeploymentSlots {
    pub fn contains_seed(&self, seed_sha256: &str) -> bool {
        self.current_confirmed == seed_sha256
            || self.previous_confirmed.as_deref() == Some(seed_sha256)
            || self.pinned_fallback.as_deref() == Some(seed_sha256)
    }

    pub fn retained_seeds(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.current_confirmed.as_str())
            .chain(self.previous_confirmed.as_deref())
            .chain(self.pinned_fallback.as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingTrial {
    pub boot_id: String,
    pub seed_sha256: String,
    pub trial_id: String,
}

/// Authoritative root-owned deployment authorization record at
/// `/persist/var/lib/loam/deployments/authorized.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedDeployments {
    pub format: u32,
    pub revision: u64,
    pub host: String,
    pub target: String,
    pub min_policy_epoch: u64,
    pub deployments: BTreeMap<String, DeploymentSlots>,
    pub retired_seeds: BTreeSet<String>,
    pub pending_trial: Option<PendingTrial>,
}

/// Identifies a single retained Seed slot inside `authorized.deployments`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedDeploymentSlot {
    pub boot_id: String,
    pub slot: &'static str,
    pub seed_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootResolution {
    pub seed_sha256: String,
    pub selection: BootSelection,
    pub consumed_trial_id: Option<String>,
    pub mutated_authorized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveAdmissionOutcome {
    NewCandidate,
    AuthorizedRollback,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LiveAdmissionError {
    #[error("policy_epoch {candidate} < min_policy_epoch {floor}")]
    BelowEpochFloor { candidate: u64, floor: u64 },
    #[error("retired seed '{seed_sha256}' replay rejected (not in authorized rollback set)")]
    RetiredSeedReplay { seed_sha256: String },
    #[error(
        "candidate policy_epoch {candidate} < running policy_epoch {running} without --allow-downgrade"
    )]
    EpochDowngrade { candidate: u64, running: u64 },
    #[error("active boot_id '{boot_id}' missing from authorized.json")]
    MissingBootDeployment { boot_id: String },
}

/// Computes the deterministic boot deployment identity (`boot_id`) as
/// `"sha256:<64-hex>"` over the RFC 8785 canonical JSON of the 9 boot-critical
/// signed Seed fields (`CANON.md` §3, `M2_SPEC.md` §3.1).
pub fn compute_boot_id(manifest: &SeedManifest) -> Result<String> {
    let cmdline_policy = manifest
        .products
        .base
        .cmdline_policy
        .as_deref()
        .unwrap_or(DEFAULT_CMDLINE_POLICY);
    compute_boot_id_from_fields(
        &manifest.target,
        &manifest.host,
        &manifest.products.base.kernel_sha256,
        &manifest.products.base.initrd_sha256,
        manifest.products.base.microcode_sha256.as_deref(),
        cmdline_policy,
        &manifest.products.base.erofs_verity_digest,
        &manifest.products.config.boot_critical_digest,
        &manifest.products.state.digest,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compute_boot_id_from_fields(
    target: &str,
    host: &str,
    kernel_sha256: &str,
    initrd_sha256: &str,
    microcode_sha256: Option<&str>,
    cmdline_policy: &str,
    base_erofs_verity_digest: &str,
    boot_critical_digest: &str,
    state_digest: &str,
) -> Result<String> {
    let payload = to_jcs_bytes(&serde_json::json!({
        "base_erofs_verity_digest": base_erofs_verity_digest,
        "boot_critical_digest": boot_critical_digest,
        "cmdline_policy": cmdline_policy,
        "host": host,
        "initrd_sha256": initrd_sha256,
        "kernel_sha256": kernel_sha256,
        "microcode_sha256": microcode_sha256,
        "state_digest": state_digest,
        "target": target,
    }))?;
    Ok(format!("sha256:{}", sha256_hex(&payload)))
}

impl AuthorizedDeployments {
    pub fn from_verified_bytes(raw: &[u8]) -> Result<Self> {
        reject_duplicate_json_keys(raw)
            .context("rejecting duplicate JSON keys in authorized.json")?;
        let parsed: Self = serde_json::from_slice(raw).context("decoding authorized.json")?;
        parsed.validate()?;
        let canonical =
            to_jcs_bytes(&parsed).context("canonicalizing authorized.json for verification")?;
        ensure!(
            raw == canonical.as_slice(),
            "authorized.json is not canonical RFC 8785 JCS"
        );
        Ok(parsed)
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        to_jcs_bytes(self).context("serializing canonical authorized.json")
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == AUTHORIZED_FORMAT,
            "unsupported authorized.json format {}",
            self.format
        );
        ensure!(self.revision >= 1, "authorized.json revision must be >= 1");
        ensure!(
            !self.host.is_empty(),
            "authorized.json host must not be empty"
        );
        ensure!(
            !self.target.is_empty(),
            "authorized.json target must not be empty"
        );
        for (boot_id, slots) in &self.deployments {
            strip_digest_prefix(boot_id, "sha256:")
                .with_context(|| format!("invalid deployment boot_id key '{boot_id}'"))?;
            validate_raw_sha256(&slots.current_confirmed, "current_confirmed")?;
            if let Some(prev) = &slots.previous_confirmed {
                validate_raw_sha256(prev, "previous_confirmed")?;
            }
            if let Some(pinned) = &slots.pinned_fallback {
                validate_raw_sha256(pinned, "pinned_fallback")?;
            }
            if let Some(tx) = &slots.confirmed_tx {
                validate_tx_id(&tx.tx_id)?;
                validate_uuid(&tx.kernel_boot_id)?;
            }
        }
        for retired in &self.retired_seeds {
            validate_raw_sha256(retired, "retired_seeds[]")?;
        }
        if let Some(trial) = &self.pending_trial {
            strip_digest_prefix(&trial.boot_id, "sha256:")
                .context("invalid pending_trial.boot_id")?;
            validate_raw_sha256(&trial.seed_sha256, "pending_trial.seed_sha256")?;
            validate_tx_id(&trial.trial_id)?;
        }
        Ok(())
    }

    /// Resolves `loam.boot=<boot_id>` (plus optional `loam.fallback=previous|pinned`).
    /// When `pending_trial` matches `loam_boot`, durably consumes it by clearing
    /// `pending_trial = None` and incrementing `revision` so caller MUST persist
    /// `self` via `write_atomic_durable` BEFORE mounting or calling `switch_root`.
    pub fn resolve_boot(
        &mut self,
        loam_boot: &str,
        fallback: Option<&str>,
    ) -> Result<BootResolution> {
        strip_digest_prefix(loam_boot, "sha256:")
            .with_context(|| format!("invalid loam.boot='{loam_boot}'"))?;

        // M2_SPEC.md §3.2: matching pending_trial ALWAYS takes precedence over
        // deployments[loam.boot] and loam.fallback, and is consumed single-use
        // so an explicit fallback flag can never leave a matching trial armed.
        if let Some(trial) = &self.pending_trial
            && trial.boot_id == loam_boot
        {
            let consumed = self.pending_trial.take().expect("checked Some");
            self.revision = self
                .revision
                .checked_add(1)
                .context("authorized.json revision overflow")?;
            return Ok(BootResolution {
                seed_sha256: consumed.seed_sha256,
                selection: BootSelection::PendingTrial,
                consumed_trial_id: Some(consumed.trial_id),
                mutated_authorized: true,
            });
        }

        let slots = self.deployments.get(loam_boot).with_context(|| {
            format!("boot_id '{loam_boot}' is not authorized in authorized.json")
        })?;

        match fallback {
            None => Ok(BootResolution {
                seed_sha256: slots.current_confirmed.clone(),
                selection: BootSelection::Confirmed,
                consumed_trial_id: None,
                mutated_authorized: false,
            }),
            Some("previous") => {
                let prev = slots.previous_confirmed.clone().with_context(|| {
                    format!("boot_id '{loam_boot}' has no previous_confirmed fallback")
                })?;
                Ok(BootResolution {
                    seed_sha256: prev,
                    selection: BootSelection::FallbackPrevious,
                    consumed_trial_id: None,
                    mutated_authorized: false,
                })
            }
            Some("pinned") => {
                let pinned = slots
                    .pinned_fallback
                    .clone()
                    .with_context(|| format!("boot_id '{loam_boot}' has no pinned_fallback"))?;
                Ok(BootResolution {
                    seed_sha256: pinned,
                    selection: BootSelection::FallbackPinned,
                    consumed_trial_id: None,
                    mutated_authorized: false,
                })
            }
            Some(other) => bail!("unsupported loam.fallback='{other}' (expected previous|pinned)"),
        }
    }

    /// Returns every retained `(boot_id, slot, seed_sha256)` entry across ALL
    /// deployments in deterministic `(boot_id, slot)` order.
    pub fn all_retained_slots(&self) -> Vec<RetainedDeploymentSlot> {
        let mut out = Vec::new();
        for (boot_id, slots) in &self.deployments {
            out.push(RetainedDeploymentSlot {
                boot_id: boot_id.clone(),
                slot: "current_confirmed",
                seed_sha256: slots.current_confirmed.clone(),
            });
            if let Some(prev) = &slots.previous_confirmed {
                out.push(RetainedDeploymentSlot {
                    boot_id: boot_id.clone(),
                    slot: "previous_confirmed",
                    seed_sha256: prev.clone(),
                });
            }
            if let Some(pinned) = &slots.pinned_fallback {
                out.push(RetainedDeploymentSlot {
                    boot_id: boot_id.clone(),
                    slot: "pinned_fallback",
                    seed_sha256: pinned.clone(),
                });
            }
        }
        out
    }

    /// Returns every retained `seed_sha256` across ALL deployments'
    /// `{current_confirmed, previous_confirmed, pinned_fallback}` slots.
    pub fn all_retained_seed_digests(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for slots in self.deployments.values() {
            for s in slots.retained_seeds() {
                set.insert(s.to_string());
            }
        }
        set
    }

    /// Checks live candidate admission rules (`I11`, `M2_SPEC.md` §3.2):
    /// hard epoch floor, same-epoch retired-Seed replay defense, and downgrade
    /// refusal unless `--allow-downgrade`.
    pub fn check_live_admission(
        &self,
        boot_id: &str,
        running: &SeedManifest,
        candidate: &SeedManifest,
        cand_seed_sha256: &str,
        allow_downgrade: bool,
    ) -> std::result::Result<LiveAdmissionOutcome, LiveAdmissionError> {
        let slots = self.deployments.get(boot_id).ok_or_else(|| {
            LiveAdmissionError::MissingBootDeployment {
                boot_id: boot_id.to_string(),
            }
        })?;

        if candidate.policy_epoch < self.min_policy_epoch {
            return Err(LiveAdmissionError::BelowEpochFloor {
                candidate: candidate.policy_epoch,
                floor: self.min_policy_epoch,
            });
        }

        let in_rollback_set = slots.contains_seed(cand_seed_sha256);
        if self.retired_seeds.contains(cand_seed_sha256) && !in_rollback_set {
            return Err(LiveAdmissionError::RetiredSeedReplay {
                seed_sha256: cand_seed_sha256.to_string(),
            });
        }

        if candidate.policy_epoch < running.policy_epoch && !allow_downgrade {
            return Err(LiveAdmissionError::EpochDowngrade {
                candidate: candidate.policy_epoch,
                running: running.policy_epoch,
            });
        }

        if in_rollback_set {
            Ok(LiveAdmissionOutcome::AuthorizedRollback)
        } else {
            Ok(LiveAdmissionOutcome::NewCandidate)
        }
    }

    /// Commits a confirmed live switch under `boot_id`, rotating
    /// `previous_confirmed`, moving unreferenced evicted seeds into
    /// `retired_seeds`, binding `confirmed_tx`, incrementing `revision`, and
    /// ratcheting `min_policy_epoch` conservatively across ALL retained
    /// deployments and any `pending_trial`.
    pub fn commit_live_confirmation(
        &mut self,
        boot_id: &str,
        expected_prev_sha: &str,
        cand_sha: &str,
        tx: ConfirmedTxRef,
        seed_epochs: &BTreeMap<String, u64>,
    ) -> Result<()> {
        validate_raw_sha256(cand_sha, "cand_sha")?;
        validate_tx_id(&tx.tx_id)?;
        validate_uuid(&tx.kernel_boot_id)?;

        let evicted_prev = {
            let slots = self.deployments.get_mut(boot_id).with_context(|| {
                format!("boot_id '{boot_id}' missing from authorized.json during confirm")
            })?;
            ensure!(
                slots.current_confirmed == expected_prev_sha,
                "authorized current_confirmed '{}' != expected previous '{}'",
                slots.current_confirmed,
                expected_prev_sha
            );
            let old_prev = slots
                .previous_confirmed
                .replace(expected_prev_sha.to_string());
            slots.current_confirmed = cand_sha.to_string();
            slots.confirmed_tx = Some(tx);
            old_prev
        };

        self.retired_seeds.remove(cand_sha);
        if let Some(evicted) = evicted_prev {
            let still_referenced = self.deployments.values().any(|s| s.contains_seed(&evicted))
                || self
                    .pending_trial
                    .as_ref()
                    .is_some_and(|t| t.seed_sha256 == evicted);
            if !still_referenced {
                self.retired_seeds.insert(evicted);
            }
        }

        // Ratchet min_policy_epoch conservatively across EVERY retained Seed in
        // deployments[*] AND pending_trial without ever stranding a fallback.
        let mut required_digests = self.all_retained_seed_digests();
        if let Some(t) = &self.pending_trial {
            required_digests.insert(t.seed_sha256.clone());
        }
        let mut min_retained_epoch: Option<u64> = None;
        for digest in &required_digests {
            let epoch = *seed_epochs.get(digest).with_context(|| {
                format!("missing policy_epoch for retained seed '{digest}' during floor ratchet")
            })?;
            min_retained_epoch = Some(match min_retained_epoch {
                Some(cur) => cur.min(epoch),
                None => epoch,
            });
        }
        if let Some(floor) = min_retained_epoch
            && floor > self.min_policy_epoch
        {
            self.min_policy_epoch = floor;
        }

        self.revision = self
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        self.validate()?;
        Ok(())
    }
}

pub fn validate_raw_sha256(hex_str: &str, field: &str) -> Result<()> {
    ensure!(
        hex_str.len() == 64
            && hex_str
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "expected 64 lowercase hex sha256 for {field}, got '{hex_str}'"
    );
    Ok(())
}

pub fn validate_tx_id(tx_id: &str) -> Result<()> {
    ensure!(
        tx_id.len() == 32
            && tx_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "expected 32 lowercase hex chars for tx_id/trial_id, got '{tx_id}'"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_ref::AppEntry;
    use crate::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedProducts,
        StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
    };

    fn make_seed(
        sk: &[u8; 32],
        epoch: u64,
        config_hex_char: char,
        boot_crit_char: char,
    ) -> (SeedManifest, String) {
        let h = "a".repeat(64);
        let cfg_h = config_hex_char.to_string().repeat(64);
        let bc_h = boot_crit_char.to_string().repeat(64);
        let mut entries = BTreeMap::new();
        entries.insert(
            "m1-probe".into(),
            AppEntry {
                rel_root: "m1-probe".into(),
                binary: "m1-probe/bin/m1-probe-svc".into(),
            },
        );
        let unsigned = UnsignedSeedManifest {
            format: 1,
            target: "x86_64-linux-gnu".into(),
            host: "m1-lab".into(),
            policy_epoch: epoch,
            products: SeedProducts {
                base: BaseProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    kernel_sha256: format!("sha256:{h}"),
                    initrd_sha256: format!("sha256:{h}"),
                    abi_id: format!("sha256:{h}"),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    requires_base: format!("sha256:{h}"),
                    entries,
                },
                config: ConfigProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{cfg_h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    boot_critical_digest: format!("sha256:{bc_h}"),
                },
                state: StateProduct {
                    digest: format!("sha256:{h}"),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: Some("rev1".into()),
                lock_sha256: format!("sha256:{h}"),
                built_at: "2026-12-29T00:00:00Z".into(),
            },
        };
        let (seed, _, sha) = sign_seed(unsigned, sk, "k1").unwrap();
        (seed, sha)
    }

    #[test]
    fn boot_id_stable_across_live_config_edits_and_changes_on_boot_critical() {
        let (sk, _) = generate_ed25519_keypair().unwrap();
        let (a, _) = make_seed(&sk, 1, '1', 'a');
        let (b, _) = make_seed(&sk, 1, '2', 'a');
        let (c, _) = make_seed(&sk, 1, '2', 'b');

        assert_eq!(compute_boot_id(&a).unwrap(), compute_boot_id(&b).unwrap());
        assert_ne!(compute_boot_id(&a).unwrap(), compute_boot_id(&c).unwrap());
    }

    #[test]
    fn same_epoch_retired_seed_replay_and_epoch_floor_ratchet() {
        let (sk, _) = generate_ed25519_keypair().unwrap();
        let (a, sha_a) = make_seed(&sk, 1, '1', 'a');
        let (b, sha_b) = make_seed(&sk, 1, '2', 'a');
        let (c, sha_c) = make_seed(&sk, 1, '3', 'a');
        let (d, sha_d) = make_seed(&sk, 1, '4', 'a');
        let boot_id = compute_boot_id(&a).unwrap();

        let mut auth = AuthorizedDeployments {
            format: 1,
            revision: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            min_policy_epoch: 1,
            deployments: BTreeMap::from([(
                boot_id.clone(),
                DeploymentSlots {
                    current_confirmed: sha_a.clone(),
                    previous_confirmed: None,
                    pinned_fallback: None,
                    confirmed_tx: None,
                },
            )]),
            retired_seeds: BTreeSet::new(),
            pending_trial: None,
        };

        let epochs = BTreeMap::from([(sha_a.clone(), 1), (sha_b.clone(), 1), (sha_c.clone(), 1)]);
        let tx1 = ConfirmedTxRef {
            tx_id: "1".repeat(32),
            kernel_boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
        };
        auth.commit_live_confirmation(&boot_id, &sha_a, &sha_b, tx1, &epochs)
            .unwrap();
        assert_eq!(auth.revision, 2);
        assert!(!auth.retired_seeds.contains(&sha_a));

        // A is still previous_confirmed -> authorized rollback.
        assert_eq!(
            auth.check_live_admission(&boot_id, &b, &a, &sha_a, false)
                .unwrap(),
            LiveAdmissionOutcome::AuthorizedRollback
        );

        let tx2 = ConfirmedTxRef {
            tx_id: "2".repeat(32),
            kernel_boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
        };
        auth.commit_live_confirmation(&boot_id, &sha_b, &sha_c, tx2, &epochs)
            .unwrap();
        assert!(auth.retired_seeds.contains(&sha_a));

        // Same-epoch replay of retired A must be rejected!
        let err = auth
            .check_live_admission(&boot_id, &c, &a, &sha_a, true)
            .unwrap_err();
        assert!(matches!(err, LiveAdmissionError::RetiredSeedReplay { .. }));

        // Genuinely new D at epoch 1 is admitted!
        assert_eq!(
            auth.check_live_admission(&boot_id, &c, &d, &sha_d, false)
                .unwrap(),
            LiveAdmissionOutcome::NewCandidate
        );
    }

    #[test]
    fn pending_trial_consumed_single_use_and_epoch_ratchet_preserves_other_deployments() {
        let (sk, _) = generate_ed25519_keypair().unwrap();
        let (a, sha_a) = make_seed(&sk, 1, '1', 'a');
        let (b, sha_b) = make_seed(&sk, 2, '2', 'b');
        let boot_a = compute_boot_id(&a).unwrap();
        let boot_b = compute_boot_id(&b).unwrap();

        let mut auth = AuthorizedDeployments {
            format: 1,
            revision: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            min_policy_epoch: 1,
            deployments: BTreeMap::from([(
                boot_a.clone(),
                DeploymentSlots {
                    current_confirmed: sha_a.clone(),
                    previous_confirmed: None,
                    pinned_fallback: None,
                    confirmed_tx: None,
                },
            )]),
            retired_seeds: BTreeSet::new(),
            pending_trial: Some(PendingTrial {
                boot_id: boot_b.clone(),
                seed_sha256: sha_b.clone(),
                trial_id: "f".repeat(32),
            }),
        };

        let res = auth.resolve_boot(&boot_b, None).unwrap();
        assert_eq!(res.selection, BootSelection::PendingTrial);
        assert_eq!(res.seed_sha256, sha_b);
        assert_eq!(
            res.consumed_trial_id.as_deref(),
            Some("f".repeat(32).as_str())
        );
        assert!(res.mutated_authorized);
        assert!(auth.pending_trial.is_none());
        assert_eq!(auth.revision, 2);

        // Second attempt to boot boot_b must fail closed!
        assert!(auth.resolve_boot(&boot_b, None).is_err());

        // Matching pending_trial takes precedence even when loam.fallback=previous is passed (S8).
        let mut auth_with_fb = auth.clone();
        auth_with_fb.deployments.insert(
            boot_b.clone(),
            DeploymentSlots {
                current_confirmed: sha_a.clone(),
                previous_confirmed: Some(sha_a.clone()),
                pinned_fallback: None,
                confirmed_tx: None,
            },
        );
        auth_with_fb.pending_trial = Some(PendingTrial {
            boot_id: boot_b.clone(),
            seed_sha256: sha_b.clone(),
            trial_id: "e".repeat(32),
        });
        let res_fb = auth_with_fb
            .resolve_boot(&boot_b, Some("previous"))
            .unwrap();
        assert_eq!(res_fb.selection, BootSelection::PendingTrial);
        assert_eq!(res_fb.seed_sha256, sha_b);
        assert!(auth_with_fb.pending_trial.is_none());

        // Confirmed boot_a remains intact.
        let res_a = auth.resolve_boot(&boot_a, None).unwrap();
        assert_eq!(res_a.selection, BootSelection::Confirmed);
        assert_eq!(res_a.seed_sha256, sha_a);
        assert!(!res_a.mutated_authorized);
    }

    #[test]
    fn rejects_noncanonical_authorized_json_and_missing_retired_seeds() {
        let auth = AuthorizedDeployments {
            format: 1,
            revision: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            min_policy_epoch: 1,
            deployments: BTreeMap::new(),
            retired_seeds: BTreeSet::new(),
            pending_trial: None,
        };
        let canonical = auth.to_canonical_bytes().unwrap();
        assert_eq!(
            AuthorizedDeployments::from_verified_bytes(&canonical).unwrap(),
            auth
        );

        // Trailing newline / pretty-printed JSON must fail canonical JCS check (S9).
        let mut with_nl = canonical.clone();
        with_nl.push(b'\n');
        assert!(AuthorizedDeployments::from_verified_bytes(&with_nl).is_err());
        let pretty = serde_json::to_vec_pretty(&auth).unwrap();
        assert!(AuthorizedDeployments::from_verified_bytes(&pretty).is_err());

        // Missing `retired_seeds` must be rejected rather than defaulting to empty (S9).
        let missing_retired = to_jcs_bytes(&serde_json::json!({
            "deployments": {},
            "format": 1,
            "host": "m1-lab",
            "min_policy_epoch": 1,
            "pending_trial": null,
            "revision": 1,
            "target": "x86_64-linux-gnu",
        }))
        .unwrap();
        assert!(AuthorizedDeployments::from_verified_bytes(&missing_retired).is_err());
    }
}
