//! Boot deployment identity (`boot_id`) derivation and durable
//! `/persist/var/lib/loam/deployments/authorized.json` (`format = 2`) policy
//! management (`CANON.md` §3, `M2_SPEC.md` §3, `M3_SPEC.md` §6.1).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::durable::validate_uuid;
use crate::jcs::{reject_duplicate_json_keys, to_jcs_bytes};
use crate::manifests::BootSelection;
use crate::seed::{SeedManifest, sha256_hex, strip_digest_prefix};

pub const AUTHORIZED_FORMAT: u32 = 2;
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

/// Durable staged boot deployment mapping persisted in `authorized.json`
/// AFTER verified products are synced to `seed-store` and boot payloads are
/// persisted under `/persist/var/lib/loam/boot-payloads/` (`M3_SPEC.md` §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StagedBootEntry {
    pub seed_sha256: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub microcode_sha256: Option<String>,
    pub staged_at_revision: u64,
}

/// Single-file atomic trial boot lifecycle (`M3_SPEC.md` §6.1, `S1`/`S2`/`R3-1`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialPhase {
    /// Non-consumable preparation while writing ESP `grubenv` `next_entry`.
    Arming,
    /// Consumable ONCE by `loam-init` after all required ESP updates succeed.
    Armed,
    /// Atomically consumed by `loam-init` in ONE durable write before `switch_root`.
    Consumed,
    /// Terminal failure committed under lock before reboot or during non-trial boot.
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrialRecord {
    pub trial_id: String,
    pub boot_id: String,
    pub seed_sha256: String,
    pub armed_from_boot_id: String,
    pub phase: TrialPhase,
    pub kernel_boot_id: Option<String>,
}

/// Authoritative root-owned deployment authorization record (`format = 2`) at
/// `/persist/var/lib/loam/deployments/authorized.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedDeployments {
    pub format: u32,
    pub revision: u64,
    pub host: String,
    pub target: String,
    pub min_policy_epoch: u64,
    pub min_rescue_epoch: u64,
    pub active_boot_id: String,
    pub previous_boot_id: Option<String>,
    pub pinned_boot_id: Option<String>,
    pub deployments: BTreeMap<String, DeploymentSlots>,
    pub staged_boots: BTreeMap<String, StagedBootEntry>,
    pub retired_seeds: BTreeSet<String>,
    pub trial: Option<TrialRecord>,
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
    /// Constructs a canonical initial `format = 2` authorization record for a
    /// freshly installed host with one confirmed `active_boot_id`.
    pub fn new_initial(
        host: impl Into<String>,
        target: impl Into<String>,
        boot_id: impl Into<String>,
        seed_sha256: impl Into<String>,
    ) -> Self {
        let boot_id = boot_id.into();
        let seed_sha256 = seed_sha256.into();
        Self {
            format: AUTHORIZED_FORMAT,
            revision: 1,
            host: host.into(),
            target: target.into(),
            min_policy_epoch: 1,
            min_rescue_epoch: 1,
            active_boot_id: boot_id.clone(),
            previous_boot_id: None,
            pinned_boot_id: None,
            deployments: BTreeMap::from([(
                boot_id,
                DeploymentSlots {
                    current_confirmed: seed_sha256,
                    previous_confirmed: None,
                    pinned_fallback: None,
                    confirmed_tx: None,
                },
            )]),
            staged_boots: BTreeMap::new(),
            retired_seeds: BTreeSet::new(),
            trial: None,
        }
    }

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
            "unsupported authorized.json format {} (expected {AUTHORIZED_FORMAT})",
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
        ensure!(
            self.min_policy_epoch >= 1,
            "authorized.json min_policy_epoch must be >= 1"
        );
        ensure!(
            self.min_rescue_epoch >= 1,
            "authorized.json min_rescue_epoch must be >= 1"
        );
        strip_digest_prefix(&self.active_boot_id, "sha256:")
            .context("invalid authorized.active_boot_id")?;
        ensure!(
            self.deployments.contains_key(&self.active_boot_id),
            "authorized.active_boot_id '{}' missing from deployments",
            self.active_boot_id
        );
        if let Some(prev) = &self.previous_boot_id {
            strip_digest_prefix(prev, "sha256:").context("invalid authorized.previous_boot_id")?;
            ensure!(
                prev != &self.active_boot_id,
                "authorized.previous_boot_id must differ from active_boot_id"
            );
            ensure!(
                self.deployments.contains_key(prev),
                "authorized.previous_boot_id '{prev}' missing from deployments"
            );
        }
        if let Some(pinned) = &self.pinned_boot_id {
            strip_digest_prefix(pinned, "sha256:").context("invalid authorized.pinned_boot_id")?;
            ensure!(
                self.deployments.contains_key(pinned),
                "authorized.pinned_boot_id '{pinned}' missing from deployments"
            );
        }
        for (boot_id, slots) in &self.deployments {
            strip_digest_prefix(boot_id, "sha256:")
                .with_context(|| format!("invalid deployment boot_id key '{boot_id}'"))?;
            let is_known_role = boot_id == &self.active_boot_id
                || self.previous_boot_id.as_deref() == Some(boot_id.as_str())
                || self.pinned_boot_id.as_deref() == Some(boot_id.as_str());
            ensure!(
                is_known_role,
                "orphaned deployment boot_id '{boot_id}' not referenced by active/previous/pinned"
            );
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
        for (boot_id, staged) in &self.staged_boots {
            strip_digest_prefix(boot_id, "sha256:")
                .with_context(|| format!("invalid staged_boots boot_id '{boot_id}'"))?;
            ensure!(
                !self.deployments.contains_key(boot_id),
                "staged_boots boot_id '{boot_id}' collides with retained deployment"
            );
            validate_raw_sha256(&staged.seed_sha256, "staged_boots.seed_sha256")?;
            strip_digest_prefix(&staged.kernel_sha256, "sha256:")
                .context("invalid staged_boots.kernel_sha256")?;
            strip_digest_prefix(&staged.initrd_sha256, "sha256:")
                .context("invalid staged_boots.initrd_sha256")?;
            if let Some(uc) = &staged.microcode_sha256 {
                strip_digest_prefix(uc, "sha256:")
                    .context("invalid staged_boots.microcode_sha256")?;
            }
            ensure!(
                staged.staged_at_revision >= 1,
                "staged_boots.staged_at_revision must be >= 1"
            );
        }
        for retired in &self.retired_seeds {
            validate_raw_sha256(retired, "retired_seeds[]")?;
        }
        if let Some(trial) = &self.trial {
            self.validate_trial(trial)?;
        }
        Ok(())
    }

    fn validate_trial(&self, trial: &TrialRecord) -> Result<()> {
        validate_tx_id(&trial.trial_id)?;
        strip_digest_prefix(&trial.boot_id, "sha256:").context("invalid trial.boot_id")?;
        validate_raw_sha256(&trial.seed_sha256, "trial.seed_sha256")?;
        strip_digest_prefix(&trial.armed_from_boot_id, "sha256:")
            .context("invalid trial.armed_from_boot_id")?;
        match &trial.phase {
            TrialPhase::Arming | TrialPhase::Armed => {
                ensure!(
                    !self.deployments.contains_key(&trial.boot_id),
                    "active trial boot_id '{}' collides with retained deployment",
                    trial.boot_id
                );
                ensure!(
                    trial.kernel_boot_id.is_none(),
                    "trial in {:?} phase must not carry kernel_boot_id",
                    trial.phase
                );
            }
            TrialPhase::Consumed => {
                ensure!(
                    !self.deployments.contains_key(&trial.boot_id),
                    "consumed trial boot_id '{}' collides with retained deployment",
                    trial.boot_id
                );
                let kb = trial
                    .kernel_boot_id
                    .as_deref()
                    .context("consumed trial missing kernel_boot_id")?;
                validate_uuid(kb)?;
            }
            TrialPhase::Failed { reason } => {
                ensure!(
                    !reason.trim().is_empty(),
                    "trial failed reason must not be empty"
                );
                if let Some(kb) = &trial.kernel_boot_id {
                    validate_uuid(kb)?;
                }
            }
        }
        Ok(())
    }

    /// Resolves `loam.boot=<boot_id>` (plus optional `loam.fallback=previous|pinned`).
    ///
    /// - Trial-first precedence: if `trial.boot_id == loam_boot`, requires
    ///   `trial.phase == TrialPhase::Armed` and atomically transitions it to
    ///   `TrialPhase::Consumed` with `live_kernel_boot_id` in ONE write (`S2`, `R2-5`).
    ///   Any non-`Armed` trial (`Arming`, `Consumed`, `Failed`) fails closed!
    /// - On ANY non-trial resolution (`Confirmed`, `FallbackPrevious`,
    ///   `FallbackPinned`), immediately transitions any lingering `Arming`,
    ///   `Armed`, or `Consumed` trial to terminal `Failed` BEFORE `switch_root`
    ///   so abandoned trials can never be replayed even if userspace never starts (`R3-1`).
    pub fn resolve_boot(
        &mut self,
        loam_boot: &str,
        fallback: Option<&str>,
        live_kernel_boot_id: &str,
    ) -> Result<BootResolution> {
        strip_digest_prefix(loam_boot, "sha256:")
            .with_context(|| format!("invalid loam.boot='{loam_boot}'"))?;
        validate_uuid(live_kernel_boot_id)?;

        let mut next = self.clone();
        if let Some(trial) = &mut next.trial
            && trial.boot_id == loam_boot
        {
            ensure!(
                fallback.is_none(),
                "loam.fallback is not valid when booting trial boot_id '{loam_boot}'"
            );
            match &trial.phase {
                TrialPhase::Armed => {
                    trial.phase = TrialPhase::Consumed;
                    trial.kernel_boot_id = Some(live_kernel_boot_id.to_string());
                    let seed_sha256 = trial.seed_sha256.clone();
                    let trial_id = trial.trial_id.clone();
                    next.revision = next
                        .revision
                        .checked_add(1)
                        .context("authorized.json revision overflow")?;
                    next.validate()?;
                    *self = next;
                    return Ok(BootResolution {
                        seed_sha256,
                        selection: BootSelection::PendingTrial,
                        consumed_trial_id: Some(trial_id),
                        mutated_authorized: true,
                    });
                }
                other => {
                    bail!("boot_id '{loam_boot}' trial is in non-consumable phase {other:?}");
                }
            }
        }

        let slots = next.deployments.get(loam_boot).with_context(|| {
            format!("boot_id '{loam_boot}' is not authorized in authorized.json")
        })?;

        let (seed_sha256, selection) = match fallback {
            None => {
                let sel = if loam_boot == next.active_boot_id {
                    BootSelection::Confirmed
                } else if next.previous_boot_id.as_deref() == Some(loam_boot) {
                    BootSelection::FallbackPrevious
                } else {
                    BootSelection::FallbackPinned
                };
                (slots.current_confirmed.clone(), sel)
            }
            Some("previous") => {
                let prev = slots.previous_confirmed.clone().with_context(|| {
                    format!("boot_id '{loam_boot}' has no previous_confirmed fallback")
                })?;
                (prev, BootSelection::FallbackPrevious)
            }
            Some("pinned") => {
                let pinned = slots
                    .pinned_fallback
                    .clone()
                    .with_context(|| format!("boot_id '{loam_boot}' has no pinned_fallback"))?;
                (pinned, BootSelection::FallbackPinned)
            }
            Some(other) => bail!("unsupported loam.fallback='{other}' (expected previous|pinned)"),
        };

        let mut mutated_authorized = false;
        if let Some(trial) = &mut next.trial
            && matches!(
                trial.phase,
                TrialPhase::Arming | TrialPhase::Armed | TrialPhase::Consumed
            )
        {
            trial.phase = TrialPhase::Failed {
                reason: "abandoned_trial_on_non_trial_boot".to_string(),
            };
            next.revision = next
                .revision
                .checked_add(1)
                .context("authorized.json revision overflow")?;
            next.validate()?;
            mutated_authorized = true;
        }
        *self = next;

        Ok(BootResolution {
            seed_sha256,
            selection,
            consumed_trial_id: None,
            mutated_authorized,
        })
    }

    /// Records a staged candidate boot deployment (rejecting collisions with
    /// retained deployments, retired Seeds, or active trials).
    pub fn stage_boot(&mut self, boot_id: String, mut entry: StagedBootEntry) -> Result<()> {
        strip_digest_prefix(&boot_id, "sha256:").context("invalid staged boot_id")?;
        ensure!(
            boot_id != self.active_boot_id,
            "E_USE_LIVE_SWITCH: candidate boot_id '{boot_id}' matches active_boot_id"
        );
        ensure!(
            !self.deployments.contains_key(&boot_id),
            "E_BOOT_ID_ALREADY_RETAINED: candidate boot_id '{boot_id}' already exists in retained deployments"
        );
        ensure!(
            !self.retired_seeds.contains(&entry.seed_sha256),
            "retired seed '{}' cannot be staged for trial boot",
            entry.seed_sha256
        );
        ensure!(
            self.trial.is_none(),
            "cannot stage candidate while a trial record is active"
        );
        let mut next = self.clone();
        let next_rev = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        entry.staged_at_revision = next_rev;
        next.staged_boots.insert(boot_id, entry);
        next.revision = next_rev;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Phase 1 of two-phase trial arming (`R3-1`): commits non-consumable
    /// `TrialPhase::Arming` before writing ESP `grubenv`s.
    pub fn begin_trial_arming(
        &mut self,
        trial_id: String,
        boot_id: String,
        seed_sha256: String,
    ) -> Result<()> {
        ensure!(
            self.trial.is_none(),
            "cannot arm trial while an existing trial record is present"
        );
        let staged = self
            .staged_boots
            .get(&boot_id)
            .with_context(|| format!("boot_id '{boot_id}' is not staged in authorized.json"))?;
        ensure!(
            staged.seed_sha256 == seed_sha256,
            "staged seed '{}' != requested '{seed_sha256}'",
            staged.seed_sha256
        );
        ensure!(
            !self.retired_seeds.contains(&seed_sha256),
            "retired seed '{seed_sha256}' cannot be armed for trial boot"
        );
        let mut next = self.clone();
        next.trial = Some(TrialRecord {
            trial_id,
            boot_id,
            seed_sha256,
            armed_from_boot_id: next.active_boot_id.clone(),
            phase: TrialPhase::Arming,
            kernel_boot_id: None,
        });
        next.revision = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Phase 3 of two-phase trial arming (`R3-1`): promotes `Arming -> Armed`
    /// ONLY AFTER all required ESP `grubenv` updates succeeded.
    pub fn promote_trial_to_armed(&mut self, trial_id: &str, expected_revision: u64) -> Result<()> {
        ensure!(
            self.revision == expected_revision,
            "E_CONCURRENT_REVISION_CHANGE: revision {} != expected {expected_revision}",
            self.revision
        );
        let mut next = self.clone();
        let trial = next
            .trial
            .as_mut()
            .context("expected Arming trial record during Armed promotion")?;
        ensure!(
            trial.trial_id == trial_id && trial.phase == TrialPhase::Arming,
            "trial '{}' in phase {:?} cannot promote to Armed",
            trial.trial_id,
            trial.phase
        );
        trial.phase = TrialPhase::Armed;
        next.revision = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Transitions an `Arming`, `Armed`, or `Consumed` trial to terminal
    /// `Failed { reason }` (idempotent if already `Failed`). Returns `true`
    /// if a transition occurred.
    pub fn fail_trial(&mut self, trial_id: &str, reason: String) -> Result<bool> {
        let mut next = self.clone();
        let trial = next
            .trial
            .as_mut()
            .context("no trial record present to mark failed")?;
        ensure!(
            trial.trial_id == trial_id,
            "trial_id mismatch: active '{}' != '{trial_id}'",
            trial.trial_id
        );
        if matches!(trial.phase, TrialPhase::Failed { .. }) {
            return Ok(false);
        }
        trial.phase = TrialPhase::Failed { reason };
        next.revision = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        next.validate()?;
        *self = next;
        Ok(true)
    }

    /// Removes a terminal `Failed` trial record ONLY after failure logging and
    /// ESP `next_entry` clearing completed (`R2-3`).
    pub fn clear_failed_trial(&mut self, trial_id: &str) -> Result<()> {
        let mut next = self.clone();
        let trial = next
            .trial
            .as_ref()
            .context("no trial record present to clear")?;
        ensure!(
            trial.trial_id == trial_id && matches!(trial.phase, TrialPhase::Failed { .. }),
            "refusing to clear trial '{}' in non-Failed phase {:?}",
            trial.trial_id,
            trial.phase
        );
        next.trial = None;
        next.revision = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Single atomic commit point for trial boot promotion (`M3_SPEC.md` §6.1,
    /// `S3`, `R2-7`): rotates `previous_boot_id`, promotes `active_boot_id`,
    /// evicts unreferenced prior fallback into `retired_seeds`, and runs the
    /// conservative `min`-over-`all_authorized_seed_digests()` epoch ratchet.
    /// Returns any evicted `boot_id`s whose payload directories may be GC'd.
    pub fn commit_trial_promotion(
        &mut self,
        trial_id: &str,
        live_kernel_boot_id: &str,
        seed_epochs: &BTreeMap<String, u64>,
    ) -> Result<Vec<String>> {
        validate_tx_id(trial_id)?;
        validate_uuid(live_kernel_boot_id)?;
        let mut next = self.clone();
        let trial = next
            .trial
            .as_ref()
            .context("no active trial record to promote")?;
        ensure!(
            trial.trial_id == trial_id
                && trial.phase == TrialPhase::Consumed
                && trial.kernel_boot_id.as_deref() == Some(live_kernel_boot_id),
            "trial record does not match consumed (trial_id={trial_id}, kboot={live_kernel_boot_id})"
        );
        let cand_boot_id = trial.boot_id.clone();
        let cand_seed_sha = trial.seed_sha256.clone();
        ensure!(
            !next.retired_seeds.contains(&cand_seed_sha),
            "retired seed '{cand_seed_sha}' cannot be promoted via trial boot"
        );

        let old_active = next.active_boot_id.clone();
        let old_prev = next.previous_boot_id.replace(old_active);
        next.active_boot_id = cand_boot_id.clone();
        next.deployments.insert(
            cand_boot_id.clone(),
            DeploymentSlots {
                current_confirmed: cand_seed_sha,
                previous_confirmed: None,
                pinned_fallback: None,
                confirmed_tx: None,
            },
        );
        next.staged_boots.remove(&cand_boot_id);
        next.trial = None;

        let mut evicted_boot_ids = Vec::new();
        if let Some(evict_id) = old_prev {
            let still_kept = evict_id == next.active_boot_id
                || next.previous_boot_id.as_deref() == Some(evict_id.as_str())
                || next.pinned_boot_id.as_deref() == Some(evict_id.as_str());
            if !still_kept && let Some(evicted_slots) = next.deployments.remove(&evict_id) {
                let live_seeds = next.all_authorized_seed_digests();
                for s in evicted_slots.retained_seeds() {
                    if !live_seeds.contains(s) {
                        next.retired_seeds.insert(s.to_string());
                    }
                }
                evicted_boot_ids.push(evict_id);
            }
        }

        next.ratchet_min_policy_epoch(seed_epochs)?;
        next.revision = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        next.validate()?;
        *self = next;
        Ok(evicted_boot_ids)
    }

    /// Returns every retained `(boot_id, slot, seed_sha256)` entry across ALL
    /// confirmed deployments in deterministic `(boot_id, slot)` order.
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

    /// Returns every retained `seed_sha256` across ALL confirmed deployments'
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

    /// Single shared authorization-root enumerator (`R2-7`, `R2-11`) covering
    /// EVERY confirmed deployment slot, EVERY `staged_boots` entry, AND any
    /// `trial` record. Shared by store GC, `rescue-rebuild-store`, and
    /// `min_policy_epoch` ratcheting.
    pub fn all_authorized_seed_digests(&self) -> BTreeSet<String> {
        let mut set = self.all_retained_seed_digests();
        for staged in self.staged_boots.values() {
            set.insert(staged.seed_sha256.clone());
        }
        if let Some(t) = &self.trial {
            set.insert(t.seed_sha256.clone());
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
    /// ratcheting `min_policy_epoch` conservatively across ALL authorized Seeds.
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

        let mut next = self.clone();
        let evicted_prev = {
            let slots = next.deployments.get_mut(boot_id).with_context(|| {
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

        next.retired_seeds.remove(cand_sha);
        if let Some(evicted) = evicted_prev
            && !next.all_authorized_seed_digests().contains(&evicted)
        {
            next.retired_seeds.insert(evicted);
        }

        next.ratchet_min_policy_epoch(seed_epochs)?;
        next.revision = next
            .revision
            .checked_add(1)
            .context("authorized.json revision overflow")?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    fn ratchet_min_policy_epoch(&mut self, seed_epochs: &BTreeMap<String, u64>) -> Result<()> {
        let required_digests = self.all_authorized_seed_digests();
        let mut min_retained_epoch: Option<u64> = None;
        for digest in &required_digests {
            let epoch = *seed_epochs.get(digest).with_context(|| {
                format!("missing policy_epoch for authorized seed '{digest}' during floor ratchet")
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

    const TEST_KBOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";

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

    fn staged_entry_for(seed: &SeedManifest, seed_sha: &str) -> StagedBootEntry {
        StagedBootEntry {
            seed_sha256: seed_sha.to_string(),
            kernel_sha256: seed.products.base.kernel_sha256.clone(),
            initrd_sha256: seed.products.base.initrd_sha256.clone(),
            microcode_sha256: seed.products.base.microcode_sha256.clone(),
            staged_at_revision: 1,
        }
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

        let mut auth =
            AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &boot_id, &sha_a);
        let epochs = BTreeMap::from([(sha_a.clone(), 1), (sha_b.clone(), 1), (sha_c.clone(), 1)]);
        let tx1 = ConfirmedTxRef {
            tx_id: "1".repeat(32),
            kernel_boot_id: TEST_KBOOT.into(),
        };
        auth.commit_live_confirmation(&boot_id, &sha_a, &sha_b, tx1, &epochs)
            .unwrap();
        assert_eq!(auth.revision, 2);
        assert!(!auth.retired_seeds.contains(&sha_a));

        assert_eq!(
            auth.check_live_admission(&boot_id, &b, &a, &sha_a, false)
                .unwrap(),
            LiveAdmissionOutcome::AuthorizedRollback
        );

        let tx2 = ConfirmedTxRef {
            tx_id: "2".repeat(32),
            kernel_boot_id: TEST_KBOOT.into(),
        };
        auth.commit_live_confirmation(&boot_id, &sha_b, &sha_c, tx2, &epochs)
            .unwrap();
        assert!(auth.retired_seeds.contains(&sha_a));

        let err = auth
            .check_live_admission(&boot_id, &c, &a, &sha_a, true)
            .unwrap_err();
        assert!(matches!(err, LiveAdmissionError::RetiredSeedReplay { .. }));

        assert_eq!(
            auth.check_live_admission(&boot_id, &c, &d, &sha_d, false)
                .unwrap(),
            LiveAdmissionOutcome::NewCandidate
        );
    }

    #[test]
    fn two_phase_arming_single_use_consumption_and_non_trial_invalidation() {
        let (sk, _) = generate_ed25519_keypair().unwrap();
        let (a, sha_a) = make_seed(&sk, 1, '1', 'a');
        let (b, sha_b) = make_seed(&sk, 2, '2', 'b');
        let boot_a = compute_boot_id(&a).unwrap();
        let boot_b = compute_boot_id(&b).unwrap();

        let mut auth =
            AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &boot_a, &sha_a);
        auth.stage_boot(boot_b.clone(), staged_entry_for(&b, &sha_b))
            .unwrap();
        let tid = "f".repeat(32);
        auth.begin_trial_arming(tid.clone(), boot_b.clone(), sha_b.clone())
            .unwrap();

        // Non-consumable Arming phase MUST be rejected by loam-init (R3-1)!
        assert!(auth.resolve_boot(&boot_b, None, TEST_KBOOT).is_err());

        let rev_arming = auth.revision;
        auth.promote_trial_to_armed(&tid, rev_arming).unwrap();

        // First boot of Armed trial transitions atomically Armed -> Consumed.
        let res = auth.resolve_boot(&boot_b, None, TEST_KBOOT).unwrap();
        assert_eq!(res.selection, BootSelection::PendingTrial);
        assert_eq!(res.seed_sha256, sha_b);
        assert_eq!(res.consumed_trial_id.as_deref(), Some(tid.as_str()));
        assert!(res.mutated_authorized);
        assert_eq!(auth.trial.as_ref().unwrap().phase, TrialPhase::Consumed);
        assert_eq!(
            auth.trial.as_ref().unwrap().kernel_boot_id.as_deref(),
            Some(TEST_KBOOT)
        );

        // Second attempt to boot boot_b must fail closed!
        assert!(auth.resolve_boot(&boot_b, None, TEST_KBOOT).is_err());

        // Booting confirmed boot_a immediately invalidates Consumed -> Failed BEFORE switch_root (R3-1)!
        let res_a = auth.resolve_boot(&boot_a, None, TEST_KBOOT).unwrap();
        assert_eq!(res_a.selection, BootSelection::Confirmed);
        assert!(res_a.mutated_authorized);
        assert!(matches!(
            auth.trial.as_ref().unwrap().phase,
            TrialPhase::Failed { .. }
        ));

        // Clearing terminal Failed trial restores clean state.
        auth.clear_failed_trial(&tid).unwrap();
        assert!(auth.trial.is_none());
    }

    #[test]
    fn promotion_epoch_1_to_2_conservative_ratchet_fallback_and_eviction() {
        let (sk, _) = generate_ed25519_keypair().unwrap();
        let (a, sha_a) = make_seed(&sk, 1, '1', 'a');
        let (b, sha_b) = make_seed(&sk, 2, '2', 'b');
        let (c, sha_c) = make_seed(&sk, 2, '3', 'c');
        let boot_a = compute_boot_id(&a).unwrap();
        let boot_b = compute_boot_id(&b).unwrap();
        let boot_c = compute_boot_id(&c).unwrap();
        let epochs = BTreeMap::from([(sha_a.clone(), 1), (sha_b.clone(), 2), (sha_c.clone(), 2)]);

        let mut auth =
            AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &boot_a, &sha_a);

        // Stage, arm, consume, and promote epoch-2 boot_b.
        auth.stage_boot(boot_b.clone(), staged_entry_for(&b, &sha_b))
            .unwrap();
        let tid_b = "b".repeat(32);
        auth.begin_trial_arming(tid_b.clone(), boot_b.clone(), sha_b.clone())
            .unwrap();
        let rev = auth.revision;
        auth.promote_trial_to_armed(&tid_b, rev).unwrap();
        auth.resolve_boot(&boot_b, None, TEST_KBOOT).unwrap();
        let evicted = auth
            .commit_trial_promotion(&tid_b, TEST_KBOOT, &epochs)
            .unwrap();
        assert!(evicted.is_empty());
        assert_eq!(auth.active_boot_id, boot_b);
        assert_eq!(auth.previous_boot_id.as_deref(), Some(boot_a.as_str()));
        // Epoch-1 fallback is retained -> min_policy_epoch stays 1 (R2-7)!
        assert_eq!(auth.min_policy_epoch, 1);

        // Booting retained fallback boot_a resolves as FallbackPrevious (S17).
        let fb_res = auth.resolve_boot(&boot_a, None, TEST_KBOOT).unwrap();
        assert_eq!(fb_res.selection, BootSelection::FallbackPrevious);
        assert_eq!(fb_res.seed_sha256, sha_a);

        // Colliding staged boot_id against retained previous_boot_id fails closed (R2-5).
        assert!(
            auth.stage_boot(boot_a.clone(), staged_entry_for(&a, &sha_a))
                .is_err()
        );

        // Promote epoch-2 boot_c -> evicts epoch-1 boot_a -> retires sha_a & ratchets floor to 2!
        auth.stage_boot(boot_c.clone(), staged_entry_for(&c, &sha_c))
            .unwrap();
        let tid_c = "c".repeat(32);
        auth.begin_trial_arming(tid_c.clone(), boot_c.clone(), sha_c.clone())
            .unwrap();
        let rev2 = auth.revision;
        auth.promote_trial_to_armed(&tid_c, rev2).unwrap();
        auth.resolve_boot(&boot_c, None, TEST_KBOOT).unwrap();
        let evicted2 = auth
            .commit_trial_promotion(&tid_c, TEST_KBOOT, &epochs)
            .unwrap();
        assert_eq!(evicted2, vec![boot_a.clone()]);
        assert_eq!(auth.active_boot_id, boot_c);
        assert_eq!(auth.previous_boot_id.as_deref(), Some(boot_b.as_str()));
        assert_eq!(auth.min_policy_epoch, 2);
        assert!(auth.retired_seeds.contains(&sha_a));
        assert!(auth.resolve_boot(&boot_a, None, TEST_KBOOT).is_err());
    }

    #[test]
    fn rejects_noncanonical_authorized_json_and_missing_required_fields() {
        let boot_a = format!("sha256:{}", "a".repeat(64));
        let sha_a = "1".repeat(64);
        let auth =
            AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &boot_a, &sha_a);
        let canonical = auth.to_canonical_bytes().unwrap();
        assert_eq!(
            AuthorizedDeployments::from_verified_bytes(&canonical).unwrap(),
            auth
        );

        let mut with_nl = canonical.clone();
        with_nl.push(b'\n');
        assert!(AuthorizedDeployments::from_verified_bytes(&with_nl).is_err());
        let pretty = serde_json::to_vec_pretty(&auth).unwrap();
        assert!(AuthorizedDeployments::from_verified_bytes(&pretty).is_err());

        let mut missing_val = serde_json::to_value(&auth).unwrap();
        assert!(
            missing_val
                .as_object_mut()
                .unwrap()
                .remove("retired_seeds")
                .is_some()
        );
        let missing_retired = to_jcs_bytes(&missing_val).unwrap();
        assert!(AuthorizedDeployments::from_verified_bytes(&missing_retired).is_err());
    }
}
