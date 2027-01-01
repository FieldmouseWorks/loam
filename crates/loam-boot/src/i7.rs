//! Shared bidirectional `I7` state-contract admission verifier for
//! `loam-boot stage` and `loam-boot trial` (`M3_SPEC.md` §6.4).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::Repository;
use loam_core::boot_auth::{AuthorizedDeployments, RetainedDeploymentSlot, SEEDS_REL_DIR};
use loam_core::boot_trial::RUN_LOAM_ROOT;
use loam_core::durable::{random_tx_id, read_confined_root_owned_file_under};
use loam_core::seed::{
    AuthPolicy, SeedManifest, TrustExpectation, strip_digest_prefix, verify_seed,
};
use loam_core::state_contract::{
    RetainedContractEntry, StateContractSpec, authenticate_state_contracts,
    check_bidirectional_trial_contracts, load_observed_state_schemas,
};
use rustix::fs::CWD;
use rustix::mount::{UnmountFlags, unmount};

/// Computes the exact post-promotion retained fallback slots that survive after
/// promoting a new `candidate` (`commit_trial_promotion` sets
/// `new_previous = old_active` and keeps `old_pinned`, evicting an unpinned
/// `old_previous`).
pub fn post_promotion_fallback_slots(
    authorized: &AuthorizedDeployments,
) -> Vec<RetainedDeploymentSlot> {
    let mut keep_boot_ids = BTreeSet::new();
    keep_boot_ids.insert(authorized.active_boot_id.as_str());
    if let Some(pinned) = authorized.pinned_boot_id.as_deref() {
        keep_boot_ids.insert(pinned);
    }
    authorized
        .all_retained_slots()
        .into_iter()
        .filter(|slot| keep_boot_ids.contains(slot.boot_id.as_str()))
        .collect()
}

/// Evaluates bidirectional `I7` state-contract admission for `cand_seed`
/// against observed `/persist/var/lib/loam/state-schemas.json`, ALL current
/// retained slots, AND ALL post-promotion retained deployments under worst-case
/// post-candidate writes (`M3_SPEC.md` §6.4). Caller must hold `store.lock` and
/// pass a verified `Repository` (`require_verity()` + `Explicit(Enabled)`).
pub fn verify_bidirectional_i7_for_candidate(
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    cand_seed: &SeedManifest,
    repo: &Repository<Sha256HashValue>,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
) -> Result<()> {
    repo.require_verity()?;

    let mut cfg_contracts_cache: BTreeMap<(String, String), BTreeMap<String, StateContractSpec>> =
        BTreeMap::new();
    let cand_contracts = load_authenticated_config_contracts(
        repo,
        &cand_seed.products.config.erofs_verity_digest,
        &cand_seed.products.state.digest,
        &mut cfg_contracts_cache,
    )
    .context("authenticating candidate config state contracts")?;

    let current_slots = authorized.all_retained_slots();
    let post_slots = post_promotion_fallback_slots(authorized);

    let mut by_seed: BTreeMap<String, BTreeMap<String, StateContractSpec>> = BTreeMap::new();
    for slot in &current_slots {
        if by_seed.contains_key(&slot.seed_sha256) {
            continue;
        }
        let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{}.json", slot.seed_sha256));
        let seed_bytes = read_confined_root_owned_file_under(persist_root, &seed_rel)
            .with_context(|| format!("reading retained seed {} for I7", slot.seed_sha256))?;
        let policy = AuthPolicy {
            format: 1,
            min_policy_epoch: authorized.min_policy_epoch,
            authorized_seeds: Some(vec![slot.seed_sha256.clone()]),
        };
        let ret_seed = verify_seed(
            &seed_bytes,
            &slot.seed_sha256,
            pubkey,
            expectation,
            Some(&policy),
        )
        .map_err(|e| anyhow::anyhow!("verifying retained seed {} for I7: {e}", slot.seed_sha256))?;
        let contracts = load_authenticated_config_contracts(
            repo,
            &ret_seed.products.config.erofs_verity_digest,
            &ret_seed.products.state.digest,
            &mut cfg_contracts_cache,
        )
        .with_context(|| {
            format!(
                "authenticating retained seed {} ({}[{}]) state contracts",
                slot.seed_sha256, slot.boot_id, slot.slot
            )
        })?;
        by_seed.insert(slot.seed_sha256.clone(), contracts);
    }

    let mut all_paths: BTreeSet<String> = cand_contracts.keys().cloned().collect();
    for contracts in by_seed.values() {
        all_paths.extend(contracts.keys().cloned());
    }
    let observed = load_observed_state_schemas(persist_root, &all_paths)
        .context("loading observed persistent state schemas for bidirectional I7")?;

    let current_entries: Vec<RetainedContractEntry<'_>> = current_slots
        .iter()
        .filter_map(|slot| {
            by_seed
                .get(&slot.seed_sha256)
                .map(|contracts| RetainedContractEntry {
                    label: format!("retained {}[{}]", slot.boot_id, slot.slot),
                    contracts,
                })
        })
        .collect();
    let post_entries: Vec<RetainedContractEntry<'_>> = post_slots
        .iter()
        .filter_map(|slot| {
            by_seed
                .get(&slot.seed_sha256)
                .map(|contracts| RetainedContractEntry {
                    label: format!("post-promotion fallback {}[{}]", slot.boot_id, slot.slot),
                    contracts,
                })
        })
        .collect();

    let violations = check_bidirectional_trial_contracts(
        &cand_contracts,
        &observed,
        &current_entries,
        &post_entries,
    );
    if !violations.is_empty() {
        bail!("E_MIGRATION_REQUIRED: bidirectional I7 violations: {violations:?}");
    }
    Ok(())
}

fn load_authenticated_config_contracts(
    repo: &Repository<Sha256HashValue>,
    config_verity_digest: &str,
    expected_state_digest: &str,
    cache: &mut BTreeMap<(String, String), BTreeMap<String, StateContractSpec>>,
) -> Result<BTreeMap<String, StateContractSpec>> {
    let key = (
        config_verity_digest.to_string(),
        expected_state_digest.to_string(),
    );
    if let Some(existing) = cache.get(&key) {
        return Ok(existing.clone());
    }

    let hex = strip_digest_prefix(config_verity_digest, "fsverity-sha256:")?;
    let digest = Sha256HashValue::from_hex(hex)
        .map_err(|e| anyhow::anyhow!("invalid config verity digest '{hex}': {e}"))?;

    struct TempMountGuard(PathBuf);
    impl Drop for TempMountGuard {
        fn drop(&mut self) {
            let _ = unmount(&self.0, UnmountFlags::DETACH);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let token = random_tx_id()?;
    let mnt_dir = Path::new(RUN_LOAM_ROOT).join(format!("i7-cfg-{}", &token[..12]));
    fs::create_dir_all(&mnt_dir)?;
    let _guard = TempMountGuard(mnt_dir.clone());

    let mnt_fd = repo
        .mount_digest(&digest, &MountOptions::default())
        .with_context(|| format!("mounting verified config image '{config_verity_digest}'"))?;
    mount_at(mnt_fd, CWD, &mnt_dir)?;

    let accounts_raw = read_confined_root_owned_file_under(&mnt_dir, Path::new("accounts.json"))
        .context("reading accounts.json from verified config")?;
    let contracts_raw =
        read_confined_root_owned_file_under(&mnt_dir, Path::new("state-contracts.json"))
            .context("reading state-contracts.json from verified config")?;
    let parsed =
        authenticate_state_contracts(&accounts_raw, &contracts_raw, expected_state_digest)?;
    cache.insert(key, parsed.clone());
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::boot_auth::DeploymentSlots;

    #[test]
    fn post_promotion_fallback_slots_keeps_active_and_pinned_and_drops_unpinned_previous() {
        let a = format!("sha256:{}", "a".repeat(64));
        let b = format!("sha256:{}", "b".repeat(64));
        let p = format!("sha256:{}", "c".repeat(64));
        let sa = "1".repeat(64);
        let sb = "2".repeat(64);
        let sp = "3".repeat(64);

        let mut auth = AuthorizedDeployments::new_initial("m1-lab", "x86_64-linux-gnu", &a, &sa);
        auth.previous_boot_id = Some(b.clone());
        auth.pinned_boot_id = Some(p.clone());
        auth.deployments.insert(
            b.clone(),
            DeploymentSlots {
                current_confirmed: sb,
                previous_confirmed: None,
                pinned_fallback: None,
                confirmed_tx: None,
            },
        );
        auth.deployments.insert(
            p.clone(),
            DeploymentSlots {
                current_confirmed: sp,
                previous_confirmed: None,
                pinned_fallback: None,
                confirmed_tx: None,
            },
        );
        auth.validate().unwrap();

        let kept: BTreeSet<String> = post_promotion_fallback_slots(&auth)
            .into_iter()
            .map(|s| s.boot_id)
            .collect();
        assert!(kept.contains(&a));
        assert!(kept.contains(&p));
        assert!(!kept.contains(&b));
    }
}
