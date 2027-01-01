//! `loam-boot trial <boot_id>` (`M3_SPEC.md` §6.4):
//!
//! Strict `store.lock (1) -> esp.lock (3)` lock order with two-phase atomic
//! trial arming (`Arming` -> ESP `grubenv` writes -> `Armed`), full dual-ESP
//! divergence check (`E_ESP_DIVERGENCE`), `BootBlocker` check (`E_BOOT_BLOCKED`),
//! `boot-failed.json` anti-loop check (`E_BOOT_PREVIOUSLY_FAILED`), active
//! live-switch exclusion (`E_LIVE_SWITCH_ACTIVE`), bidirectional `I7`
//! (`E_MIGRATION_REQUIRED`), and full `I9` verification.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments, SEEDS_REL_DIR,
    compute_boot_id,
};
use loam_core::boot_trial::{
    BOOT_FAILED_REL_PATH, BootFailedLog, RUN_LOAM_ROOT, SWITCH_TX_DIR, acquire_esp_lock,
    acquire_shared_switch_lock, acquire_store_lock, is_live_switch_active,
    read_verified_boot_settled,
};
use loam_core::durable::{
    BoundedFlock, random_tx_id, read_confined_file_checked, read_confined_root_owned_file_under,
    write_atomic_durable_under,
};
use loam_core::grubenv::{GrubEnv, write_grubenv_atomic};
use loam_core::manifests::{BootMode, BootSelection};
use loam_core::seed::{AuthPolicy, SeedManifest, strip_digest_prefix, verify_seed};

use crate::bundle::verify_existing_repo_image_closure;
use crate::esp::{
    NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation, detect_mounted_esps,
    force_reboot_now, load_disk_layout,
};
use crate::i7::verify_bidirectional_i7_for_candidate;
use crate::i9::{
    open_verified_repo_bounded, verify_mounted_esps_rescue_for_i9,
    verify_pool_i9_for_candidate_with_repo,
};
use crate::probes::{
    check_boot_blockers_inactive, read_authenticated_boot_inventory_from,
    verify_current_product_mounts,
};
use crate::settle::{LOCK_TIMEOUT, TrustAnchor, load_trust_anchor};

#[derive(Debug, Clone)]
pub struct TrialOptions {
    pub boot_id: String,
    pub expected_seed_sha256: Option<String>,
    pub force: bool,
    pub retry_failed: bool,
    pub allow_degraded_esp: bool,
    pub no_reboot: bool,
    pub json_mode: bool,
}

pub fn run_trial(opts: &TrialOptions) -> Result<()> {
    let anchor = load_trust_anchor()?;
    let boot_identity = anchor
        .boot_identity
        .as_ref()
        .context("loam-boot trial requires trusted /run/loam/trust/boot-identity.json")?;
    let persist_root = Path::new(
        anchor
            .boot_ctx
            .persist_root
            .as_deref()
            .context("loam-boot trial requires persist_root")?,
    );
    verify_active_confirmed_boot_for_trial(&anchor)?;
    let cand_boot_id_hex = strip_digest_prefix(&opts.boot_id, "sha256:")
        .with_context(|| format!("invalid target boot_id '{}'", opts.boot_id))?
        .to_string();

    // Strict §7.2 global lock order: store.lock (1) -> esp.lock (3).
    let store_lock = acquire_store_lock(LOCK_TIMEOUT)?;
    let esp_lock = acquire_esp_lock(LOCK_TIMEOUT)?;

    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let auth_snapshot = AuthorizedDeployments::from_verified_bytes(&auth_raw)?;
    let rev0 = auth_snapshot.revision;

    let (cand_seed_sha256, cand_seed) =
        validate_trial_target_and_seed(opts, &anchor, persist_root, &auth_snapshot)?;
    let layout = load_disk_layout(persist_root)?;
    run_trial_prechecks(
        opts,
        &anchor,
        boot_identity,
        persist_root,
        &auth_snapshot,
        &layout,
        &cand_seed,
    )?;

    // Phase 1: Commit non-consumable `TrialPhase::Arming` under switch.lock -> authorized.lock.
    let trial_id = random_tx_id()?;
    let rev1 = commit_trial_phase1_arming(
        opts,
        &anchor,
        persist_root,
        rev0,
        &trial_id,
        &opts.boot_id,
        &cand_seed_sha256,
    )?;

    // Phase 2: Under held esp.lock, atomically write `next_entry` to ALL required ESPs.
    let entry_id = format!("loam-boot-{cand_boot_id_hex}");
    let armed_esps = write_trial_next_entry_to_esps(&layout, &entry_id, opts.allow_degraded_esp)?;

    // Phase 3: Promote `Arming -> Armed` ONLY AFTER all required ESP updates succeeded.
    let rev2 = commit_trial_phase3_armed(&anchor.live_kboot, persist_root, &trial_id, rev1)?;
    drop(esp_lock);
    drop(store_lock);

    emit_trial_output(
        opts,
        &trial_id,
        &cand_seed_sha256,
        &entry_id,
        &armed_esps,
        rev2,
    );
    if !opts.no_reboot {
        let status = Command::new("/usr/bin/systemctl")
            .args(["--no-block", "reboot"])
            .status();
        if !status.is_ok_and(|s| s.success()) {
            force_reboot_now();
        }
    }
    Ok(())
}

fn validate_trial_target_and_seed(
    opts: &TrialOptions,
    anchor: &TrustAnchor,
    persist_root: &Path,
    auth_snapshot: &AuthorizedDeployments,
) -> Result<(String, SeedManifest)> {
    ensure!(
        anchor.boot_ctx.boot_id == auth_snapshot.active_boot_id,
        "cannot arm trial from non-active fallback boot '{}' (active is '{}')",
        anchor.boot_ctx.boot_id,
        auth_snapshot.active_boot_id
    );
    ensure!(
        opts.boot_id != auth_snapshot.active_boot_id,
        "E_USE_LIVE_SWITCH: target boot_id '{}' matches active_boot_id",
        opts.boot_id
    );
    ensure!(
        !auth_snapshot.deployments.contains_key(&opts.boot_id),
        "E_BOOT_ID_ALREADY_RETAINED: target boot_id '{}' is already a retained deployment",
        opts.boot_id
    );
    ensure!(
        auth_snapshot.trial.is_none(),
        "cannot arm trial while an existing trial record is active"
    );
    let staged = auth_snapshot
        .staged_boots
        .get(&opts.boot_id)
        .with_context(|| {
            format!(
                "boot_id '{}' is not staged in authorized.json",
                opts.boot_id
            )
        })?;
    if let Some(req_seed) = opts.expected_seed_sha256.as_deref() {
        ensure!(
            staged.seed_sha256 == req_seed,
            "staged seed '{}' != requested --seed '{req_seed}'",
            staged.seed_sha256
        );
    }
    let seed = authenticate_staged_seed(
        anchor,
        persist_root,
        auth_snapshot,
        &opts.boot_id,
        &staged.seed_sha256,
    )?;
    Ok((staged.seed_sha256.clone(), seed))
}

#[allow(clippy::too_many_arguments)]
fn run_trial_prechecks(
    opts: &TrialOptions,
    anchor: &TrustAnchor,
    boot_identity: &loam_core::disk::BootIdentity,
    persist_root: &Path,
    auth_snapshot: &AuthorizedDeployments,
    layout: &loam_core::disk::DiskLayout,
    cand_seed: &SeedManifest,
) -> Result<()> {
    let canonical_esp = build_canonical_esp_expectation(
        persist_root,
        auth_snapshot,
        boot_identity,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    let esp_audit = audit_mounted_esps(layout, &canonical_esp, &NextEntryExpectation::Empty)?;
    if esp_audit.esp_degraded && !opts.allow_degraded_esp {
        bail!(
            "E_ESP_DEGRADED: missing ESP mountpoints {:?} (pass --allow-degraded-esp to arm on surviving ESP only)",
            esp_audit.missing_esps
        );
    }
    if esp_audit.esp_divergent {
        bail!(
            "E_ESP_DIVERGENCE: mounted ESPs diverge from canonical payloads: {:?}",
            esp_audit.divergence_reasons
        );
    }

    if !opts.force {
        let active_slot = auth_snapshot
            .deployments
            .get(&auth_snapshot.active_boot_id)
            .context("authorized.json missing active deployment slot")?;
        let verified_mounts = verify_current_product_mounts(
            anchor,
            auth_snapshot.min_policy_epoch,
            &active_slot.current_confirmed,
        )?;
        let boot_inv = read_authenticated_boot_inventory_from(&verified_mounts.config_mount)?;
        check_boot_blockers_inactive(&boot_inv)?;
    }

    if !opts.retry_failed
        && let Some(raw) =
            read_confined_file_checked(persist_root, Path::new(BOOT_FAILED_REL_PATH), true, true)?
    {
        let log: BootFailedLog = serde_json::from_slice(&raw)
            .context("parsing /persist/var/lib/loam/boot-failed.json")?;
        if log.has_failed_boot_id(&opts.boot_id) {
            bail!(
                "E_BOOT_PREVIOUSLY_FAILED: boot_id '{}' previously failed trial boot (pass --retry-failed to override)",
                opts.boot_id
            );
        }
    }

    let repo =
        open_verified_repo_bounded(Path::new(&anchor.boot_ctx.store_repo_path), LOCK_TIMEOUT)?;
    for (label, digest) in [
        ("base", cand_seed.products.base.erofs_verity_digest.as_str()),
        ("apps", cand_seed.products.apps.erofs_verity_digest.as_str()),
        (
            "config",
            cand_seed.products.config.erofs_verity_digest.as_str(),
        ),
    ] {
        verify_existing_repo_image_closure(&repo, digest)
            .with_context(|| format!("verifying staged candidate {label} product in store"))?;
    }
    let verified_i9 = verify_pool_i9_for_candidate_with_repo(
        persist_root,
        boot_identity,
        auth_snapshot,
        &anchor.boot_ctx.base_erofs_verity_digest,
        &cand_seed.products.base.erofs_verity_digest,
        &repo,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    verify_mounted_esps_rescue_for_i9(
        layout,
        &verified_i9.rescue_manifest,
        &verified_i9.rescue_manifest_bytes,
    )?;
    verify_bidirectional_i7_for_candidate(
        persist_root,
        auth_snapshot,
        cand_seed,
        &repo,
        &anchor.pubkey,
        &anchor.expectation,
    )?;
    Ok(())
}

fn write_trial_next_entry_to_esps(
    layout: &loam_core::disk::DiskLayout,
    entry_id: &str,
    allow_degraded_esp: bool,
) -> Result<Vec<String>> {
    let mut env = GrubEnv::new();
    env.set_next_entry(entry_id)?;
    let (mounted_esps, missing_esps) = detect_mounted_esps(layout)?;
    ensure!(
        !mounted_esps.is_empty(),
        "no ESP mountpoints currently mounted for trial arming"
    );
    ensure!(
        missing_esps.is_empty() || allow_degraded_esp,
        "E_ESP_DEGRADED: missing ESP mountpoints {missing_esps:?} during Phase 2"
    );
    for esp_mp in &mounted_esps {
        write_grubenv_atomic(Path::new(esp_mp), Path::new("grub/grubenv"), &env)
            .with_context(|| format!("writing trial next_entry to {esp_mp}/grub/grubenv"))?;
    }
    rustix::fs::sync();
    Ok(mounted_esps)
}

fn emit_trial_output(
    opts: &TrialOptions,
    trial_id: &str,
    cand_seed_sha256: &str,
    entry_id: &str,
    armed_esps: &[String],
    rev2: u64,
) {
    if opts.json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": "armed_trial",
                "trial_id": trial_id,
                "boot_id": opts.boot_id,
                "seed_sha256": cand_seed_sha256,
                "next_entry": entry_id,
                "armed_esps": armed_esps,
                "authorized_revision": rev2,
                "rebooting": !opts.no_reboot,
            })
        );
    } else {
        println!(
            "armed trial_id={trial_id} boot_id={} next_entry={entry_id} esps={} rev={rev2}",
            opts.boot_id,
            armed_esps.join(",")
        );
    }
}

fn verify_active_confirmed_boot_for_trial(anchor: &TrustAnchor) -> Result<()> {
    ensure!(
        anchor.boot_ctx.boot_mode == BootMode::Boot,
        "loam-boot trial requires production loam.boot mode"
    );
    match anchor.boot_ctx.boot_selection {
        BootSelection::Confirmed => Ok(()),
        BootSelection::PendingTrial => {
            let tid = anchor
                .boot_ctx
                .consumed_trial_id
                .as_deref()
                .context("PendingTrial boot-context missing consumed_trial_id")?;
            read_verified_boot_settled(
                Path::new(RUN_LOAM_ROOT),
                &anchor.live_kboot,
                &anchor.boot_ctx.boot_id,
                &anchor.boot_ctx.booted_seed_sha256,
                tid,
            )
            .context("cannot arm new trial on unsettled PendingTrial boot")?;
            Ok(())
        }
        other => bail!("cannot arm trial from non-confirmed boot selection {other:?}"),
    }
}

fn authenticate_staged_seed(
    anchor: &TrustAnchor,
    persist_root: &Path,
    authorized: &AuthorizedDeployments,
    expected_boot_id: &str,
    seed_sha256: &str,
) -> Result<SeedManifest> {
    ensure!(
        !authorized.retired_seeds.contains(seed_sha256),
        "staged seed '{seed_sha256}' is retired"
    );
    let seed_rel = Path::new(SEEDS_REL_DIR).join(format!("{seed_sha256}.json"));
    let seed_bytes = read_confined_root_owned_file_under(persist_root, &seed_rel)
        .with_context(|| format!("reading persisted staged seed {seed_sha256}"))?;
    let policy = AuthPolicy {
        format: 1,
        min_policy_epoch: authorized.min_policy_epoch,
        authorized_seeds: Some(vec![seed_sha256.to_string()]),
    };
    let seed = verify_seed(
        &seed_bytes,
        seed_sha256,
        &anchor.pubkey,
        &anchor.expectation,
        Some(&policy),
    )
    .map_err(|e| anyhow::anyhow!("authenticating persisted staged seed {seed_sha256}: {e}"))?;
    let computed = compute_boot_id(&seed)?;
    ensure!(
        computed == expected_boot_id,
        "staged seed {seed_sha256} computes boot_id '{computed}' != '{expected_boot_id}'"
    );
    Ok(seed)
}

#[allow(clippy::too_many_arguments)]
fn commit_trial_phase1_arming(
    opts: &TrialOptions,
    anchor: &TrustAnchor,
    persist_root: &Path,
    rev0: u64,
    trial_id: &str,
    boot_id: &str,
    seed_sha256: &str,
) -> Result<u64> {
    let _sw = acquire_shared_switch_lock(LOCK_TIMEOUT)?;
    ensure!(
        !is_live_switch_active(Path::new(SWITCH_TX_DIR), &anchor.live_kboot, true)?,
        "E_LIVE_SWITCH_ACTIVE: cannot arm trial while a live switch transaction is active"
    );
    let _al = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for Phase 1 Arming: {e}"))?;

    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;
    ensure!(
        authorized.revision == rev0,
        "E_CONCURRENT_REVISION_CHANGE: authorized.json revision drifted from {rev0} to {} before Phase 1 Arming",
        authorized.revision
    );
    if !opts.force {
        // S8: Re-verify under switch.lock -> authorized.lock that /run/loam/current
        // still points to active deployment's current_confirmed generation and
        // its verified BootBlocker inventory remains inactive before arming.
        let active_slot = authorized
            .deployments
            .get(&authorized.active_boot_id)
            .context("authorized.json missing active deployment slot before arming")?;
        let verified_mounts = verify_current_product_mounts(
            anchor,
            authorized.min_policy_epoch,
            &active_slot.current_confirmed,
        )?;
        let boot_inv = read_authenticated_boot_inventory_from(&verified_mounts.config_mount)?;
        check_boot_blockers_inactive(&boot_inv)?;
    }
    let _ = authenticate_staged_seed(anchor, persist_root, &authorized, boot_id, seed_sha256)?;
    authorized.begin_trial_arming(
        trial_id.to_string(),
        boot_id.to_string(),
        seed_sha256.to_string(),
    )?;
    write_atomic_durable_under(
        persist_root,
        Path::new(AUTHORIZED_REL_PATH),
        &authorized.to_canonical_bytes()?,
        0o644,
    )?;
    Ok(authorized.revision)
}

fn commit_trial_phase3_armed(
    live_kboot: &str,
    persist_root: &Path,
    trial_id: &str,
    expected_rev1: u64,
) -> Result<u64> {
    let _sw = acquire_shared_switch_lock(LOCK_TIMEOUT)?;
    ensure!(
        !is_live_switch_active(Path::new(SWITCH_TX_DIR), live_kboot, true)?,
        "E_LIVE_SWITCH_ACTIVE: live switch became active before Phase 3 Armed promotion"
    );
    let _al = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| anyhow::anyhow!("acquiring authorized.lock for Phase 3 Armed: {e}"))?;

    let raw = read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&raw)?;
    authorized.promote_trial_to_armed(trial_id, expected_rev1)?;
    write_atomic_durable_under(
        persist_root,
        Path::new(AUTHORIZED_REL_PATH),
        &authorized.to_canonical_bytes()?,
        0o644,
    )?;
    Ok(authorized.revision)
}
