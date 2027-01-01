//! Strict `loam-boot status` auditing with `esp.lock` serialization,
//! authorization-revision drift retry, complete `I9` verification, and
//! required M3 context enforcement (`M3_SPEC.md` §6.4).

use std::path::Path;

use anyhow::Result;
use loam_core::boot_auth::{AUTHORIZED_REL_PATH, AuthorizedDeployments, TrialPhase};
use loam_core::boot_trial::{RUN_LOAM_ROOT, acquire_esp_lock, read_verified_boot_settled};
use loam_core::disk::BootIdentity;
use loam_core::durable::read_confined_root_owned_file_under;
use loam_core::manifests::{BootContext, BootMode, BootSelection};
use loam_core::seed::strip_digest_prefix;
use serde::Serialize;

use crate::esp::{
    EspAuditSummary, NextEntryExpectation, audit_mounted_esps, build_canonical_esp_expectation,
    load_disk_layout,
};
use crate::i9::{
    VerifiedPoolAndRescue, verify_mounted_esps_rescue_for_i9, verify_pool_i9_base_and_persist,
};
use crate::settle::{
    LOCK_TIMEOUT, TrustAnchor, load_trust_anchor, verify_active_hardware_watchdog,
};

const MAX_STATUS_RETRIES: usize = 3;

#[derive(Debug, Serialize)]
struct StatusReport {
    ok: bool,
    boot_mode: BootMode,
    boot_selection: BootSelection,
    boot_id: String,
    kernel_boot_id: String,
    booted_seed_sha256: String,
    boot_settled: bool,
    booted_non_active_fallback: bool,
    active_boot_id: Option<String>,
    authorized_revision: Option<u64>,
    pool_health: Option<String>,
    watchdog_active: Option<bool>,
    esp_audit: Option<EspAuditSummary>,
    errors: Vec<String>,
}

#[derive(Default)]
struct PersistStatusAudit {
    active_boot_id: Option<String>,
    authorized_revision: Option<u64>,
    booted_non_active_fallback: bool,
    pool_health: Option<String>,
    esp_audit: Option<EspAuditSummary>,
}

fn is_m3_zfs_boot(boot_ctx: &BootContext) -> bool {
    boot_ctx.boot_mode == BootMode::Boot && boot_ctx.store_rw_repo_path.is_some()
}

fn validate_m3_required_status_context(
    boot_ctx: &BootContext,
    boot_identity: Option<&BootIdentity>,
    errors: &mut Vec<String>,
) {
    if !is_m3_zfs_boot(boot_ctx) {
        return;
    }
    if boot_ctx.persist_root.is_none() {
        errors.push("M3 ZFS boot missing persist_root in boot-context.json".to_string());
    }
    if boot_identity.is_none() {
        errors.push("M3 ZFS boot missing trusted /run/loam/trust/boot-identity.json".to_string());
    }
    if boot_ctx.watchdog.is_none() {
        errors.push("M3 ZFS boot missing active watchdog context in boot-context.json".to_string());
    }
}

fn expected_next_entry_for_status(auth: &AuthorizedDeployments) -> Result<NextEntryExpectation> {
    if let Some(trial) = &auth.trial
        && matches!(
            trial.phase,
            TrialPhase::Arming | TrialPhase::Armed | TrialPhase::Consumed
        )
    {
        let hex = strip_digest_prefix(&trial.boot_id, "sha256:")?;
        return Ok(NextEntryExpectation::EmptyOrMatching(format!(
            "loam-boot-{hex}"
        )));
    }
    Ok(NextEntryExpectation::Empty)
}

fn audit_persist_status(
    anchor: &TrustAnchor,
    persist_root: &Path,
    errors: &mut Vec<String>,
) -> PersistStatusAudit {
    let mut out = PersistStatusAudit::default();
    let Some(id) = anchor.boot_identity.as_ref() else {
        if let Ok(raw) =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
            && let Ok(auth) = AuthorizedDeployments::from_verified_bytes(&raw)
        {
            out.active_boot_id = Some(auth.active_boot_id);
            out.authorized_revision = Some(auth.revision);
        }
        return out;
    };

    for _attempt in 0..MAX_STATUS_RETRIES {
        out = PersistStatusAudit::default();
        let mut attempt_errors = Vec::new();
        let auth =
            match read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
                .and_then(|raw| AuthorizedDeployments::from_verified_bytes(&raw))
            {
                Ok(auth) => auth,
                Err(e) => {
                    errors.push(format!("authorized.json verification failed: {e:#}"));
                    return out;
                }
            };
        let rev0 = auth.revision;
        out.booted_non_active_fallback = auth.active_boot_id != anchor.boot_ctx.boot_id
            && matches!(
                anchor.boot_ctx.boot_selection,
                BootSelection::FallbackPrevious | BootSelection::FallbackPinned
            );
        out.active_boot_id = Some(auth.active_boot_id.clone());
        out.authorized_revision = Some(rev0);

        let verified_i9 = match verify_pool_i9_base_and_persist(
            persist_root,
            id,
            &auth,
            &anchor.boot_ctx.base_erofs_verity_digest,
            &anchor.boot_ctx.store_repo_path,
            &anchor.pubkey,
            &anchor.expectation,
            LOCK_TIMEOUT,
        ) {
            Ok(v) => {
                out.pool_health = Some(v.pool_health.clone());
                Some(v)
            }
            Err(e) => {
                attempt_errors.push(format!("pool I9 verification failed: {e:#}"));
                None
            }
        };

        let _esp_lock = match acquire_esp_lock(LOCK_TIMEOUT) {
            Ok(g) => g,
            Err(e) => {
                attempt_errors.push(format!("acquiring esp.lock failed: {e:#}"));
                errors.extend(attempt_errors);
                return out;
            }
        };

        // Revalidate authorized.json revision after acquiring esp.lock so a
        // concurrent promotion or reconciliation never produces stale ESP audit
        // divergence (`R2-3`).
        let auth_locked =
            match read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
                .and_then(|raw| AuthorizedDeployments::from_verified_bytes(&raw))
            {
                Ok(a) => a,
                Err(e) => {
                    attempt_errors.push(format!("authorized.json verification failed: {e:#}"));
                    errors.extend(attempt_errors);
                    return out;
                }
            };
        if auth_locked.revision != rev0 {
            continue;
        }

        audit_esp_under_held_lock(
            anchor,
            persist_root,
            id,
            &auth_locked,
            verified_i9.as_ref(),
            &mut out,
            &mut attempt_errors,
        );

        if let Ok(raw_after) =
            read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH))
            && let Ok(auth_after) = AuthorizedDeployments::from_verified_bytes(&raw_after)
            && auth_after.revision != rev0
        {
            continue;
        }

        errors.extend(attempt_errors);
        return out;
    }

    errors.push("authorized.json revision drifted across maximum status audit retries".to_string());
    out
}

fn audit_esp_under_held_lock(
    anchor: &TrustAnchor,
    persist_root: &Path,
    id: &BootIdentity,
    auth: &AuthorizedDeployments,
    verified_i9: Option<&VerifiedPoolAndRescue>,
    out: &mut PersistStatusAudit,
    errors: &mut Vec<String>,
) {
    let layout = match load_disk_layout(persist_root) {
        Ok(l) => l,
        Err(e) => {
            errors.push(format!("disk-layout verification failed: {e:#}"));
            return;
        }
    };
    if let Some(v) = verified_i9
        && let Err(e) =
            verify_mounted_esps_rescue_for_i9(&layout, &v.rescue_manifest, &v.rescue_manifest_bytes)
    {
        errors.push(format!("ESP rescue I9 verification failed: {e:#}"));
    }
    match (
        build_canonical_esp_expectation(
            persist_root,
            auth,
            id,
            &anchor.pubkey,
            &anchor.expectation,
        ),
        expected_next_entry_for_status(auth),
    ) {
        (Ok(exp), Ok(next_exp)) => match audit_mounted_esps(&layout, &exp, &next_exp) {
            Ok(audit) => out.esp_audit = Some(audit),
            Err(e) => errors.push(format!("ESP audit failed: {e:#}")),
        },
        (Err(e), _) => errors.push(format!("canonical ESP expectation failed: {e:#}")),
        (_, Err(e)) => errors.push(format!("trial entry expectation failed: {e:#}")),
    }
}

pub fn run_status(json_mode: bool) -> Result<bool> {
    let anchor = load_trust_anchor()?;
    let boot_settled = anchor
        .boot_ctx
        .consumed_trial_id
        .as_deref()
        .is_some_and(|tid| {
            read_verified_boot_settled(
                Path::new(RUN_LOAM_ROOT),
                &anchor.live_kboot,
                &anchor.boot_ctx.boot_id,
                &anchor.boot_ctx.booted_seed_sha256,
                tid,
            )
            .is_ok()
        });

    let mut errors = Vec::new();
    validate_m3_required_status_context(
        &anchor.boot_ctx,
        anchor.boot_identity.as_ref(),
        &mut errors,
    );
    let persist = match anchor.boot_ctx.persist_root.as_deref() {
        Some(persist_str) => audit_persist_status(&anchor, Path::new(persist_str), &mut errors),
        None => PersistStatusAudit::default(),
    };

    let watchdog_active =
        anchor
            .boot_ctx
            .watchdog
            .as_ref()
            .map(|w| match verify_active_hardware_watchdog(w) {
                Ok(()) => true,
                Err(e) => {
                    errors.push(format!("watchdog verification failed: {e:#}"));
                    false
                }
            });

    let ok = errors.is_empty()
        && watchdog_active != Some(false)
        && !persist.esp_audit.as_ref().is_some_and(|a| a.esp_divergent);

    let report = StatusReport {
        ok,
        boot_mode: anchor.boot_ctx.boot_mode,
        boot_selection: anchor.boot_ctx.boot_selection,
        boot_id: anchor.boot_ctx.boot_id,
        kernel_boot_id: anchor.live_kboot,
        booted_seed_sha256: anchor.boot_ctx.booted_seed_sha256,
        boot_settled,
        booted_non_active_fallback: persist.booted_non_active_fallback,
        active_boot_id: persist.active_boot_id,
        authorized_revision: persist.authorized_revision,
        pool_health: persist.pool_health,
        watchdog_active,
        esp_audit: persist.esp_audit,
        errors,
    };

    if json_mode {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "ok={} boot_id={} selection={:?} active={:?} pool={:?} watchdog={:?} errors={}",
            report.ok,
            report.boot_id,
            report.boot_selection,
            report.active_boot_id,
            report.pool_health,
            report.watchdog_active,
            report.errors.len()
        );
        for err in &report.errors {
            eprintln!("  error: {err}");
        }
    }
    Ok(report.ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::manifests::BOOT_CONTEXT_SCHEMA;

    fn sample_m3_boot_ctx() -> BootContext {
        BootContext {
            schema: BOOT_CONTEXT_SCHEMA,
            boot_mode: BootMode::Boot,
            boot_selection: BootSelection::Confirmed,
            boot_id: format!("sha256:{}", "a".repeat(64)),
            kernel_boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            booted_seed_sha256: "b".repeat(64),
            base_erofs_verity_digest: format!("fsverity-sha256:{}", "c".repeat(64)),
            base_abi_id: format!("sha256:{}", "d".repeat(64)),
            boot_critical_digest: format!("sha256:{}", "e".repeat(64)),
            state_digest: format!("sha256:{}", "f".repeat(64)),
            store_repo_path: "/run/loam/store/repo".into(),
            store_rw_repo_path: Some("/run/loam/store-rw/repo".into()),
            persist_root: None,
            consumed_trial_id: None,
            trial_consumed_mono_ns: None,
            trial_deadline_mono_ns: None,
            watchdog: None,
            trial_deadline_dropin_sha256: None,
            boot_critical_masks: Vec::new(),
            trusted_initrd_probe: None,
        }
    }

    #[test]
    fn m3_status_context_validation_flags_missing_persist_identity_and_watchdog() {
        let ctx = sample_m3_boot_ctx();
        let mut errors = Vec::new();
        validate_m3_required_status_context(&ctx, None, &mut errors);
        assert_eq!(errors.len(), 3);
        assert!(errors.iter().any(|e| e.contains("persist_root")));
        assert!(errors.iter().any(|e| e.contains("boot-identity.json")));
        assert!(errors.iter().any(|e| e.contains("watchdog")));

        // Non-M3 (M2 single-disk) boot without store_rw_repo_path does not require M3 fields.
        let mut m2_ctx = ctx;
        m2_ctx.store_rw_repo_path = None;
        let mut m2_errors = Vec::new();
        validate_m3_required_status_context(&m2_ctx, None, &mut m2_errors);
        assert!(m2_errors.is_empty());
    }
}
